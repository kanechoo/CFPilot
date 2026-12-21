/**
 * 出站目标地址策略（SSRF 兜底）。
 *
 * ## 它拦什么、为什么拦
 *
 * 数据面允许客户端通过隧道访问任意目标。Workers 运行时本身到不了
 * `127.0.0.1` / `10.x` / `169.254.169.254` 这类地址，**真正的问题不是安全兜底**，
 * 而是：
 *
 *   1. 白等一次超时（默认 5s）之后才失败，用户只看到 -1，不知道为什么；
 *   2. 占掉「单请求 6 条并发出站」里的一个槽位，其它候选被挤掉；
 *   3. 元数据 / 环回 / 内网探测的请求形态对平台安全审计极不友好。
 *
 * 所以这里的目标是「**快速失败 + 明确原因**」，而不是假装运行时能被绕开。
 *
 * ## 为什么是黑名单，且只管直连
 *
 * - 用**黑名单**而不是「必须公网」白名单：白名单会误杀 `203.0.113.x`
 *   这类文档 / 测试地址（现有拨号用例正好在用）。
  * - 只拦**直连 / 优选 IP** 目标，**不拦代理与反代入口**：
 *   「用落地代理回家里的 NAS」是合法用法 —— 那时 `192.168.x` 是正确目的地，
 *   拦截它等于让用户的功能直接不可用。
 * - 只判字面量 IP 与内网域名，**不预解析域名**：每次出站都做 DNS 会显著拖慢
 *   正常路径（见 `dial.ts` 对反代入口按需解析的注释），收益远小于代价。
 *
 * 边界因此很明确：域名解析到内网地址（例如 `nas.example.com` → `192.168.1.5`）
 * 不在拦截范围内，仍会交给运行时去连（并通常以超时告终）。
 */
import { parseIpv6 } from '../protocols/address'

/** 被拦截的目标类别 */
export type BlockedTargetKind =
  /** 环回（127.0.0.0/8、::1、localhost） */
  | 'loopback'
  /** 私网（10/8、172.16/12、192.168/16） */
  | 'private'
  /** 链路本地（169.254/16、fe80::/10）—— 含云厂商元数据地址 */
  | 'link-local'
  /** 运营商级 NAT（100.64/10） */
  | 'cgnat'
  /** IPv6 唯一本地地址（fc00::/7） */
  | 'ula'
  /** 未指定地址（0.0.0.0/8、::） */
  | 'unspecified'
  /** 组播（224/4、ff00::/8） */
  | 'multicast'
  /** 保留地址（240/4） */
  | 'reserved'
  /** IPv6 字面量目标 —— 直连通道的能力上限，不是内网安全问题 */
  | 'ipv6-direct-unsupported'
  /** 固定的内网域名后缀（.local / .internal / localhost） */
  | 'internal-name'

export interface BlockedTarget {
  kind: BlockedTargetKind
  /** 面向用户的原因（中文，短句） */
  reason: string
}

/** 错误信息前缀 —— `classifyDialFailure` 据此归类为 `policy` */
export const TARGET_BLOCKED_PREFIX = '目标地址被策略拦截'

/**
 * IPv6 字面量目标在**直连通道**上的失败原因。
 *
 * ## 为什么这是「能力上限」而不是安全策略
 *
 * Workers 的 `connect()` 对 IPv6 目标出站不可用 —— 这条在生产环境实测过两轮
 * （2026-10-26 首测、2026-10-27 复核），2026-11-03 又用同一服务的
 * v4 / v6 双地址做了对照：v4 拿到目标的真实响应，v6 只拿到反代兜底的 400。
 *
 * 与之配套的两条链路也不通，所以**没有「再等等就好」的余地**：
 *   - 反代入口是**按 SNI 转发**的，SNI 必须是域名，字面量根本带不过去；
 *   - ProxyIP 走的是「把目标域名当 SNI 复用既有连接」，同样需要域名。
 *
 * 因此不提前失败的代价是：白等一次建连超时，然后收到一条与真实原因
 * 无关的失败文案，用户完全看不出问题在哪。
 *
 * **配了落地代理（SOCKS5 / HTTP / HTTPS）的路径不受此限制** ——
 * 字面量交给代理服务器去连是合法用法，且那条链路的 IPv6 打包刚修过。
 */
export const IPV6_DIRECT_UNSUPPORTED: BlockedTarget = {
  kind: 'ipv6-direct-unsupported',
  reason: '直连与反代通道不支持 IPv6 目标，可改用落地代理转发',
}

/** 目标被策略拦截 */
export class TargetBlockedError extends Error {
  readonly kind: BlockedTargetKind

  constructor(host: string, blocked: BlockedTarget) {
    super(`${TARGET_BLOCKED_PREFIX}：${host}（${blocked.reason}）`)
    this.name = 'TargetBlockedError'
    this.kind = blocked.kind
  }
}

/** 判断一个异常是否来自目标地址策略 */
export function isTargetBlockedError(err: unknown): boolean {
  if (err instanceof TargetBlockedError) return true
  const message = err instanceof Error ? err.message : String(err)
  // 竞速失败会把每个候选的错误摘进聚合文案，所以用 includes 而不是 startsWith
  if (message.includes(TARGET_BLOCKED_PREFIX)) return true
  // raceDial 同时把最后一个原始异常放在 cause 里
  const cause = err instanceof Error ? (err as { cause?: unknown }).cause : undefined
  return cause !== undefined && cause !== err && isTargetBlockedError(cause)
}

/** IPv4 → 32 位无符号整数 */
export function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.')
  if (parts.length !== 4) return null
  let value = 0
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null
    const n = Number(part)
    if (n > 255) return null
    value = value * 256 + n
  }
  return value >>> 0
}

/** 惰性编译 IPv4 规则为 `[网络号, 掩码, 类别, 原因]`，消除冷启动顶层解码与热路径重复字符串拆分 */
let compiledIpv4Rules: ReadonlyArray<readonly [number, number, BlockedTargetKind, string]> | null = null

function getCompiledIpv4Rules(): ReadonlyArray<readonly [number, number, BlockedTargetKind, string]> {
  if (compiledIpv4Rules) return compiledIpv4Rules
  const rules: ReadonlyArray<readonly [string, number, BlockedTargetKind, string]> = [
    ['0.0.0.0', 8, 'unspecified', '未指定地址'],
    ['10.0.0.0', 8, 'private', '私有网段'],
    ['100.64.0.0', 10, 'cgnat', '运营商级 NAT 网段'],
    ['127.0.0.0', 8, 'loopback', '环回地址'],
    ['169.254.0.0', 16, 'link-local', '链路本地 / 云元数据地址'],
    ['172.16.0.0', 12, 'private', '私有网段'],
    ['192.168.0.0', 16, 'private', '私有网段'],
    ['224.0.0.0', 4, 'multicast', '组播地址'],
    ['240.0.0.0', 4, 'reserved', '保留地址'],
  ]
  compiledIpv4Rules = rules.map(([base, prefix, kind, reason]) => {
    const baseValue = ipv4ToInt(base) ?? 0
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
    return [((baseValue & mask) >>> 0), mask, kind, reason] as const
  })
  return compiledIpv4Rules
}

function checkIpv4Int(value: number): BlockedTarget | null {
  for (const [net, mask, kind, reason] of getCompiledIpv4Rules()) {
    if (((value & mask) >>> 0) === net) return { kind, reason }
  }
  return null
}

function checkIpv4(ip: string): BlockedTarget | null {
  const value = ipv4ToInt(ip)
  if (value === null) return null
  return checkIpv4Int(value)
}

/**
 * 解析非规范 IPv4 变形（POSIX inet_aton 语义：八进制 `012.0.0.1`、十六进制 `0x7f.0.0.1` / `0x7f000001`、
 * 短写法 `127.1` / `10.1`、纯整数 `2130706433`），同时兼顾纯十进制解析器对前导零（如 `010.0.0.1`）的理解（M-2）。
 */
function checkRelaxedIpv4(host: string): BlockedTarget | null {
  const parts = host.split('.')
  if (parts.length < 1 || parts.length > 4) return null
  if (!parts.every((p) => /^(?:0[xX][0-9a-fA-F]+|\d+)$/.test(p))) return null

  const candidates: number[] = []
  const parseWithOctal = (octal: boolean): number | null => {
    const nums: number[] = []
    for (const p of parts) {
      let n: number
      if (/^0[xX]/.test(p)) {
        n = Number.parseInt(p.slice(2), 16)
      } else if (octal && p.length > 1 && p.startsWith('0')) {
        if (!/^[0-7]+$/.test(p)) return null
        n = Number.parseInt(p, 8)
      } else {
        n = Number.parseInt(p, 10)
      }
      if (!Number.isSafeInteger(n) || n < 0) return null
      nums.push(n)
    }
    if (nums.length === 1) {
      return nums[0]! <= 0xffffffff ? nums[0]! >>> 0 : null
    }
    if (nums.length === 2) {
      if (nums[0]! > 0xff || nums[1]! > 0xffffff) return null
      return (((nums[0]! << 24) >>> 0) | nums[1]!) >>> 0
    }
    if (nums.length === 3) {
      if (nums[0]! > 0xff || nums[1]! > 0xff || nums[2]! > 0xffff) return null
      return (((nums[0]! << 24) >>> 0) | (nums[1]! << 16) | nums[2]!) >>> 0
    }
    if (nums[0]! > 0xff || nums[1]! > 0xff || nums[2]! > 0xff || nums[3]! > 0xff) return null
    return (((nums[0]! << 24) >>> 0) | (nums[1]! << 16) | (nums[2]! << 8) | nums[3]!) >>> 0
  }

  const octalVal = parseWithOctal(true)
  if (octalVal !== null) candidates.push(octalVal)
  const decVal = parseWithOctal(false)
  if (decVal !== null && decVal !== octalVal) candidates.push(decVal)
  for (const val of candidates) {
    const hit = checkIpv4Int(val)
    if (hit) return hit
  }
  return null
}

/**
 * 把 8 个 16 位分组拼回点分 IPv4（用于 IPv4-mapped / NAT64 内嵌地址）。
 * 只在 `groups[6..7]` 确实承载 v4 时调用。
 */
function groupsToIpv4(groups: number[]): string {
  const hi = groups[6] ?? 0
  const lo = groups[7] ?? 0
  return `${hi >>> 8}.${hi & 0xff}.${lo >>> 8}.${lo & 0xff}`
}

function checkIpv6(ip: string): BlockedTarget | null {
  const clean = (ip.split('%')[0] ?? '').toLowerCase()
  if (!clean.includes(':')) return null

  const groups = parseIpv6(clean)
  if (!groups) return null

  const headZero = groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0

  // IPv4 映射地址：`::ffff:1.2.3.4` 与十六进制写法 `::ffff:7f00:1`
  if (headZero && groups[5] === 0xffff) {
    const inner = checkIpv4(groupsToIpv4(groups))
    return inner ?? null
  }

  // RFC 2765 SIIT IPv4-translated：`::ffff:0:0/96`（如 `::ffff:0:127.0.0.1`）（M-2）
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0xffff &&
    groups[5] === 0
  ) {
    const inner = checkIpv4(groupsToIpv4(groups))
    return inner ?? null
  }

  // 未指定 / 环回：前 7 组全 0，最后一组是 0 或 1
  if (headZero && groups[5] === 0 && groups[6] === 0 && (groups[7] === 0 || groups[7] === 1)) {
    return groups[7] === 1
      ? { kind: 'loopback', reason: '环回地址' }
      : { kind: 'unspecified', reason: '未指定地址' }
  }

  // 早期 IPv4 兼容地址 `::a.b.c.d`（已废弃，但形态仍在）：同样按内嵌 v4 判
  if (headZero && groups[5] === 0) {
    const inner = checkIpv4(groupsToIpv4(groups))
    return inner ?? null
  }

  // NAT64 知名前缀 `64:ff9b::/96`（RFC 6052）
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0) {
    const inner = checkIpv4(groupsToIpv4(groups))
    if (inner) return inner
  }

  // NAT64 本地使用前缀 `64:ff9b:1::/48`（RFC 8215）（M-2）
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0x0001) {
    return { kind: 'private', reason: '本地 NAT64 私有网段' }
  }

  // 6to4 `2002::/16`（RFC 3056）：第 2~3 组内嵌 IPv4（如 `2002:7f00:0001::`）（M-2）
  if (groups[0] === 0x2002) {
    const inner = checkIpv4Int((((groups[1]! << 16) >>> 0) | groups[2]!) >>> 0)
    if (inner) return inner
  }

  // Teredo `2001::/32`（RFC 4380）：低 32 位为按位取反的 IPv4
  if (groups[0] === 0x2001 && groups[1] === 0x0000) {
    const inverted = ((((groups[6]! << 16) >>> 0) | groups[7]!) ^ 0xffffffff) >>> 0
    const inner = checkIpv4Int(inverted)
    if (inner) return inner
  }

  const head = groups[0] ?? 0
  if ((head & 0xfe00) === 0xfc00) return { kind: 'ula', reason: 'IPv6 唯一本地地址' }
  if ((head & 0xffc0) === 0xfe80) return { kind: 'link-local', reason: 'IPv6 链路本地地址' }
  // 已废弃的站点本地地址 `fec0::/10`（RFC 3879）（M-2）
  if ((head & 0xffc0) === 0xfec0) return { kind: 'private', reason: 'IPv6 站点本地地址' }
  if ((head & 0xff00) === 0xff00) return { kind: 'multicast', reason: 'IPv6 组播地址' }
  return null
}

/** 固定的内网域名后缀（不做 DNS 解析，只看形态） */
const INTERNAL_SUFFIXES = ['.local', '.internal'] as const

/**
 * 判定目标是否应被拦截。命中返回原因，否则返回 `null`。
 *
 * 只处理字面量 IP 与固定的内网域名后缀；普通域名一律放行（不预解析）。
 */
export function blockedTarget(hostname: string): BlockedTarget | null {
  // 去掉首尾空白、IPv6 方括号及 FQDN 尾点（如 `localhost.`、`127.0.0.1.`）（M-2）
  const host = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '')
  if (host === '') return null

  if (host.includes(':')) return checkIpv6(host)
  const relaxed = checkRelaxedIpv4(host)
  if (relaxed) return relaxed

  // RFC 6761：`*.localhost` 一律解析到环回
  if (host === 'localhost' || host.endsWith('.localhost')) {
    return { kind: 'loopback', reason: '环回主机名' }
  }
  for (const suffix of INTERNAL_SUFFIXES) {
    if (host.endsWith(suffix)) return { kind: 'internal-name', reason: '内网域名后缀' }
  }
  return null
}
