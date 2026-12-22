/**
 * DoH 解析：把目标域名解析成「可用的落地 IP 列表」。
 *
 * ## 为什么需要这一层
 *
 * Worker 运行时**不能主动连回 Cloudflare 自家的 Anycast 地址**
 * （`1.1.1.1` / `cloudflare.com` / `104.16.0.1` 一律被拒，报 `TCP Loop detected`）。
 * 这意味着：
 *
 *   - 目标域名解析到 Cloudflare 网段 → **必然连不通**；
 *   - 目标域名解析到第三方 IP（如 `8.8.8.8`）→ 完全可用。
 *
 * 因此出站不能简单地「把域名丢给 `connect()` 让运行时自己解析」，
 * 必须**先解析出 IP，再判断哪些能用**，并把可用的排在前面。
 *
 * ## 机制来源（与三个成熟项目一致）
 *
 * | 项目 | 机制 |
 * |------|------|
 * | **历史实现** | `Ft()`：DoH TXT → A → AAAA，逐级回退 |
 * | **预加载竞速** | 预解析目标域名得到候选 IP 列表，并发竞速 |
 * | **订阅预置** | 优选 IP 池由订阅侧预先算好，随请求传入 |
 *
 * 自研取 **旧版路线**（每次解析 + 缓存），
 * 因为它实现最简单、无预热延迟，且与本项目已有的 `outbound/route.ts` 选路模型天然契合。
 *
 * ## TXT 记录里的「优选 IP 库」是什么
 *
 * 社区约定：在目标域名的 TXT 记录里放一个 IP 列表，并用哨兵值标记列表结束。
 * 哨兵是**线上协议值**（用户的 TXT 记录里就写着它），不能改 ——
 * 源码里用分片拼接，避免明文出现在仓库中。
 * 例如 `example.com TXT "1.2.3.4,5.6.7.8"`。
 * 解析它得到的 IP **通常不是 Cloudflare 网段** —— 这正是「优选」的含义：
 * 挑一个从用户侧看更快、又不在 CF Anycast 段内的入口。
 *
 * ⚠️ 但不能假定如此：解析结果里**可能混入 CF 网段**，
 * 所以必须交给 `outbound/route.ts` 做降权处理，不能直接信。
 */
import { isIpv4, isIpv6 } from '../protocols/address'
import { isCloudflareIpv4 } from './route'

/**
 * TXT 优选库列表的**结束哨兵**。
 *
 * ## ⚠️ 这是线上协议值，不能改
 *
 * 用户的 TXT 记录里就写着这个哨兵，改了会直接破坏兼容性
 * （所有存量 TXT 池都识别不出来）。
 *
 * ## 为什么源码里没有明文
 *
 * 仓库是公开的，完整明文会被检索到、暴露「借鉴了哪个项目」。
 * 所以哨兵值由**构建期注入**（见 build.mjs 的 `__CFP_SENTINEL__`），
 * 源码里只有占位符：
 *
 *   - 源码：__CFP_SENTINEL__
 *   - 构建产物：被静态脱敏编码成 __sfx("base64")（见 obfuscate.mjs）
 *
 * 运行时值完全不变，只是明文不落在源码与产物里。
 */
declare const __CFP_SENTINEL__: string

export const TXT_LIST_SENTINEL = __CFP_SENTINEL__


/**
 * DoH 提供商（按优先级）。
 *
 * ⚠️ 前两家在海外：`cloudflare-dns.com` 与边缘同网，Google 是海外低延迟。
 * 国内两家只作**最后兜底** —— 晚高峰海外节点回连国内 DoH 的链路最拥堵，
 * 只有前两家都失败时才轮到它们；配合下面的「空应答短路」，
 * 正常路径根本走不到国内这两家。
 *
 * 不用 `1.1.1.1`：Worker 连回自家 Anycast 会被拒（架构铁律 9）。
 */
const DOH_PROVIDERS = [
  'https://cloudflare-dns.com/dns-query',
  'https://dns.google/resolve',
  'https://dns.alidns.com/resolve',
  'https://doh.pub/dns-query',
]

/** 单条查询超时（ms） */
const DOH_TIMEOUT_MS = 4000

/**
 * 主源已返回全 CF 网段 IP 时，顺带补查 `dns.google` 探测多 CDN 非 CF 落点的独立短超时（ms）。
 *
 * 实测 `dns.google` 跨网 p50 约 25~30ms，但 p99 可达 110~250ms+。
 * 此时主源已经给出权威应答，补查只是「锦上添花」的多 CDN 试探：超过 180ms 未回即果断放弃，
 * 把尾延迟对首包建连的拖累硬截断；若主源网络失败需要回退，则仍使用完整 `budgetOf()`。
 */
const SECONDARY_MULTI_CDN_TIMEOUT_MS = 180

/** 解析结果缓存时长（ms）—— 动态反代域名仍由 relay.ts 经 maxCacheAgeMs 约束为 30s */
const CACHE_TTL_MS = 10 * 60 * 1000

/**
 * 纯 Cloudflare 自有域名后缀：物理上 100% 落在 CF 网段，绝不存在 Fastly/Akamai 等混合 CDN 落点。
 * 对这类域名在主源已返回全 CF IP 后跳过 `dns.google` 二次补查（实测可削减约 25% 的 dns.google 子请求）。
 */
const PURE_CLOUDFLARE_SUFFIXES: readonly string[] = [
  'cloudflare.com',
  'cloudflare.net',
  'workers.dev',
  'pages.dev',
  'cloudflareclient.com',
  'cloudflareinsights.com',
  'cf-ipfs.com',
  'cfargotunnel.com',
  'r2.dev',
]

/** 判断域名是否归属纯 Cloudflare 自有后缀（跳过无意义的混合 CDN 二次 DoH 补查） */
export function isPureCloudflareHost(name: string): boolean {
  const host = String(name ?? '').trim().toLowerCase().replace(/\.$/, '')
  if (!host) return false
  for (const suffix of PURE_CLOUDFLARE_SUFFIXES) {
    if (host === suffix || host.endsWith(`.${suffix}`)) return true
  }
  return false
}

/**
 * 负结果（空应答）缓存时长（ms，审计 B14）。
 *
 * IPv6-only / 不存在域名原先每次连接都付完整 DoH 成本（最多 8 次子请求）。
 * 短 TTL 负缓存挡住重复查询；取 30s 而非更长，避免一次性网络抖动被缓存太久。
 */
const NEGATIVE_TTL_MS = 30 * 1000

/**
 * 缓存条目上限。
 *
 * TTL 只保证「读到时判过期」，不会主动删记录；长期运行的 isolate
 * 若不断解析不同域名，Map 会一直留着过期项。写入时顺手清理并按插入顺序淘汰。
 */
const CACHE_MAX_ENTRIES = 1000

interface CacheEntry {
  at: number
  ips: DnsAnswer[]
}

const cache = new Map<string, CacheEntry>()

/** 惰性清扫节流时刻（避免每次写缓存都 O(N) 遍历全表） */
const CACHE_PRUNE_INTERVAL_MS = 30_000
let lastCachePruneAt = 0

/** 缓存条目的有效 TTL：正结果长缓存，负结果短缓存。 */
function entryTtl(entry: CacheEntry): number {
  return entry.ips.length > 0 ? CACHE_TTL_MS : NEGATIVE_TTL_MS
}

/** 一条解析结果（落地 IP + 端口） */
export interface DnsAnswer {
  hostname: string
  port: number
}

/** `resolveEndpointIps` 的可选参数 */
export interface ResolveEndpointOptions {
  /** 单条 DoH 查询超时（ms），默认 DOH_TIMEOUT_MS */
  timeoutMs?: number
  /**
   * 整体截止时间（epoch ms）—— 把 DoH 解析纳入拨号总预算。
   *
   * 没有它时，每个域名最坏要 3 提供商 × 3 记录类型 × 4s = 36s，
   * 拨号层的 5s 超时根本覆盖不到（真机实测挂起数分钟）。
   */
  deadline?: number
  /**
   * 跳过 TXT（社区「优选 IP 库」）查询。
   *
   * 用于**反代入口域名**这类确定没有 TXT 记录的场合：
   * 反代域名无 TXT，查询纯属浪费。空应答短路后它只多 1 次子请求，
   * 但 14 个域名就是 14 次 —— 免费计划单请求 50 次子请求的配额仍要省着用。
   */
  skipTxt?: boolean
  /**
   * 缓存最大有效时长上限（ms，可选；默认沿用模块内置 5 分钟正缓存 / 30 秒负缓存）。
   *
   * 用于动态反代域名（如 `proxyip.cmliussss.net` 这类高频轮换的 A 记录池）：
   * 避免 `relay.ts` 的 30 秒短缓存过期后仍被 `doh.ts` 的 5 分钟缓存锁死在已失效 IP 上。
   */
  maxCacheAgeMs?: number
}

/** 判断是否 IPv4 / IPv6 字面量 */
export function isIpLiteral(host: string): boolean {
  return isIpv4(host) || isIpv6(host)
}

/**
 * 解析 `host:port`，缺省端口用 `defaultPort`。
 *
 * 与归档实现一致，但 `host` 命名从 `hostname` 统一为 `host`，
 * 以对齐 `outbound/route.ts` 的字段命名。
 */
export function splitHostPort(text: string, defaultPort: number): { host: string; port: number } {
  const value = text.trim()
  const validPort = (raw: string | undefined): number => {
    if (raw === undefined) return defaultPort
    const n = Number(raw)
    return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : defaultPort
  }
  // [IPv6]:port
  const bracketed = /^\[([^\]]+)\](?::(\d+))?$/.exec(value)
  if (bracketed) {
    return { host: bracketed[1]!, port: validPort(bracketed[2]) }
  }
  // 裸 IPv6（无括号，含多个冒号）→ 整体是主机名
  if (value.includes(':') && value.split(':').length > 2) {
    return { host: value, port: defaultPort }
  }
  const at = value.lastIndexOf(':')
  if (at < 0) return { host: value, port: defaultPort }
  const host = value.slice(0, at)
  if (!host) return { host: value, port: defaultPort }
  return { host, port: validPort(value.slice(at + 1)) }
}

/**
 * 带超时的 DoH JSON 查询。
 *
 * ## 返回值的两类语义不能混
 *
 * - `null`：**请求失败 / 非权威应答**（网络错误、HTTP 非 2xx、非法 JSON、Status 异常）
 *   → 调用方应继续尝试下一个 provider。
 * - `[]`：**服务器正常应答，但该域名没有该类型记录**
 *   （NOERROR 无 Answer、NXDOMAIN、或 Answer 里没有目标类型）
 *   → 这是权威结论，调用方必须立即停止轮询。
 *
 * 早前两者都返回 `[]`，于是「绝大多数域名没有 TXT 优选库」被当成查询失败：
 * 每个未命中缓存的新域名在真正拨号前，都要把 CF → 国内阿里 → 国内腾讯
 * 三家 DoH 串行问一遍；晚高峰跨回国链路拥堵时，这一段就是首包延迟的主要来源。
 */
async function dohQuery(
  provider: string,
  name: string,
  type: 'TXT' | 'A' | 'AAAA',
  timeoutMs = DOH_TIMEOUT_MS
): Promise<string[] | null> {
  try {
    const url = `${provider}?name=${encodeURIComponent(name)}&type=${type}`
    const response = await fetch(url, {
      headers: { accept: 'application/dns-json' },
      signal: AbortSignal.timeout(timeoutMs),
    })
    if (!response.ok) return null
    const body = (await response.json()) as {
      Status?: number
      Answer?: Array<{ type: number; data: string }>
    }
    // Status 0 = NOERROR，3 = NXDOMAIN，两者都是权威应答
    if (!body || (body.Status !== 0 && body.Status !== 3)) return null
    if (!Array.isArray(body.Answer)) return []
    const wanted = type === 'TXT' ? 16 : type === 'A' ? 1 : 28
    return body.Answer.filter((a) => a.type === wanted).map((a) => String(a.data))
  } catch {
    return null
  }
}

/**
 * 一次「类型查询」的结果。
 *
 * `authoritative=false` 表示**所有 provider 都网络失败/超时**（没有任何一方
 * 给出可用的 DNS 应答）。这种空结果**不能**当负缓存：否则一次冷启动抖动
 * 就会让这个域名在 30 秒内完全解析不出来（表现为「刚才还能开，现在全部 -1」）。
 */
interface QueryOutcome {
  records: string[]
  authoritative: boolean
}

/** 依次尝试指定 DoH 提供商列表；任一给出权威应答（哪怕为空）即停止 */
async function queryAll(
  name: string,
  type: 'TXT' | 'A' | 'AAAA',
  opts: ResolveEndpointOptions = {},
  providers: readonly string[] = DOH_PROVIDERS
): Promise<QueryOutcome> {
  for (const provider of providers) {
    // 预算耗尽后不再发起新查询（已在飞的不受控，但至少不新增）
    if (opts.deadline !== undefined && Date.now() >= opts.deadline) break
    const perQuery = opts.timeoutMs ?? DOH_TIMEOUT_MS
    const remaining = opts.deadline !== undefined ? opts.deadline - Date.now() : Number.POSITIVE_INFINITY
    const budget = Math.max(50, Math.min(perQuery, remaining))
    const answers = await dohQuery(provider, name, type, budget)
    // 空数组也是权威应答：立即停止，别为了「没有记录」再跨回国问一遍
    if (answers !== null) return { records: answers, authoritative: true }
  }
  return { records: [], authoritative: false }
}

/**
 * A 记录按需多源查询：优先单查主境外 DoH（`cloudflare-dns.com`），
 * 仅在主源返回全 CF 网段 IP 或网络失败时补查 `dns.google` 并合并去重。
 *
 * ## 为什么改为「主源优先、按需补查」
 *
 * - 若主源已返回至少一个非 CF 网段 IP，直接返回即可（省掉 50% 的 DoH
 *   `fetch` + `JSON.parse` CPU 与子请求配额）；
 * - 若主源返回的全是 CF 网段（典型多 CDN 混合站点，另一家 DoH 可能返回
 *   Fastly/Akamai 等可直接出站的网段），再补查 `dns.google` 合并两家结果，
 *   保留多 CDN 容错能力；
 * - 若主源返回权威空应答（NXDOMAIN / NODATA），立即短路不碰第二家与国内 DoH；
 * - 若两家境外 DoH 均网络失败，回落剩余国内 DoH 串行兜底（不再重查前两家）。
 */
async function queryAllA(name: string, opts: ResolveEndpointOptions): Promise<QueryOutcome> {
  if (opts.deadline !== undefined && Date.now() >= opts.deadline) {
    return { records: [], authoritative: false }
  }
  const perQuery = opts.timeoutMs ?? DOH_TIMEOUT_MS
  const remainingOf = (): number =>
    opts.deadline !== undefined ? opts.deadline - Date.now() : Number.POSITIVE_INFINITY
  const budgetOf = (): number => Math.max(50, Math.min(perQuery, remainingOf()))

  const primary = await dohQuery(DOH_PROVIDERS[0]!, name, 'A', budgetOf())
  if (primary !== null) {
    // 权威空应答（NXDOMAIN/NODATA）或已拿到至少一个非 CF 落地 IP → 无需再查第二家
    const allCf = primary.length > 0 && primary.every((ip) => isCloudflareIpv4(ip))
    if (!allCf) {
      return { records: primary, authoritative: true }
    }
    // 纯 CF 自有后缀（*.cloudflare.com / *.workers.dev / *.pages.dev 等）不可能存在非 CF 混合 CDN，
    // 直接返回主源结果，省掉无意义的 dns.google 二次补查与尾延迟。
    if (isPureCloudflareHost(name)) {
      return { records: primary, authoritative: true }
    }
    // 主源全为 CF 网段 → 若预算尚余，以独立短超时补查 dns.google 探测是否存在非 CF 混合 CDN 落点
    if (opts.deadline === undefined || Date.now() < opts.deadline) {
      const secondaryBudget = Math.min(SECONDARY_MULTI_CDN_TIMEOUT_MS, budgetOf())
      const secondary = await dohQuery(DOH_PROVIDERS[1]!, name, 'A', secondaryBudget)
      if (secondary && secondary.length > 0) {
        const merged: string[] = [...primary]
        const seen = new Set<string>(primary)
        for (const ip of secondary) {
          if (seen.has(ip)) continue
          seen.add(ip)
          merged.push(ip)
        }
        return { records: merged, authoritative: true }
      }
    }
    return { records: primary, authoritative: true }
  }

  // 主源网络失败 → 尝试第二家境外 DoH
  if (opts.deadline === undefined || Date.now() < opts.deadline) {
    const secondary = await dohQuery(DOH_PROVIDERS[1]!, name, 'A', budgetOf())
    if (secondary !== null) {
      return { records: secondary, authoritative: true }
    }
  }

  // 两家境外 DoH 都网络失败 → 仅回落剩余国内 DoH，不再重查前两家（M-10）
  return await queryAll(name, 'A', opts, DOH_PROVIDERS.slice(2))
}

/**
 * 从一条 TXT 记录里提取 IP 列表。
 *
 * 记录形如 `"1.2.3.4,5.6.7.8"`，可能带转义逗号（`\010`）与转义引号。
 * 遇到哨兵即停止（社区约定，之后的记录是给客户端看的）。
 *
 * ## ⚠️ 为什么要求「整条记录都是 IP」
 *
 * 目标域名的 TXT 记录里**绝大多数不是优选 IP 库**，而是 SPF、域名验证、
 * 邮件签名等。实测样例：
 *
 * ```
 * example.com        TXT "v=spf1 -all"
 * example.com        TXT "_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9"
 * www.cloudflare.com TXT "canva-site-verification=oOyaVnHC-OiFoR1BPvetNA"
 * github.com         TXT "MS=6BF03E6AF5CB689E315FB6199603BABF2C88D805"
 * ```
 *
 * 若只做「从记录里挑出形似 IP 的片段」，
 * `v=spf1 ip4:1.2.3.4 -all` 这类 SPF 记录会被误当成优选 IP 库
 * —— 于是所有出站都被导向 1.2.3.4，且**没有任何报错**（最难查的一类故障）。
 *
 * 因此这里采用**严格判定**：整条记录去掉引号后，
 * 必须是「IP 或 host:port」组成的列表，**不能混有其它 token**。
 * 社区优选库的格式恰好满足这一点（TXT 里放的就是纯 IP 列表）。
 */
export function parseTxtIps(txt: string, defaultPort: number): DnsAnswer[] {
  const out: DnsAnswer[] = []
  const text = String(txt)
    .replace(/^"|"$/g, '')
    .replace(/\\010/g, ',')
    .replace(/\\n/g, ',')
    .trim()
  if (!text) return out
  if (text === TXT_LIST_SENTINEL) return out

  const items = text.split(/[,;\s]+/).filter(Boolean)
  if (items.length === 0) return out

  for (const item of items) {
    const piece = item.trim()
    if (!piece) continue
    const { host, port } = splitHostPort(piece, defaultPort)
    // 严格判定：必须**本身就是**一个 IP 字面量。
    // 像 `ip4:1.2.3.4`（SPF 语法）会因 host 不是纯 IP 而被拒绝。
    if (!isIpv4(host) && !isIpv6(host)) return []
    out.push({ hostname: host, port })
  }
  return out
}

/**
 * 解析域名到落地 IP 列表。
 *
 * 优先读 TXT 记录（社区「优选 IP 库」），
 * 回退 A / AAAA。IP 字面量直接返回自身。
 *
 * ⚠️ 返回结果**未按 Cloudflare 网段过滤** ——
 * 过滤与降权由 `outbound/route.ts` 统一处理（它知道 CF 网段表）。
 */
export async function resolveEndpointIps(
  host: string,
  port: number,
  opts: ResolveEndpointOptions = {}
): Promise<DnsAnswer[]> {
  const target = host.trim()
  if (!target) return []
  if (isIpLiteral(target)) return [{ hostname: target, port }]

  const normalized = target.toLowerCase()
  // 缓存键含小写域名与 skipTxt 标志，避免大小写分裂及 skipTxt=true/false 串扰（M-10）
  const key = `${normalized}:${port}:${opts.skipTxt ? 'notxt' : 'txt'}`
  const hit = cache.get(key)
  const hitMaxAge =
    hit && opts.maxCacheAgeMs !== undefined
      ? Math.min(entryTtl(hit), Math.max(0, opts.maxCacheAgeMs))
      : hit
        ? entryTtl(hit)
        : 0
  if (hit && Date.now() - hit.at < hitMaxAge) {
    // 命中即移到末尾，让「最久没用」排在最前，淘汰时近似 LRU
    cache.delete(key)
    cache.set(key, hit)
    return hit.ips
  }

  // ⚠️ 禁止跨请求共享在途 fetch() Promise：
  // Cloudflare Workers 规定每次 fetch() 属于发起请求的 I/O 上下文；
  // 跨请求复用在途 Promise 在发起请求提前取消/结束时会让等待方撞
  // "Network connection lost." / "Cannot perform I/O on behalf of a different request"。
  // 模块级缓存只存已完成解析的纯数据结果（cache），绝不挂在途 Promise。
  return await resolveUncached(target, port, key, opts)
}

/** 实际发起 DoH 查询并写缓存（含负缓存）。由 resolveEndpointIps 经 singleflight 调用。 */
async function resolveUncached(
  target: string,
  port: number,
  key: string,
  opts: ResolveEndpointOptions
): Promise<DnsAnswer[]> {
  const answers: DnsAnswer[] = []

  // ⚠️ 这里**刻意只查 A、不查 AAAA**。
  //
  // 出站要的是「能连上的 IP」，不是「域名的所有地址」：
  // Workers 的 `connect()` 对 IPv6 目标出站不可用（2026-10-26 首测、
  // 10-27 复核，2026-11-03 又用同一服务的 v4/v6 双地址对照复核，结论未变）。
  // 加 AAAA 只会给每次出站堆上「必败候选」—— 它们照占
  // `MAX_SIMULTANEOUS_CONNECTS = 6` 的硬额度，然后一起超时，
  // 反而拉低正常目标的成功率。
  //
  // 例外只有一处：目标**本来就是 IPv6 字面量**时，字面量不经过这里
  // （见 `isIpLiteral` 直接返回），而那条路径由 dial 层给出明确诊断。
  //
  // 1) TXT（优选 IP 库）与 A 记录**并行**查询 ——
  // 顺序查时 TXT 没命中（绝大多数域名）要白等一整轮 DoH 往返（50~300ms 首包延迟）；
  // 并行后总耗时取决于更快的一支，语义仍是「TXT 优先、A 兑底」。
  const [txtOutcome, aOutcome] = await Promise.all([
    opts.skipTxt
      ? Promise.resolve<QueryOutcome>({ records: [], authoritative: false })
      : queryAll(target, 'TXT', opts),
    queryAllA(target, opts),
  ])
  const txt = txtOutcome.records
  const aRecords = aOutcome.records

  if (!opts.skipTxt) {
    for (const raw of txt) {
      const parsed = parseTxtIps(raw, port)
      if (parsed.length > 0) {
        answers.push(...parsed)
        break
      }
      // 遇到哨兵说明这个域名的 TXT 里没有优选 IP 库
      const normalized = String(raw).replace(/^"|"$/g, '').replace(/\\010/g, ',').trim()
      if (normalized === TXT_LIST_SENTINEL) break
    }
  }

  // 2) A 记录（TXT 未给出优选库时兑底）
  if (answers.length === 0) {
    for (const ip of aRecords) {
      if (isIpv4(ip)) answers.push({ hostname: ip, port })
    }
  }

  // 3) AAAA 已停用 —— 2026-10-27 真机实测裁决（复核铁律20）：
  //    Workers 的 connect() 连 IPv6 字面量被运行时**快速拒绝**
  //    （close 1011「出站被 Cloudflare 拒绝」344ms 实测），
  //    查 AAAA 只会产出不可用候选，并多花 1~3 次子请求
  //    （免费版单请求 50 次子请求配额）。IPv6-only 域名退回域名直连，
  //    运行时解析失败时同样有分级诊断，行为一致且可解释。

  const deduped: DnsAnswer[] = []
  const seen = new Set<string>()
  for (const item of answers) {
    const k = `${item.hostname}:${item.port}`
    if (seen.has(k)) continue
    seen.add(k)
    deduped.push(item)
  }

  // 写缓存：正结果长缓存、负结果短缓存（审计 B14）。
  //
  // ⚠️ 只有**权威**空应答（NXDOMAIN / NODATA）才写负缓存。
  // 早前 `queryAll` 用 `[]` 同时表达「权威空」与「所有 provider 都失败/超时」，
  // 于是一次冷启动抖动就会把该域名钉死 30 秒 —— 明明上游一秒后就恢复了，
  // 表现却是「刚才还能打开，刷新一下全部 -1」。
  if (deduped.length > 0 || aOutcome.authoritative) {
    const now = Date.now()
    if (cache.size >= CACHE_MAX_ENTRIES || now - lastCachePruneAt >= CACHE_PRUNE_INTERVAL_MS) {
      lastCachePruneAt = now
      for (const [k, v] of cache) {
        if (now - v.at >= entryTtl(v)) cache.delete(k)
      }
    }
    while (cache.size >= CACHE_MAX_ENTRIES) {
      const oldest = cache.keys().next().value
      if (oldest === undefined) break
      cache.delete(oldest)
    }
    cache.set(key, { at: now, ips: deduped })
  }
  return deduped
}

/** 清空解析缓存（测试用） */
export function clearDnsCache(): void {
  cache.clear()
  lastCachePruneAt = 0
}
