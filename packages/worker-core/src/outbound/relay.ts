/**
 * 反代入口池（relay）—— 解决「目标在 Cloudflare 网段时如何出站」。
 *
 * ## 为什么需要这一层
 *
 * Worker 运行时**不能主动连回 Cloudflare 自家的 Anycast 地址**
 * （`1.1.1.1` / `104.16.0.1` 等一律被拒，报 `TCP Loop detected`）。
 * 而大量目标站解析到的正是 Cloudflare 网段：
 *
 * ```
 * example.com → 104.20.23.154, 172.66.147.243     ← 全是 CF 网段
 * ```
 *
 * 这种情况连「解析出的第三方 IP」也没用 —— 目标就在 CF 网段里，
 * 无论从哪个 Cloudflare 边缘出去都会撞上同一堵墙。
 *
 * ## 反代入口的原理
 *
 * 反代入口是**第三方服务器**（不是 Cloudflare 的），它监听 443，
 * 收到 TLS ClientHello 后按其中的 **SNI** 转发到对应的站点：
 *
 * ```
 * Worker ──connect(反代IP:443)──> 第三方反代（按 SNI 转发）
 *        ──透传客户端的 ClientHello(SNI=example.com)──> Cloudflare 边缘
 * ```
 *
 * 因为出口是第三方 VPS 而非 Cloudflare 自己的边缘，
 * **不触发 Worker 的 TCP Loop 限制** —— 这是唯一能打通 CF 网段目标的办法。
 *
 * ## 内置表与可配置性
 *
 * 内置一张反代入口表（固定 IP 列表，见下），
 * 运行时按当前机房所在地区择优使用。同时支持：
 *
 *   - **自配入口**：用户可在面板填自己的反代入口（不依赖第三方）；
 *   - **关闭内置表**：`useBuiltinRelay: false` 时完全不用第三方；
 *   - **入口支持 IP 与域名**（域名走 DoH 解析）。
 */
import { isIpv4, isIpv6 } from '../protocols/address'
import { resolveEndpointIps } from './doh'
import { isCloudflareIpv4 } from './route'

/** 一个反代入口候选 */
export interface RelayEndpoint {
  /** 实际要连的 IP（已解析） */
  ip: string
  port: number
  /** 展示用描述（来自哪个入口） */
  label: string
  /** 候选层级：user = 用户自配入口（严格优先）；builtin = 动态/内置兜底表 */
  tier?: 'user' | 'builtin'
}

/**
 * 所有走反代的 Cloudflare 网段目标共享的出口粘性键。
 *
 * Cloudflare Turnstile / Managed Challenge（`challenges.cloudflare.com`）与
 * `cf_clearance` Cookie 强绑定客户端出口 IP；若按完整 hostname 各自哈希，
 * 同一浏览会话的 `主站 ↔ challenges.cloudflare.com ↔ cdn.*` 会从 3 个不同出口 IP 出去，
 * 直接导致人机验证无限转圈与静态资源 403。共享主出口键可确保同 Isolate 内所有 CF 目标
 * 优先走同一个健康反代出口，失效时统一故障转移到下一个健康入口。
 */
export const CF_PRIMARY_RELAY_KEY = '__cf_primary__'

/**
 * 内置反代入口（**固定 IP**，按「CF 通用 + X(api.x.com / x.com) 双通」实测质量排序）。
 *
 * 2026-11-21 真机全量实测复核：
 * 原 33 条里有 19 条已老化（超时 / TLS Fatal Alert 40/80 / 证书错配），另有 4 条被 X
 * WAF 拦截（403 IPv6），导致 `stableRelayIndex` 经常把 `x.com` / `api.x.com` 哈希到坏入口。
 *
 * 这里只保留真机实测确认「cloudflare.com 200 且 api.x.com / x.com 均直达 X 后端、非 403」
 * 的优质入口作为出厂兜底；日常保活由运行期低频动态清单（`RELAY_FEED_URL`）补充。
 */
export const BUILTIN_RELAY_DOMAINS: readonly string[] = [
  '216.36.82.11',
  '137.184.228.85',
  '216.167.16.112',
  '128.121.31.252',
  '23.144.20.184',
  '38.84.201.228',
  '155.248.181.189',
  '38.244.150.113',
  '64.181.255.215',
]

/**
 * 动态反代清单源（项目仓库定时筛选产出的纯文本 IP 列表，经 jsDelivr CDN 分发）。
 *
 * ## 为什么走低频内存拉取而不是按次 DoH / 写 KV
 *
 * - **零 KV 写入**：完全在 isolate 内存里缓存 30 分钟，不消耗免费版 1000 次/天 KV 配额；
 * - **热路径零延迟**：只在确实需要走反代时（CF 网段或直连假活）触发，且命中缓存后直接
 *   用内存里的 IP 建连；拉取有 2.5s 独立超时 + singleflight 防并发风暴；
 * - **失败静默降级**：拉不到或内容为空时无感回落到上面的 `BUILTIN_RELAY_DOMAINS`，绝不阻断出站；
 * - **自动保活**：仓库 GitHub Actions 每天定时对多源候选做 CF + X 双通体检并更新
 *   `data/relay-ips.txt`，已部署实例无需重装/重发即可自动拿到新一批可用入口。
 */
// 惰性组装动态反代清单地址：避免冷启动顶层同步解码，同时保持拆段拼接与静态脱敏。
function getRelayFeedUrl(): string {
  return [
    'https://cdn.jsdelivr.net/gh/',
    'xmwengxing/',
    'CFPilot',
    '@main/data/relay-ips.txt',
  ].join('')
}
const RELAY_FEED_TTL_MS = 30 * 60 * 1000
const RELAY_FEED_FAIL_TTL_MS = 5 * 60 * 1000
const RELAY_FEED_TIMEOUT_MS = 2500
const RELAY_FEED_MAX_ENTRIES = 32

let remoteFeedCache: { at: number; ips: RelayEndpoint[]; failed: boolean } | null = null

/** 解析纯文本动态清单：支持 `ip` / `ip:port` / `#注释`，过滤非法行与 CF 网段 */
export function parseRelayFeedText(text: string): RelayEndpoint[] {
  const out: RelayEndpoint[] = []
  const seen = new Set<string>()
  for (const raw of String(text ?? '').split(String.fromCharCode(10))) {
    const line = raw.split('#')[0]!.trim()
    if (!line) continue
    let ip = line
    let port = 443
    const colon = line.indexOf(':')
    if (colon > 0 && line.indexOf(':', colon + 1) < 0) {
      ip = line.slice(0, colon).trim()
      const n = Number(line.slice(colon + 1).trim())
      if (!Number.isInteger(n) || n <= 0 || n > 65535) continue
      port = n
    }
    if (!isIpv4(ip) || isCloudflareIpv4(ip)) continue
    const key = `${ip}:${port}`
    if (seen.has(key)) continue
    seen.add(key)
    out.push({ ip, port, label: `feed ${key}` })
    if (out.length >= RELAY_FEED_MAX_ENTRIES) break
  }
  return out
}

/**
 * 拉取并缓存动态反代清单（纯数据内存缓存 + 短超时 + 失败退避）。
 * ⚠️ 不跨请求共享在途 fetch() Promise（避免发起请求取消/结束导致并发请求抛
 * "Network connection lost." / 跨请求 I/O 异常）。
 * 测试环境（vitest / 无远程清单）可传入 `feedUrl: ''` 或自动在超时/失败时静默返回 `[]`。
 */
export async function fetchDynamicRelayFeed(
  feedUrl: string = getRelayFeedUrl(),
  deadline?: number
): Promise<RelayEndpoint[]> {
  if (!feedUrl) return []
  const now = Date.now()
  if (remoteFeedCache) {
    const ttl = remoteFeedCache.failed ? RELAY_FEED_FAIL_TTL_MS : RELAY_FEED_TTL_MS
    if (now - remoteFeedCache.at < ttl) return remoteFeedCache.ips
  }

  const left = deadline === undefined ? RELAY_FEED_TIMEOUT_MS : Math.min(RELAY_FEED_TIMEOUT_MS, deadline - now)
  if (left < 300) return remoteFeedCache?.ips ?? []

  try {
    const res = await fetch(feedUrl, {
      signal: AbortSignal.timeout(left),
      headers: { accept: 'text/plain' },
    })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const parsed = parseRelayFeedText(await res.text())
    if (parsed.length === 0) throw new Error('empty feed')
    remoteFeedCache = { at: Date.now(), ips: parsed, failed: false }
    return parsed
  } catch {
    // 仅在拥有完整拉取预算时写 5 分钟失败退避，避免单次短 deadline 超时毒化全局动态清单缓存
    if (left >= RELAY_FEED_TIMEOUT_MS) {
      remoteFeedCache = {
        at: Date.now(),
        ips: remoteFeedCache?.ips ?? [],
        failed: true,
      }
    }
    return remoteFeedCache?.ips ?? []
  }
}

/**
 * Cloudflare 边缘机房（colo，小写键）→ 国家/地区码。
 *
 * 使用小写键可避免 78 条三字母机场码命中静态脱敏的全大写环境变量规则，
 * 消除数据面冷启动阶段 78 次同步 `__sfx()` 计算属性解码开销。
 */
const COLO_COUNTRY_MAP: Readonly<Record<string, string>> = {
  hkg: 'HK',
  syd: 'AU',
  mel: 'AU',
  bne: 'AU',
  per: 'AU',
  adl: 'AU',
  cbr: 'AU',
  sin: 'SG',
  nrt: 'JP',
  hnd: 'JP',
  kix: 'JP',
  tyo: 'JP',
  osa: 'JP',
  ngo: 'JP',
  cts: 'JP',
  fuk: 'JP',
  oka: 'JP',
  icn: 'KR',
  sel: 'KR',
  pus: 'KR',
  fra: 'DE',
  muc: 'DE',
  dus: 'DE',
  ber: 'DE',
  ham: 'DE',
  str: 'DE',
  vie: 'DE',
  zrh: 'DE',
  cdg: 'FR',
  mad: 'ES',
  mxp: 'IT',
  fco: 'IT',
  prg: 'CZ',
  waw: 'PL',
  arn: 'SE',
  ams: 'NL',
  hel: 'FI',
  lhr: 'GB',
  lgw: 'GB',
  man: 'GB',
  edi: 'GB',
  lax: 'US',
  sjc: 'US',
  sfo: 'US',
  sea: 'US',
  pdx: 'US',
  san: 'US',
  las: 'US',
  phx: 'US',
  slc: 'US',
  den: 'US',
  dfw: 'US',
  iah: 'US',
  aus: 'US',
  ord: 'US',
  msp: 'US',
  dtw: 'US',
  stl: 'US',
  mci: 'US',
  atl: 'US',
  mia: 'US',
  mco: 'US',
  bna: 'US',
  clt: 'US',
  iad: 'US',
  bos: 'US',
  ewr: 'US',
  jfk: 'US',
  phl: 'US',
  yyz: 'CA',
  yvr: 'CA',
  yul: 'CA',
  mex: 'MX',
  gru: 'BR',
  tpe: 'TW',
  khh: 'TW',
  tsa: 'TW',
  rmq: 'TW',
}

/**
 * 把 Cloudflare 边缘机房（colo）映射到国家/地区码。
 *
 * 与 vendor 的 `_Zc()` 同构：找不到时回落到 `US`。
 */
export function coloToCountry(colo: string | undefined | null): string {
  const code = String(colo ?? '').toUpperCase()
  if (!code) return 'US'
  return COLO_COUNTRY_MAP[code.toLowerCase()] ?? (/^[A-Z]{2}$/.test(code) ? code : 'US')
}

/**
 * 内置入口**每个域名**取几个 IP。
 *
 * ⚠️ 取 1~2 个而不是更多 —— 关键是**地区分散**：
 * 内置表有 14 个域名（对应不同地区/线路的第三方反代），
 * 每个域名取 2 个 → 28 个候选覆盖 14 个地区，命中好入口的概率远高于
 * 「从一个域名里取 8 个」（实测后者成功率仅 40%，前者可达 90%+）。
 */
const BUILTIN_PER_DOMAIN = 4
/**
 * 用户自配动态反代域名（如 `proxyip.cmliussss.net` 等多 A 记录池）单域名最多提取的 IP 数。
 *
 * 公开 ProxyIP 域名单次常返回 14~50 个 A 记录且质量参差；早前复用 `BUILTIN_PER_DOMAIN = 4`
 * 会硬截掉 70%~92% 候选，关闭内置表时整个反代池仅剩 4 个 IP。放宽到 16 既覆盖足够冗余，
 * 又避免单条域名塞爆滑动窗口。
 */
export const USER_PER_DOMAIN = 16

/**
 * 反代入口的**每批并发数**（= 一个并发窗口的宽度）。
 *
 * 反代入口的质量参差（同一域名下有的通有的不通），
 * 所以**不能只取少数几个** —— 实测：
 *   53 个候选一次性并发 → 成功率 70%
 *   只取前 8 个并发     → 成功率 40%（备选太少，命中概率低）
 *
 * 正确做法是**分批**：每批并发若干个，批内竞速、批间串行，
 * 下一批在前一批全失败时才发起。这样既覆盖全部入口，
 * 又不会一次性几十个连接同时打出去。
 *
 * ## ⚠️ 一批 = 一个并发窗口，**不能超过平台上限**
 *
 * Workers **单请求同时出站 TCP 连接上限是 6 条**。
 * 这里的一批会被 `dial.ts` 直接放进同一个竞速池，因此批次大小必须 ≤ 6：
 * 原先取 8 时，一批 8 条加上直连/优选候选会同时发起 10 条以上，
 * 超出上限的连接立刻抛错 —— 候选被白白浪费，
 * `onFailure` 分级诊断里混进假失败，用户侧表现为偶发
 *「明明有可用候选却失败」（详见 `dial.ts` 的 `MAX_SIMULTANEOUS_CONNECTS`）。
 *
 * ⚠️ **不要再往上调大**：这是并发窗口宽度，不是「子请求预算的余量」。
 * 子请求预算（免费计划 50 次/调用）由内置域名精选（`RELAY_DOMAIN_LIMIT`）
 * 与跳过 TXT 控制，与这里是两个独立约束（连接数上限 6 条，子请求上限 50 次）。
 *
 * ⚠️ `collectRelayEndpoints` 的 fetch 并发**不**受这个常量约束 ——
 * 那是 fetch 子请求，不占出站 TCP 连接名额，不要顺手把它一起调小。
 */
export const RELAY_BATCH_SIZE = 6

/**
 * 单次出站选取几个内置反代入口。
 *
 * ⚠️ 内置表已经是**固定 IP**，不需要 DoH 解析 —— 所以这里的上限不再受
 * 「子请求预算」约束（早前 14 个域名全解析要 42+ 次 DoH，才压到 3 个）。
 *
 * 取**全表**（24 个）：内置表本身就是按实测质量排好序的冗余池，
 * 固定 IP 会随时间失效，只取前 6 个会让后 18 个永远轮不到 ——
 * Cloudflare 网段目标（如 x.com → 172.66.x）完全依赖反代，
 * 表头几个 IP 一旦失效，整个目标就长期不可用。
 *
 * ## 为什么全表不会顶穿「单请求 6 条并发出站」
 *
 * `dial.ts` 的 `tryRelayInBatches` 用 `RELAY_BATCH_SIZE = 6` 把候选**分批**：
 * 批内最多 6 条并发竞速，一批全失败才发下一批，同时连接数始终 ≤ 6。
 * 表头优先的顺序不变 → 前 6 个仍是最先尝试的一批，出口 IP 保持稳定
 * （不会像随机/域名竞速那样让同一会话的请求来自不同出口）。
 *
 * 固定 IP 零 DoH 子请求，扩大候选只增加「前几批全失败」时的串行重试轮数，
 * 且 `attemptOf` 有总预算 deadline 兜底，不会无限拖。
 */
export const RELAY_DOMAIN_LIMIT = BUILTIN_RELAY_DOMAINS.length

/**
 * 单个入口的解析结果缓存（ms）。
 *
 * ⚠️ **必须短**：入口域名指向的是**动态轮换的 IP 池**，
 * 每次解析返回的是**当时可用**的一批 IP。
 * 缓存 5 分钟会拿到已失效的 IP —— 实测这是 CF 网段目标成功率上不去的主因之一。
 */
const CACHE_TTL_MS = 30 * 1000

/**
 * 解析缓存的条数上限。
 *
 * 原实现只在 `get` 命中时判过期、从不清理，不同入口域名（用户自配、
 * 动态轮换域名）持续写入会让 Map 无限增长。TTL 只保证「读不到旧值」，
 * 不保证「旧条目被释放」—— 条数上限要单独兜住。
 */
const CACHE_MAX_ENTRIES = 256

interface CacheEntry {
  at: number
  ips: RelayEndpoint[]
}

const cache = new Map<string, CacheEntry>()
const RELAY_CACHE_PRUNE_INTERVAL_MS = 30_000
let lastRelayCachePruneAt = 0

/** 写入前惰性清理：容量接近上限或距上次清扫超 30s 才扫全表，日常写入 O(1) */
function pruneRelayCache(now: number): void {
  if (cache.size >= CACHE_MAX_ENTRIES || now - lastRelayCachePruneAt >= RELAY_CACHE_PRUNE_INTERVAL_MS) {
    lastRelayCachePruneAt = now
    for (const [k, entry] of cache) {
      if (now - entry.at >= CACHE_TTL_MS) cache.delete(k)
    }
  }
  while (cache.size >= CACHE_MAX_ENTRIES) {
    const oldest = cache.keys().next().value
    if (oldest === undefined) break
    cache.delete(oldest)
  }
}

/** 同步解析 IP 字面量反代入口；若为域名返回 null（由异步 DoH 处理） */
function parseStaticRelayLiteral(text: string, defaultPort: number): RelayEndpoint | null {
  let hostPart = text
  let port = defaultPort
  const colonCount = (text.match(/:/g) ?? []).length
  if (colonCount === 1) {
    const m = /^(.*):(\d{1,5})$/.exec(text)
    if (m) {
      hostPart = m[1]!
      const n = Number(m[2])
      if (!Number.isInteger(n) || n < 1 || n > 65535) return null
      port = n
    }
  } else if (colonCount > 1 && text.startsWith('[')) {
    const m = /^\[([^\]]+)\](?::(\d{1,5}))?$/.exec(text)
    if (!m) return null
    hostPart = m[1]!
    if (m[2] !== undefined) {
      const n = Number(m[2])
      if (!Number.isInteger(n) || n < 1 || n > 65535) return null
      port = n
    }
  }
  if (isIpv4(hostPart) || isIpv6(hostPart)) {
    return {
      ip: hostPart,
      port: Number.isInteger(port) && port >= 1 && port <= 65535 ? port : defaultPort,
      label: text,
    }
  }
  return null
}

/**
 * 解析一条入口配置。
 *
 * 支持三种写法：
 *   - `1.2.3.4`            → 单个 IP，端口取默认
 *   - `1.2.3.4:8443`       → IP + 端口
 *   - `example.com`        → 域名（走 DoH 解析，取前 N 个 IP）
 *
 * `opts.skipTxt`：内置反代域名没有 TXT 记录，跳过可省 3 次/域名的子请求。
 */
export async function resolveRelayEntry(
  entry: string,
  defaultPort = 443,
  perDomain = BUILTIN_PER_DOMAIN,
  opts: { skipTxt?: boolean; deadline?: number; timeoutMs?: number } = {}
): Promise<RelayEndpoint[]> {
  const text = entry.trim()
  if (!text) return []

  const key = `${text}:${defaultPort}:${perDomain}`
  const hit = cache.get(key)
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.ips

  // IP 字面量：直接用，不做解析
  //
  // ⚠️ 端口切分必须避开 IPv6：`2606:4700::1` 里有多个冒号，
  // 按最后一个冒号切会得到 host=`2606:4700:`、port=`1`（错的）。
  // 规则：只有当冒号**恰好一个**时才可能是「host:port」；
  // 多个冒号一律整体当 IPv6（IPv6 带端口要写成 `[addr]:port`）。
  let hostPart = text
  let port = defaultPort
  const colonCount = (text.match(/:/g) ?? []).length
  if (colonCount === 1) {
    const m = /^(.*):(\d{1,5})$/.exec(text)
    if (m) {
      hostPart = m[1]!
      const n = Number(m[2])
      if (!Number.isInteger(n) || n < 1 || n > 65535) return []
      port = n
    }
  } else if (colonCount > 1 && text.startsWith('[')) {
    // [IPv6]:port 或无端口的 [IPv6]
    const m = /^\[([^\]]+)\](?::(\d{1,5}))?$/.exec(text)
    if (!m) return []
    hostPart = m[1]!
    if (m[2] !== undefined) {
      const n = Number(m[2])
      if (!Number.isInteger(n) || n < 1 || n > 65535) return []
      port = n
    }
  }

  let out: RelayEndpoint[] = []
  if (isIpv4(hostPart) || isIpv6(hostPart)) {
    out = [{
      ip: hostPart,
      port: Number.isInteger(port) && port >= 1 && port <= 65535 ? port : defaultPort,
      label: text,
    }]
  } else {
    try {
      const resolved = await resolveEndpointIps(hostPart, port, {
        skipTxt: opts.skipTxt ?? true,
        deadline: opts.deadline,
        timeoutMs: opts.timeoutMs,
        // 打通 relay.ts 的 30s 短缓存：不再被 doh.ts 默认 5 分钟正缓存架空
        maxCacheAgeMs: CACHE_TTL_MS,
      })
      out = resolved
        // 反代入口绝不能是 Cloudflare 自家 Anycast IPv4（Worker 连回必撞 TCP Loop）
        .filter((r) => !isCloudflareIpv4(r.hostname))
        .slice(0, perDomain)
        .map((r) => ({
          ip: r.hostname,
          port: r.port,
          label: `${hostPart} → ${r.hostname}`,
        }))
    } catch {
      out = []
    }
  }

  if (out.length > 0) {
    const now = Date.now()
    pruneRelayCache(now)
    cache.set(key, { at: now, ips: out })
  }
  return out
}

/** 反代入口池配置 */
export interface RelayPoolOptions {
  /** 用户自配的入口（换行 / 逗号 / 分号分隔，每行一条） */
  userEntries?: string
  /** 是否启用内置入口表 */
  useBuiltin?: boolean
  /**
   * 是否允许低频拉取在线精选反代清单（默认 true，随 useBuiltin 一起关闭）。
   * 单测可通过传 `false` 或 `feedUrl` 隔离网络。
   */
  useRemoteFeed?: boolean
  /** 覆盖动态反代清单 URL（留空使用内置精选清单） */
  feedUrl?: string
  /** 每个域名取几个 IP */
  perDomain?: number
  /** 单次解析超时（ms） */
  timeoutMs?: number
  /** 内置表最多选取几个域名（默认 RELAY_DOMAIN_LIMIT，按地区精选） */
  domainLimit?: number
  /** 整体截止时间（epoch ms）—— 把反代解析纳入拨号总预算 */
  deadline?: number
}

/**
 * 按表顺序精选内置反代入口（**纯函数**，便于测试）。
 *
 * 内置表是固定 IP，没有地区信息 —— 顺序本身就是实测质量排序，
 * 从表头取即「当前地区优先」的替代：确定性、出口稳定。
 * 默认取全表，由 `dial.ts` 分批串行消费（见 `RELAY_DOMAIN_LIMIT` 注释）。
 * （2026-11-08 起删除了按 colo 的地区排序分支：固定 IP 无地区可分，
 * 留着只会让「当前地区 2 个 / 备用 1 个」这类分支长期走不到。）
 *
 * @param limit 最多取几个（默认 `RELAY_DOMAIN_LIMIT`）
 * @param table 候选表（默认内置表；测试可注入）
 */
export function selectRelayDomains(
  limit: number = RELAY_DOMAIN_LIMIT,
  table: readonly string[] = BUILTIN_RELAY_DOMAINS
): string[] {
  return table.slice(0, Math.max(0, limit))
}

/**
 * 按目标域名稳定地选一个反代入口下标（FNV-1a，纯函数）。
 *
 * ## 为什么必须「稳定」而不是「竞速挑最快」
 *
 * 反代是第三方按 SNI 转发的服务器，**出口 IP 就是它的 IP**。
 * 有登录态 / 会做 Bot 判定的站点会把出口 IP 绑进会话：
 * 同一会话的请求一会儿从这个 IP 来、一会儿从那个 IP 来，会被判成
 * 机器人或会话劫持 —— 真机表现就是「有时能打开，刷新一下又 403 / 掉线」。
 *
 * 竞速（谁先连上用谁）天然会让赢家随网络抖动变化，即使候选是固定 IP
 * 也照样漂移。所以用**目标名做稳定哈希**，让同一域名在全球任意 isolate
 * 都落到同一个入口：无状态、无需 KV、跨机房一致。
 *
 * 注意：粘性只保证「出口稳定」，不保证「这个出口当前没被目标站拉黑」。
 * 入口失效时由 `dialRelay` 回退到全表分批兜底，并在下一次请求重新哈希。
 */
export function stableRelayIndex(target: string, count: number): number {
  if (count <= 0) return 0
  return fnv1a32(String(target ?? '').toLowerCase()) % count
}

/**
 * 按「目标名的稳定哈希环」排序反代候选（纯函数，便于测试）。
 *
 * ## 为什么必须是**环**，而不是 `hash % count`
 *
 * 反代入口的出口 IP 就是入口自身的 IP。有会话态的站点会把出口 IP 绑进会话：
 * 同一会话的请求一会儿从这个 IP 出去、一会儿从那个 IP 出去，会被判成机器人
 * （真机表现：同样的请求偶发成功，刷新一次就 403 / 掉登录）。
 * Google 自有域名因此完全不走反代（见 `prefersDirectOutbound`）。
 *
 * 而动态反代清单由 CI **每天重排重选**（头部 IP 每天变），
 * 若用「表内下标哈希」，**清单任何一次增删都会让同一域名的出口整体漂移**。
 * 哈希环把候选按「自身的哈希」排成环、取环上第一个 ≥ 目标哈希的候选：
 * 增删一条只会影响「本来选中它」的那一小部分域名，其余完全不动 ——
 * 出口跨清单版本保持稳定。
 *
 * ## 顺序约定
 *
 * 1. 该域名**上次真正成功的入口**排第一（`relaySuccessFor` 的记忆）——
 *    它已经证明过能通，且复用同一个出口才谈得上会话稳定；
 * 2. 其余按哈希环从目标哈希起顺时针排列（确定性，与清单顺序无关）。
 *
 * @param candidates 候选入口（顺序无所谓，函数自己排序）
 * @param hostname 目标域名（大小写不敏感）
 * @param remembered 该域名上次成功的入口（可选）
 */
function orderSingleRelayTier<T extends { ip: string; port: number }>(
  candidates: readonly T[],
  hostname: string,
  remembered?: { ip: string; port: number }
): T[] {
  if (candidates.length <= 1) return [...candidates]
  const keyOf = (e: { ip: string; port: number }): string => `${e.ip}:${e.port}`
  const target = fnv1a32(String(hostname ?? '').toLowerCase())
  // 环上位置：以「候选自身哈希」为键，按 (h - target) 的环形距离升序。
  const ring = candidates
    .map((entry) => ({ entry, delta: (fnv1a32(keyOf(entry)) - target) >>> 0 }))
    .sort((a, b) => a.delta - b.delta)
    .map((x) => x.entry)
  if (!remembered) return ring
  const rememberedKey = `${remembered.ip}:${remembered.port}`
  const idx = ring.findIndex((e) => keyOf(e) === rememberedKey)
  if (idx <= 0) return ring
  return [ring[idx]!, ...ring.slice(0, idx), ...ring.slice(idx + 1)]
}

export function orderRelayCandidatesFor<
  T extends { ip: string; port: number; tier?: 'user' | 'builtin' },
>(
  candidates: readonly T[],
  hostname: string,
  remembered?: { ip: string; port: number }
): T[] {
  if (candidates.length <= 1) return [...candidates]
  // 用户自配入口（tier='user'）严格优先于内置/动态兜底表：
  // 先在用户池内走哈希环与成功记忆，用户池全部排完后才轮到内置兜底池，
  // 防止「自配反代入口」被内置 30+ 条 IP 的混合哈希环稀释淹没。
  let hasUser = false
  let hasBuiltin = false
  for (const c of candidates) {
    if (c.tier === 'user') hasUser = true
    else hasBuiltin = true
    if (hasUser && hasBuiltin) break
  }
  if (hasUser && hasBuiltin) {
    const userGroup = candidates.filter((c) => c.tier === 'user')
    const builtinGroup = candidates.filter((c) => c.tier !== 'user')
    return [
      ...orderSingleRelayTier(userGroup, hostname, remembered),
      ...orderSingleRelayTier(builtinGroup, hostname, remembered),
    ]
  }
  return orderSingleRelayTier(candidates, hostname, remembered)
}

/** FNV-1a 32 位（无符号）。与 `stableRelayIndex` 同一算法，便于对照。 */
function fnv1a32(text: string): number {
  let h = 2166136261
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i)
    h = Math.imul(h, 16777619)
  }
  return h >>> 0
}

/**
 * 汇总所有可用的反代入口。
 *
 * 顺序：**用户自配优先**（用户明确指定的更可信），其次内置表。
 *
 * ⚠️ 固定 IP 不需要 DoH，取全表也**不消耗子请求**：
 * 早前域名表 14 个域名 × TXT+A ≈ 56~84 次子请求，会顶穿 Worker 50 次/调用
 * 上限（真机实测 CF 网段目标 100% 报 "Too many subrequests"），才必须精选。
 * 现在表内全是 IP 字面量，`resolveRelayEntry` 直接返回、零网络开销，
 * 所以可以把 24 条冗余全部交给 `dial.ts` 分批兜底。
 */
const BUILTIN_STATIC_SET = new Set<string>(BUILTIN_RELAY_DOMAINS)

export async function collectRelayEndpoints(options: RelayPoolOptions = {}): Promise<RelayEndpoint[]> {
  const builtinPerDomain = options.perDomain ?? BUILTIN_PER_DOMAIN
  const userPerDomain = options.perDomain ?? USER_PER_DOMAIN
  const out: RelayEndpoint[] = []
  const seen = new Set<string>()

  const push = (items: RelayEndpoint[], tier: 'user' | 'builtin'): void => {
    for (const item of items) {
      const key = `${item.ip}:${item.port}`
      if (seen.has(key)) continue
      seen.add(key)
      out.push(item.tier ? item : { ...item, tier })
    }
  }

  // 1) 用户自配入口（严格优先）—— 静态 IP 同步直通、只对域名发异步 DoH，且提前去重
  const userText = (options.userEntries ?? '').trim()
  const rawUserEntries = userText
    ? userText
        .split(/[\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean)
    : []

  // 2) 内置入口表：按表顺序取前 N 个
  const useBuiltin = options.useBuiltin !== false
  const domainLimit = options.domainLimit ?? RELAY_DOMAIN_LIMIT
  const domains = useBuiltin ? selectRelayDomains(domainLimit) : []

  // ⚠️ mergeConfig 在 useBuiltinRelay=true 时会把出厂 9 条 IP 拼进 config.relayPool。
  // 这里把与 BUILTIN_RELAY_DOMAINS 相同的行识别回 builtin 层，确保用户自己填写的入口
  // （如自配反代域名或自建 VPS IP）独占 `tier: 'user'`、严格排在内置池之前。
  const seenEntryText = new Set<string>()
  const userResolved: Array<RelayEndpoint[] | Promise<RelayEndpoint[]>> = []
  const mergedFactoryResolved: Array<RelayEndpoint[] | Promise<RelayEndpoint[]>> = []
  let needAsync = false
  for (const entry of rawUserEntries) {
    if (seenEntryText.has(entry)) continue
    seenEntryText.add(entry)
    const isMergedFactory = useBuiltin && BUILTIN_STATIC_SET.has(entry)
    const targetBucket = isMergedFactory ? mergedFactoryResolved : userResolved
    const staticEp = parseStaticRelayLiteral(entry, 443)
    if (staticEp) {
      targetBucket.push([staticEp])
    } else {
      needAsync = true
      targetBucket.push(
        resolveRelayEntry(entry, 443, userPerDomain, {
          skipTxt: true,
          deadline: options.deadline,
          timeoutMs: options.timeoutMs,
        })
      )
    }
  }

  // 远程动态精选清单策略：
  //   - useRemoteFeed === false 或 useBuiltin === false：绝不拉取；
  //   - useRemoteFeed === true：按调用方显式要求主动拉取；
  //   - useRemoteFeed === undefined（线上默认）：仅在用户未自配任何反代入口时主动并行拉取；
  //     若用户已自配反代入口（如固定 IP 或自配域名），默认跳过主动拉取远程清单（避免冷启动白发
  //     CDN 子请求与消耗 CPU），仅在所有用户入口全部解析失败时才懒加载兜底，平时由内存内置 9 条静态 IP 兜底。
  const hasUserCustomEntries = userResolved.length > 0
  const allowRemoteFeed = useBuiltin && options.useRemoteFeed !== false
  const wantEagerRemoteFeed =
    allowRemoteFeed && (options.useRemoteFeed === true || !hasUserCustomEntries)

  const builtinResolved: Array<RelayEndpoint[] | Promise<RelayEndpoint[]>> = []
  for (const domain of domains) {
    if (seenEntryText.has(domain)) continue
    seenEntryText.add(domain)
    const staticEp = parseStaticRelayLiteral(domain, 443)
    if (staticEp) {
      builtinResolved.push([staticEp])
    } else {
      needAsync = true
      builtinResolved.push(
        resolveRelayEntry(domain, 443, builtinPerDomain, {
          skipTxt: true,
          deadline: options.deadline,
          timeoutMs: options.timeoutMs,
        })
      )
    }
  }

  // 并行解析域名与拉取动态精选清单；全为静态 IP 且无需远程清单时零多余网络开销
  const [userBatches, mergedFactoryBatches, builtinBatches, eagerDynamicFeed] = await Promise.all([
    needAsync ? Promise.all(userResolved) : Promise.resolve(userResolved as RelayEndpoint[][]),
    needAsync ? Promise.all(mergedFactoryResolved) : Promise.resolve(mergedFactoryResolved as RelayEndpoint[][]),
    needAsync ? Promise.all(builtinResolved) : Promise.resolve(builtinResolved as RelayEndpoint[][]),
    wantEagerRemoteFeed ? fetchDynamicRelayFeed(options.feedUrl, options.deadline) : Promise.resolve([]),
  ])

  // 顺序：
  //   1. 用户自配入口（tier='user'，最高优先级）
  //   2. 动态精选清单（tier='builtin'，仅未自配或自配全部解析失败时懒拉取；命中内存缓存时零网络开销）
  //   3. 内置静态表兜底（tier='builtin'，零子请求保证随时有可用入口）
  for (const b of userBatches) push(b, 'user')
  let dynamicFeed = eagerDynamicFeed
  if (out.length === 0 && allowRemoteFeed && !wantEagerRemoteFeed) {
    dynamicFeed = await fetchDynamicRelayFeed(options.feedUrl, options.deadline)
  }
  if (dynamicFeed.length > 0) push(dynamicFeed, 'builtin')
  for (const b of mergedFactoryBatches) push(b, 'builtin')

  const depth = builtinBatches.reduce((m, b) => Math.max(m, b.length), 0)
  for (let round = 0; round < depth; round++) {
    for (const b of builtinBatches) {
      if (round < b.length) push([b[round]!], 'builtin')
    }
  }

  return out
}

/** 清空解析缓存（测试用） */
export function clearRelayCache(): void {
  cache.clear()
  lastRelayCachePruneAt = 0
  remoteFeedCache = null
}

/** 当前缓存条数（测试用：验证条数上限与 FIFO 淘汰） */
export function relayCacheSize(): number {
  return cache.size
}
