/**
 * 边缘机房探测（反代入口在当前边缘到底有几条能握手）。
 *
 * ## 为什么在运行时探测，而不是写死地区/机房假设
 *
 * 反代入口是第三方 VPS。同一批入口在不同边缘机房的握手结果差别很大：
 * 有的边缘握手成功率接近 100%，有的边缘几乎全被 TLS 致命告警或超时拒绝。
 * 「当前边缘到底有几条可用入口」只能按机房实测，任何写死的地区表都会
 * 在一部分边缘上过度保守、在另一部分边缘上过度激进。
 *
 * ## 为什么这条探测可以不消耗用户配额
 *
 * Worker 的 `connect()` 不能连回 Cloudflare 自家 Anycast 地址（`TCP Loop detected`），
 * 但反代入口是第三方 IP，由它按 SNI 转发到 Cloudflare —— 请求不是从 Cloudflare
 * 边缘出去。因此经反代入口取 `GET /cdn-cgi/trace` 能拿到「这个入口落在哪个边缘」，
 * 同时证明这条入口确实能完成 TLS 握手并转发 HTTP。
 *
 * 探测结果只在 isolate 内存里缓存（默认 30 分钟），且按边缘分别缓存。
 */
import { getConnect } from './dial'
import { orderRelayCandidatesFor } from './relay'

/** 探测目标的默认 SNI（任意 Cloudflare 自营站点都可以，这里选最简短的）。 */
const DEFAULT_TRACE_SNI = 'www.cloudflare.com'
/** 探测路径（`/cdn-cgi/trace` 返回纯文本键值对）。 */
const TRACE_PATH = '/cdn-cgi/trace'
/** 单条入口的握手 + 首字节预算（ms）。 */
const TRACE_ATTEMPT_TIMEOUT_MS = 4000
/** 每个边缘最多并发几条探测连接（出站上限是 6）。 */
const TRACE_BATCH_SIZE = 6
/** 每个边缘最多探测几条入口（超出部分按哈希环顺序继续排队，不参与本次探测）。 */
const TRACE_MAX_ENTRIES = 12
/** 探测结果缓存时长（ms）。 */
const TRACE_TTL_MS = 30 * 60 * 1000
/** 失败结果的缓存时长（ms）：入口抖动很常见，不要每条探测请求都重探。 */
const TRACE_FAIL_TTL_MS = 5 * 60 * 1000
/** 缓存的最大边缘数（防内存无界）。 */
const TRACE_MAX_COLOS = 32

export interface RelayTraceProbe {
  /** 探测发生的边缘机房（请求侧的 `request.cf.colo`，不可用时为空串） */
  colo: string
  /** 完成 TLS 握手且首字节正常的入口数 */
  reachable: number
  /** 本次参与探测的入口数 */
  probed: number
  /** 拿到 trace 的入口（`ip:port`） */
  entries: string[]
  /** 这些入口落到的边缘机房（去重） */
  colos: string[]
  /** 是否命中缓存（命中时不会产生任何出站请求） */
  cached: boolean
  /** 结果生成时间（ISO） */
  at: string
}

interface CacheEntry {
  at: number
  value: RelayTraceProbe
}

const cache = new Map<string, CacheEntry>()
const inflight = new Map<string, Promise<RelayTraceProbe>>()

const NL = String.fromCharCode(10)
const CRLF = String.fromCharCode(13, 10)

/** 清空缓存（测试用）。 */
export function clearRelayTraceCache(): void {
  cache.clear()
  inflight.clear()
}

function sanitizeSni(sni: string): string {
  const cleaned = String(sni ?? '').trim()
  if (!cleaned || /[\r\n\s\u0000-\u001f\u007f]/.test(cleaned) || cleaned.length > 253) {
    return DEFAULT_TRACE_SNI
  }
  return cleaned
}

function sanitizePath(path: string): string {
  const cleaned = String(path ?? '').trim()
  if (!cleaned || !cleaned.startsWith('/') || /[\r\n\s\u0000-\u001f\u007f]/.test(cleaned)) {
    return TRACE_PATH
  }
  return cleaned
}

async function raceWithTimeout<T>(promise: Promise<T>, ms: number, message: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | null = null
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(message)), Math.max(1, ms))
      }),
    ])
  } finally {
    if (timer) clearTimeout(timer)
  }
}

function parseTrace(text: string): { colo: string; ip: string; loc: string } {
  const out = { colo: '', ip: '', loc: '' }
  for (const raw of String(text ?? '').split(NL)) {
    const i = raw.indexOf('=')
    if (i <= 0) continue
    const key = raw.slice(0, i).trim()
    const value = raw.slice(i + 1).trim()
    if (key !== 'colo' && key !== 'ip' && key !== 'loc') continue
    out[key] = value
  }
  return out
}

/** 经一条反代入口取一次 trace；失败返回 null（不抛错，消除全局状态竞态/泄漏与 CRLF 注入，M-19）。 */
async function probeOne(
  ip: string,
  port: number,
  deadline: number,
  traceSni: string,
  wantPath: string
): Promise<{ colo: string; ip: string; loc: string } | null> {
  let socket: { close(): Promise<void> } | null = null
  let readTimer: ReturnType<typeof setTimeout> | null = null
  try {
    const connect = await getConnect()
    const budget = Math.max(500, Math.min(TRACE_ATTEMPT_TIMEOUT_MS, deadline - Date.now()))
    const raw = connect(
      { hostname: ip, port },
      { secureTransport: 'starttls', expectedServerHostname: traceSni }
    )
    socket = raw as unknown as { close(): Promise<void> }
    await raceWithTimeout(
      (raw as unknown as { opened: Promise<unknown> }).opened,
      budget,
      `tcp ${ip}`
    )
    const started = Date.now()
    const secure = (raw as unknown as {
      startTls?(options?: { expectedServerHostname?: string }): {
        readable: ReadableStream<Uint8Array>
        writable: WritableStream<Uint8Array>
        opened: Promise<unknown>
        close(): Promise<void>
      }
    }).startTls?.({ expectedServerHostname: traceSni })
    if (!secure) return null
    socket = secure
    const remaining = Math.max(500, budget - (Date.now() - started))
    await raceWithTimeout(secure.opened, remaining, 'starttls timeout')

    const writer = secure.writable.getWriter()
    try {
      await writer.write(
        new TextEncoder().encode(
          `GET ${wantPath} HTTP/1.1${CRLF}Host: ${traceSni}${CRLF}User-Agent: Mozilla/5.0${CRLF}Accept: text/plain${CRLF}Connection: close${CRLF}${CRLF}`
        )
      )
    } finally {
      try {
        writer.releaseLock()
      } catch {
        /* 已释放 */
      }
    }

    const reader = secure.readable.getReader()
    let text = ''
    const decoder = new TextDecoder()
    readTimer = setTimeout(() => {
      try {
        void secure.close()
      } catch {
        /* 已关闭 */
      }
    }, Math.max(500, Math.min(TRACE_ATTEMPT_TIMEOUT_MS, remaining)))
    try {
      for (;;) {
        const { value, done } = await reader.read()
        if (done) break
        if (value?.byteLength) text += decoder.decode(value, { stream: true })
        if (text.includes('colo=') || text.length > 16384) break
      }
    } finally {
      try {
        reader.releaseLock()
      } catch {
        /* 已释放 */
      }
    }

    const body = text.indexOf(CRLF + CRLF)
    const parsed = parseTrace(body >= 0 ? text.slice(body + 4) : text)
    if (wantPath !== TRACE_PATH) return text.length > 0 ? { ...parsed, colo: parsed.colo || 'ANY' } : null
    return parsed.colo ? parsed : null
  } catch {
    return null
  } finally {
    if (readTimer) clearTimeout(readTimer)
    if (socket) {
      try {
        void Promise.resolve(socket.close()).catch(() => undefined)
      } catch {
        /* 已关闭 */
      }
    }
  }
}

/**
 * 探测当前边缘可达的反代入口（并发分批，结果按边缘缓存 30 分钟）。
 *
 * @param entries 候选入口（顺序无所谓，内部按哈希环重排保证跨 isolate 一致）
 * @param edgeColo 请求侧的边缘机房（`request.cf.colo`），仅用于缓存分桶与展示
 */
export async function probeRelayTrace(
  entries: readonly { ip: string; port: number }[],
  edgeColo = '',
  sni = '',
  path = ''
): Promise<RelayTraceProbe> {
  const traceSni = sanitizeSni(sni)
  const wantPath = sanitizePath(path)
  const coloKey = String(edgeColo ?? '').trim().toUpperCase()
  const bucket = `${coloKey || 'UNK'}|${traceSni}|${wantPath}`
  const now = Date.now()
  const hit = cache.get(bucket)
  if (hit) {
    const ttl = hit.value.reachable > 0 ? TRACE_TTL_MS : TRACE_FAIL_TTL_MS
    if (now - hit.at < ttl) return { ...hit.value, cached: true }
  }
  const running = inflight.get(bucket)
  if (running) return await running
  const run = (async (): Promise<RelayTraceProbe> => {
    const candidates = orderRelayCandidatesFor(entries, traceSni).slice(0, TRACE_MAX_ENTRIES)
    const okEntries: string[] = []
    const colos = new Set<string>()
    const deadline = Date.now() + TRACE_ATTEMPT_TIMEOUT_MS
    for (let i = 0; i < candidates.length; i += TRACE_BATCH_SIZE) {
      const batch = candidates.slice(i, i + TRACE_BATCH_SIZE)
      const results = await Promise.all(
        batch.map((e) => probeOne(e.ip, e.port, deadline, traceSni, wantPath))
      )
      for (let j = 0; j < batch.length; j += 1) {
        const r = results[j]
        if (!r) continue
        okEntries.push(`${batch[j]!.ip}:${batch[j]!.port}`)
        if (r.colo) colos.add(r.colo)
      }
    }
    return {
      colo: coloKey,
      reachable: okEntries.length,
      probed: candidates.length,
      entries: okEntries,
      colos: [...colos],
      cached: false,
      at: new Date().toISOString(),
    }
  })()
  inflight.set(bucket, run)
  try {
    const value = await run
    cache.set(bucket, { at: Date.now(), value })
    while (cache.size > TRACE_MAX_COLOS) {
      const oldest = cache.keys().next().value
      if (oldest === undefined) break
      cache.delete(oldest)
    }
    return value
  } finally {
    if (inflight.get(bucket) === run) inflight.delete(bucket)
  }
}