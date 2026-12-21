/**
 * XHTTP 入站处理（stream-one、packet-up、stream-up）
 *
 * 三种模式按路径受理：
 *   stream-one: 单请求全双工（POST /<path>[/]，Cloudflare 边缘最优一等公民）
 *   packet-up:  分包上行 + 流式下行（POST /<path>/<会话>/<seq> + GET /<path>/<会话>）
 *   stream-up:  流式上行 + 流式下行（POST /<path>/<会话> + GET /<path>/<会话>）
 *
 * 优化核心（见 docs/xhttp-optimization-plan.md）：
 *   - 2 的幂位图环形滑动窗口（SeqRingWindow, W=32）替代 Map，O(1) 乱序重组 + 严格越窗拒绝；
 *   - 零延迟 32 KiB 自适应聚包写出 + 消除 packet-up/stream-up 双重 .slice() 内存拷贝；
 *   - 均摊 O(1) 会话清扫 + O(1) 未鉴权槽位计数；
 *   - 统一 XhttpOutboundTunnel：首包留存、静默/早 EOF/TLS Fatal Alert 自动切反代、UDP/53 → DoH；
 *   - 下行 ByteLengthQueuingStrategy(128 KiB) + 精简 packet-up 200 ACK 响应头。
 */
import type { UserConfig } from '../types'
import {
  parseVlessBuffer,
  validateVlessHeader,
  vlessAuthFailed,
  VLESS_COMMAND_TCP,
  VLESS_COMMAND_UDP,
  type VlessHeader,
} from './vless'
import type { DialResult, ProxyEndpoint } from '../outbound/dial'
import { TrafficMeter } from '../budget'
import { readBodyLimited } from '../util'
import { handleStreamOne, type ExecutionContextLike } from './xhttp-stream-one'
import { readXhttpHeader } from './xhttp-header'
import { XhttpStreamUpload } from './xhttp-stream-up'
import {
  recordXhttpDiagnostics,
  XHTTP_COUNTERS,
} from './xhttp-diagnostics'
import {
  createIsolateMemoryLedger,
  PACKET_MAX_BUFFERED,
  SeqRingWindow,
  XHTTP_ISOLATE_MEMORY_BUDGET,
} from './xhttp-window'
import {
  buildDownlinkHeaders,
  buildPacketAckHeaders,
  buildVlessResponseHeader,
  createDownlinkQueuingStrategy,
  XhttpOutboundTunnel,
} from './xhttp-tunnel'

export {
  recordXhttpDiagnostics,
  recentXhttpDiagnostics,
  recentXhttpSessions,
  xhttpDiagnosticCounters,
} from './xhttp-diagnostics'

export interface XhttpResult {
  response: Response
  dialResult: DialResult
}

/* ------------------------------------------------------------------ */
/* 路径解析                                                            */
/* ------------------------------------------------------------------ */

export type XhttpRoute =
  | { kind: 'stream-one' }
  | { kind: 'packet-up'; sessionId: string; seq: number }
  | { kind: 'session'; sessionId: string }

function normalizeBase(base: string): string {
  const trimmed = String(base || '').trim()
  const withoutSlash = trimmed.replace(/\/+$/, '')
  return withoutSlash || '/'
}

/** 解析 XHTTP 请求路径；不匹配返回 null（外层返回中性页） */
export function parseXhttpRoute(pathname: string, baseValue: string | undefined): XhttpRoute | null {
  const base = normalizeBase(baseValue ?? '/xhttp')
  if (pathname === base || pathname === `${base}/`) return { kind: 'stream-one' }
  const prefix = base === '/' ? '/' : `${base}/`
  if (!pathname.startsWith(prefix)) return null
  const rest = pathname.slice(prefix.length)
  if (!rest) return null
  const parts = rest.split('/')
  if (parts.length === 1 && parts[0]) {
    if (/[\s\u0000-\u001f]/.test(parts[0]) || parts[0].length > SESSION_ID_MAX_CHARS) return null
    return { kind: 'session', sessionId: parts[0] }
  }
  if (parts.length === 2 && parts[0] && /^\d+$/.test(parts[1]!)) {
    if (/[\s\u0000-\u001f]/.test(parts[0]) || parts[0].length > SESSION_ID_MAX_CHARS) return null
    const seq = Number(parts[1])
    if (!Number.isSafeInteger(seq) || seq < 0 || seq > 1_000_000) return null
    return { kind: 'packet-up', sessionId: parts[0], seq }
  }
  return null
}

/** 是否是 XHTTP 受理路径（供路由层判断，含 stream-one 与会话路径） */
export function isXhttpPath(pathname: string, baseValue: string | undefined): boolean {
  return parseXhttpRoute(pathname, baseValue) !== null
}

/* ------------------------------------------------------------------ */
/* packet-up / stream-up 会话表（均摊 O(1) 清扫 + Isolate 32 MiB 账本） */
/* ------------------------------------------------------------------ */

interface XhttpSession {
  id: string
  mode: 'packet-up' | 'stream-up' | undefined
  streamUpload: XhttpStreamUpload | undefined
  closeWaiters: Array<(reason: unknown) => void>
  createdAt: number
  lastUploadAt: number
  lastDownlinkAt: number
  lastActivityAt: number
  header: VlessHeader | undefined
  countedPendingAssoc: boolean
  unauthReservedBytes: number
  headerWaiters: Array<(header: VlessHeader | null) => void>
  tunnel: XhttpOutboundTunnel | null
  window: SeqRingWindow
  pumpStarted: boolean
  signalResolve: (() => void) | null
  traffic: TrafficMeter
  downlinkStarted: boolean
  closed: boolean
  targetLabel: string
}

const XHTTP_SESSIONS = new Map<string, XhttpSession>()
const SESSION_ASSOCIATE_MS = 30_000
const SESSION_MAX = 100
const SESSION_ID_MAX_CHARS = 128
const SESSION_MAX_PENDING_ASSOC = 20
const SESSION_IDLE_MS = 10 * 60_000
const SWEEP_INTERVAL_MS = 5_000
/** packet-up 单 POST 上限（服务端宽容接纳至 10 MiB，订阅向客户端推荐 256~512 KiB） */
const PACKET_MAX_BYTES = 10 * 1024 * 1024
/** seq=0 认证前首包硬上限：256 KiB */
const UNAUTH_FIRST_CHUNK_MAX_BYTES = 256 * 1024
/** 未鉴权乱序 seq>=1 单包上限（512 KiB，覆盖客户端默认 scMaxEachPostBytes，防 4 包占满 32 MiB 账本） */
const UNAUTH_PENDING_CHUNK_MAX_BYTES = 512 * 1024
/** 全实例未鉴权乱序暂存总预算上限：4 MiB（保留 28 MiB 给已鉴权会话，H-16） */
const UNAUTH_GLOBAL_MEMORY_BUDGET = 4 * 1024 * 1024

/** Isolate 级 32 MiB 内存账本：packet-up / stream-up 窗口与首包留存共享上限 */
const xhttpLedger = createIsolateMemoryLedger(XHTTP_ISOLATE_MEMORY_BUDGET)
const sweepState = { at: 0 }
const pendingAssocState = { count: 0 }
const unauthBufferState = { bytes: 0 }

/** 供 /__diag 读取的 XHTTP 实时内存与会话水位 */
export function xhttpSessionStats(): {
  activeSessions: number
  pendingAssocCount: number
  retainedBytes: number
  maxRetainedBytes: number
} {
  return {
    activeSessions: XHTTP_SESSIONS.size,
    pendingAssocCount: pendingAssocState.count,
    retainedBytes: xhttpLedger.usedBytes,
    maxRetainedBytes: xhttpLedger.maxBytes,
  }
}

/** 仅用于测试隔离 */
export function clearXhttpSessions(): void {
  for (const [key, value] of XHTTP_SESSIONS) {
    closeSession(key, value)
  }
  XHTTP_SESSIONS.clear()
  xhttpLedger.reset()
  sweepState.at = 0
  pendingAssocState.count = 0
  unauthBufferState.bytes = 0
}

function isSessionIdle(session: XhttpSession, now: number): boolean {
  return (
    now - session.lastUploadAt > SESSION_IDLE_MS &&
    now - session.lastDownlinkAt > SESSION_IDLE_MS &&
    now - session.lastActivityAt > SESSION_IDLE_MS
  )
}

function isSessionReclaimable(session: XhttpSession, now: number): boolean {
  if (session.closed) return true
  if (session.header || session.tunnel || session.downlinkStarted) return false
  return now - session.createdAt > SESSION_ASSOCIATE_MS
}

/** 均摊 O(1) 惰性清扫：热路径 5 秒内不重复扫全表，容量吃紧时强制扫表 */
function sweepIdleSessions(now: number, force: boolean): void {
  if (!force && now - sweepState.at < SWEEP_INTERVAL_MS) return
  sweepState.at = now
  for (const [key, value] of XHTTP_SESSIONS) {
    if (
      value.closed ||
      isSessionIdle(value, now) ||
      (!value.header && now - value.createdAt > SESSION_ASSOCIATE_MS)
    ) {
      closeSession(key, value)
    }
  }
}

function getOrCreateSession(
  id: string,
  trafficLimitBytes: number,
  kind: 'upload' | 'downlink',
  authenticated: boolean
): XhttpSession | null {
  const now = Date.now()
  sweepIdleSessions(now, XHTTP_SESSIONS.size >= SESSION_MAX)

  const existing = XHTTP_SESSIONS.get(id)
  if (existing) {
    touchSession(existing, kind, now)
    return existing
  }

  if (XHTTP_SESSIONS.size >= SESSION_MAX) {
    for (const [key, value] of XHTTP_SESSIONS) {
      if (isSessionReclaimable(value, now)) {
        closeSession(key, value)
      }
    }
    if (XHTTP_SESSIONS.size >= SESSION_MAX) {
      return null
    }
  }

  // O(1) 判定未鉴权会话闸门（消除每请求全表计数）
  if (!authenticated && pendingAssocState.count >= SESSION_MAX_PENDING_ASSOC) {
    return null
  }

  const session: XhttpSession = {
    id,
    mode: undefined,
    streamUpload: undefined,
    closeWaiters: [],
    createdAt: now,
    lastUploadAt: now,
    lastDownlinkAt: now,
    lastActivityAt: now,
    header: undefined,
    countedPendingAssoc: true,
    unauthReservedBytes: 0,
    headerWaiters: [],
    tunnel: null,
    window: new SeqRingWindow(xhttpLedger, PACKET_MAX_BUFFERED),
    pumpStarted: false,
    signalResolve: null,
    traffic: TrafficMeter.forDataBudget(trafficLimitBytes / (1024 * 1024)),
    downlinkStarted: false,
    closed: false,
    targetLabel: '',
  }
  pendingAssocState.count += 1
  XHTTP_SESSIONS.set(id, session)
  return session
}

function touchSession(session: XhttpSession, kind: 'upload' | 'downlink', now: number): void {
  if (kind === 'upload') session.lastUploadAt = now
  else session.lastDownlinkAt = now
  session.lastActivityAt = now
}

function decrementPendingAssoc(session: XhttpSession): void {
  if (!session.countedPendingAssoc) return
  session.countedPendingAssoc = false
  pendingAssocState.count = Math.max(0, pendingAssocState.count - 1)
}

function releaseUnauthBudget(session: XhttpSession): void {
  if (session.unauthReservedBytes <= 0) return
  unauthBufferState.bytes = Math.max(0, unauthBufferState.bytes - session.unauthReservedBytes)
  session.unauthReservedBytes = 0
}

function closeSession(id: string, session: XhttpSession, reason: unknown = 'session closed'): void {
  if (session.closed) return
  session.closed = true
  decrementPendingAssoc(session)
  releaseUnauthBudget(session)

  for (const waiter of session.headerWaiters) {
    try {
      waiter(null)
    } catch {
      /* 已关闭 */
    }
  }
  session.headerWaiters = []
  session.signalResolve?.()
  session.signalResolve = null
  session.streamUpload?.stop()

  // 由拥有下行 GET I/O 上下文的 closeWaiters 关闭 tunnel（避免非 DO 跨请求关闭 socket，M-6）
  for (const resolve of session.closeWaiters) resolve(reason)
  session.closeWaiters = []

  session.window.clearAll()
  XHTTP_SESSIONS.delete(id)
}

function notifyChunk(session: XhttpSession): void {
  const resolve = session.signalResolve
  session.signalResolve = null
  resolve?.()
}

function waitForHeader(session: XhttpSession, timeoutMs: number): Promise<VlessHeader | null> {
  if (session.header) return Promise.resolve(session.header)
  if (session.closed) return Promise.resolve(null)
  return new Promise<VlessHeader | null>((resolve) => {
    const waiter = (header: VlessHeader | null): void => {
      clearTimeout(timer)
      resolve(header)
    }
    const timer = setTimeout(() => {
      const index = session.headerWaiters.indexOf(waiter)
      if (index >= 0) session.headerWaiters.splice(index, 1)
      resolve(null)
    }, timeoutMs)
    session.headerWaiters.push(waiter)
  })
}

function publishHeader(session: XhttpSession, header: VlessHeader): void {
  session.header = header
  decrementPendingAssoc(session)
  releaseUnauthBudget(session)
  const waiters = session.headerWaiters
  session.headerWaiters = []
  for (const waiter of waiters) {
    try {
      waiter(header)
    } catch {
      /* 已关闭 */
    }
  }
}

/* ------------------------------------------------------------------ */
/* 上行泵：滑动窗口 + 零延迟 32 KiB 聚包写出                           */
/* ------------------------------------------------------------------ */

async function pumpUplink(session: XhttpSession, tunnel: XhttpOutboundTunnel): Promise<void> {
  for (;;) {
    if (session.closed) break
    const batch = session.window.drainContiguous()
    if (batch) {
      if (batch.chunks > 1) {
        XHTTP_COUNTERS.coalescedBatches += 1
        XHTTP_COUNTERS.coalescedChunks += batch.chunks
      } else {
        XHTTP_COUNTERS.zeroCopyWrites += 1
      }

      if (batch.payload.byteLength === 0) {
        session.window.ackReleased(batch.rawBytes)
        session.streamUpload?.notify()
        continue
      }

      let wroteOk = false
      try {
        wroteOk = await tunnel.writeUplink(batch.payload)
      } catch (err) {
        session.window.ackReleased(batch.rawBytes)
        recordXhttpDiagnostics(
          session.targetLabel,
          { kind: 'relay-write', message: String(err), candidate: tunnel.endpoint },
          `XHTTP 写入目标失败：${String(err)}`
        )
        closeSession(session.id, session, err)
        throw err
      }
      // ⚠️ 必须在写出完成后才归还额度（审计 B1 / perf-4）：写入挂起期间该块仍占用堆内存
      session.window.ackReleased(batch.rawBytes)
      if (!wroteOk || session.closed) {
        closeSession(session.id, session, 'uplink stopped')
        break
      }
      session.streamUpload?.notify()
      continue
    }

    if (session.streamUpload?.done) break

    let resolveSignal: (() => void) | null = null
    const signal = new Promise<void>((resolve) => {
      resolveSignal = resolve
    })
    session.signalResolve = resolveSignal
    if (session.window.hasReady() || session.closed) {
      session.signalResolve = null
      continue
    }
    await signal
  }
}

/* ------------------------------------------------------------------ */
/* packet-up 短 POST 分包上行（零双重拷贝 + 精简 ACK 头）              */
/* ------------------------------------------------------------------ */

async function handlePacketUpChunk(
  request: Request,
  config: UserConfig,
  sessionId: string,
  seq: number
): Promise<Response | null> {
  XHTTP_COUNTERS.packetUpChunks += 1
  const trafficLimit = (config.dataBudgetMB || 0) * 1024 * 1024

  // seq === 0 必须先读取并完成 VLESS 鉴权，再创建会话（H-16 / M-5）：
  // 防止未鉴权 seq=0 绕过 SESSION_MAX_PENDING_ASSOC，并消除双 seq=0 并发竞态。
  if (seq === 0) {
    const existing = XHTTP_SESSIONS.get(sessionId)
    if (existing && (existing.closed || existing.mode === 'stream-up')) return null

    const declared = Number(request.headers.get('content-length') ?? '')
    if (Number.isFinite(declared) && declared > UNAUTH_FIRST_CHUNK_MAX_BYTES) {
      if (existing && !existing.header) closeSession(sessionId, existing, 'packet-too-large')
      recordXhttpDiagnostics(sessionId, { kind: 'packet-too-large', message: '分包超出上限', candidate: '' }, '分包超出上限')
      return null
    }

    const body = await readBodyLimited(request, UNAUTH_FIRST_CHUNK_MAX_BYTES)
    if (!body) {
      const cur = XHTTP_SESSIONS.get(sessionId)
      if (cur && !cur.header) closeSession(sessionId, cur, 'packet-too-large')
      recordXhttpDiagnostics(
        sessionId,
        { kind: 'packet-too-large', message: '分包超出上限或读取失败', candidate: '' },
        '分包超出上限或读取失败'
      )
      return null
    }

    const parsed = parseVlessBuffer(body, config.uuid)
    if (!parsed) {
      const mismatch = vlessAuthFailed(body, config.uuid)
      // 仅关闭尚未鉴权的会话；已鉴权会话不受伪造重复 seq=0 干扰（M-5）
      const cur = XHTTP_SESSIONS.get(sessionId)
      if (cur && !cur.header) closeSession(sessionId, cur, 'header-invalid')
      recordXhttpDiagnostics(
        sessionId,
        {
          kind: mismatch ? 'header-auth' : 'header-invalid',
          message: mismatch ? '凭据不匹配' : '协议头解析失败或认证未通过',
          candidate: '',
        },
        mismatch ? '认证失败（UUID 不匹配）' : '协议头解析失败（含错误 UUID）'
      )
      return null
    }

    const reject = validateVlessHeader(parsed.header)
    if (reject) {
      const cur = XHTTP_SESSIONS.get(sessionId)
      if (cur && !cur.header) closeSession(sessionId, cur, reject)
      recordXhttpDiagnostics(sessionId, { kind: 'header-unsupported', message: reject, candidate: '' }, '协议头不支持：' + reject)
      return null
    }

    const isTcp = parsed.header.command === VLESS_COMMAND_TCP
    const isUdpDns =
      parsed.header.command === VLESS_COMMAND_UDP &&
      config.udpDns === 'doh' &&
      parsed.header.port === 53
    if (!isTcp && !isUdpDns) {
      const cur = XHTTP_SESSIONS.get(sessionId)
      if (cur && !cur.header) closeSession(sessionId, cur, 'unsupported UDP')
      recordXhttpDiagnostics(sessionId, { kind: 'udp-unsupported', message: 'XHTTP 暂不支持非 DNS 的 UDP', candidate: '' }, 'UDP 命令不受支持')
      return null
    }

    const session = getOrCreateSession(sessionId, trafficLimit, 'upload', true)
    if (!session) {
      recordXhttpDiagnostics(sessionId, { kind: 'session-limit', message: '会话数已达上限', candidate: '' }, '会话数已达上限')
      return null
    }
    if (session.closed || session.mode === 'stream-up') return null
    if (!session.mode) {
      session.mode = 'packet-up'
      XHTTP_COUNTERS.packetUpSessions += 1
    }
    // 并发重传的合法 seq=0：不覆盖已发布 header/targetLabel，幂等返回 200 ACK（M-5）
    if (session.header) {
      return new Response(null, { status: 200, headers: buildPacketAckHeaders() })
    }

    publishHeader(session, parsed.header)
    session.targetLabel = `${parsed.header.hostname}:${parsed.header.port}`
    const rest = body.subarray(parsed.consumed)
    const payload =
      parsed.consumed > 0 && rest.byteLength > 0 && rest.byteLength * 2 < body.byteLength
        ? rest.slice()
        : rest

    const verdict = session.window.put(0, payload)
    if (verdict === 'duplicate') {
      return new Response(null, { status: 200, headers: buildPacketAckHeaders() })
    }
    if (verdict === 'out-of-window') {
      XHTTP_COUNTERS.outOfWindowRejects += 1
      closeSession(sessionId, session, 'out-of-window')
      recordXhttpDiagnostics(sessionId, { kind: 'seq-out-of-window', message: '分包序号越窗（seq=0）', candidate: '' }, '分包序号超出滑动窗口')
      return null
    }
    if (verdict === 'full') {
      closeSession(sessionId, session, 'pending-full')
      recordXhttpDiagnostics(sessionId, { kind: 'pending-full', message: '分包缓存已满', candidate: '' }, '分包缓存已满')
      return null
    }
    if (verdict === 'memory-full') {
      closeSession(sessionId, session, 'retain-full')
      recordXhttpDiagnostics(sessionId, { kind: 'retain-full', message: '暂存超限', candidate: '' }, '暂存超限')
      return null
    }

    notifyChunk(session)
    return new Response(null, { status: 200, headers: buildPacketAckHeaders() })
  }

  // seq >= 1 分包
  const session = getOrCreateSession(sessionId, trafficLimit, 'upload', false)
  if (!session) {
    recordXhttpDiagnostics(sessionId, { kind: 'session-limit', message: '会话数已达上限', candidate: '' }, '会话数已达上限')
    return null
  }
  if (session.closed) return null
  if (session.mode === 'stream-up') return null
  if (!session.mode) {
    session.mode = 'packet-up'
    XHTTP_COUNTERS.packetUpSessions += 1
  }

  const unauthenticated = !session.header
  const declared = Number(request.headers.get('content-length') ?? '')
  const limit = unauthenticated ? UNAUTH_PENDING_CHUNK_MAX_BYTES : PACKET_MAX_BYTES
  if (Number.isFinite(declared) && declared > limit) {
    recordXhttpDiagnostics(sessionId, { kind: 'packet-too-large', message: '分包超出上限', candidate: '' }, '分包超出上限')
    return null
  }

  // readBodyLimited 已返回全新独占 Uint8Array，后续入窗无需再做 body.slice() 拷贝
  const body = await readBodyLimited(request, limit)
  // await 期间会话可能已被关闭（closeSession 已释放窗口并从 Map 删除），必须二次检查防永久泄漏全局账本（C-5）
  if (session.closed || XHTTP_SESSIONS.get(sessionId) !== session) return null
  if (!body) {
    recordXhttpDiagnostics(
      sessionId,
      { kind: 'packet-too-large', message: '分包超出上限或读取失败', candidate: '' },
      '分包超出上限或读取失败'
    )
    return null
  }

  // 未鉴权乱序包受独立全局 4 MiB 上限约束，防止未鉴权 POST 耗尽 32 MiB Isolate 账本（H-16）
  const stillUnauth = !session.header
  if (stillUnauth && unauthBufferState.bytes + body.byteLength > UNAUTH_GLOBAL_MEMORY_BUDGET) {
    closeSession(sessionId, session, 'retain-full')
    recordXhttpDiagnostics(sessionId, { kind: 'retain-full', message: '未鉴权暂存超限', candidate: '' }, '未鉴权暂存超限')
    return null
  }

  const verdict = session.window.put(seq, body)
  if (verdict === 'duplicate') {
    return new Response(null, { status: 200, headers: buildPacketAckHeaders() })
  }
  if (verdict === 'out-of-window') {
    XHTTP_COUNTERS.outOfWindowRejects += 1
    closeSession(sessionId, session, 'out-of-window')
    recordXhttpDiagnostics(sessionId, { kind: 'seq-out-of-window', message: `分包序号越窗（seq=${seq}）`, candidate: '' }, '分包序号超出滑动窗口')
    return null
  }
  if (verdict === 'full') {
    closeSession(sessionId, session, 'pending-full')
    recordXhttpDiagnostics(sessionId, { kind: 'pending-full', message: '分包缓存已满', candidate: '' }, '分包缓存已满')
    return null
  }
  if (verdict === 'memory-full') {
    closeSession(sessionId, session, 'retain-full')
    recordXhttpDiagnostics(sessionId, { kind: 'retain-full', message: '暂存超限', candidate: '' }, '暂存超限')
    return null
  }

  if (stillUnauth && body.byteLength > 0) {
    session.unauthReservedBytes += body.byteLength
    unauthBufferState.bytes += body.byteLength
  }

  notifyChunk(session)
  return new Response(null, { status: 200, headers: buildPacketAckHeaders() })
}

/* ------------------------------------------------------------------ */
/* GET 下行长流（packet-up / stream-up 共用，BDP 字节级背压 + 自愈）    */
/* ------------------------------------------------------------------ */

async function handleSessionDownlink(
  request: Request,
  config: UserConfig,
  proxies: readonly ProxyEndpoint[],
  sessionId: string,
  ctx?: ExecutionContextLike
): Promise<Response | null> {
  const session = getOrCreateSession(sessionId, (config.dataBudgetMB || 0) * 1024 * 1024, 'downlink', false)
  if (!session || session.closed || session.downlinkStarted) return null
  session.downlinkStarted = true

  const headerReady = waitForHeader(session, SESSION_ASSOCIATE_MS)
  const sessionClosed = new Promise<unknown>((resolve) => {
    session.closeWaiters.push(resolve)
  })

  let cancelled = false
  let headerSent = false
  let output: ReadableStreamDefaultController<Uint8Array> | undefined
  let tunnel: XhttpOutboundTunnel | undefined
  let tunnelReady: Promise<boolean> | undefined

  const finish = (reason: unknown, mode: 'eof' | 'error' | 'cancel'): void => {
    if (cancelled) return
    cancelled = true
    request.signal.removeEventListener('abort', abort)
    closeSession(sessionId, session, reason)
    if (tunnel) {
      const closing = tunnel.close(reason)
      ctx?.waitUntil(closing)
    }
    if (mode === 'eof') {
      try {
        output?.close()
      } catch {
        /* 已关闭 */
      }
    } else if (mode === 'error') {
      try {
        output?.error(reason)
      } catch {
        /* 已关闭 */
      }
    }
  }

  const abort = (): void => finish(request.signal.reason, 'eof')
  request.signal.addEventListener('abort', abort, { once: true })
  if (request.signal.aborted) {
    finish(request.signal.reason, 'cancel')
    return null
  }
  void sessionClosed.then((reason) => finish(reason ?? 'session closed', 'eof'))

  const combined = new ReadableStream<Uint8Array>(
    {
      start(controller) {
        output = controller
      },
      async pull(controller) {
        if (cancelled) return
        try {
          if (!headerSent) {
            const header = await headerReady
            if (cancelled) return
            if (!header) {
              XHTTP_COUNTERS.assocTimeouts += 1
              recordXhttpDiagnostics(
                sessionId,
                { kind: 'session-assoc', message: '等待上行协议头超时', candidate: '' },
                '下行等待协议头超时（会话可能落在其他 isolate）'
              )
              finish('association timeout', 'eof')
              return
            }
            controller.enqueue(buildVlessResponseHeader())
            headerSent = true

            tunnel = new XhttpOutboundTunnel({
              mode: session.mode === 'stream-up' ? 'stream-up' : 'packet-up',
              header,
              config,
              proxies,
              traffic: session.traffic,
              retainLedger: xhttpLedger,
              onDownlinkActivity: () => touchSession(session, 'downlink', Date.now()),
              onFatal: (reason, mode) => finish(reason, mode),
            })
            session.tunnel = tunnel

            tunnelReady = tunnel.start().then((ok) => {
              if (cancelled || session.closed) {
                void tunnel?.close('cancelled while dialing')
                return false
              }
              if (!ok) {
                finish('dial failed', 'eof')
                return false
              }
              if (!session.pumpStarted) {
                session.pumpStarted = true
                void pumpUplink(session, tunnel!).catch((error: unknown) => finish(error, 'error'))
              }
              return true
            })
            return
          }

          if (tunnelReady) {
            const ok = await tunnelReady
            tunnelReady = undefined
            if (!ok || cancelled || session.closed) return
          }
          if (!tunnel || cancelled || session.closed) return

          const step = await tunnel.readDownlink()
          if (cancelled) return
          if (step.kind === 'eof') {
            finish(step.reason, 'eof')
            return
          }
          controller.enqueue(step.value)
        } catch (error) {
          if (!cancelled) finish(error, 'error')
        }
      },
      cancel(reason) {
        finish(reason, 'cancel')
      },
    },
    createDownlinkQueuingStrategy()
  )

  return new Response(combined, { status: 200, headers: buildDownlinkHeaders() })
}

/* ------------------------------------------------------------------ */
/* stream-up 长连接流式上行（零多余拷贝）                              */
/* ------------------------------------------------------------------ */

async function handleStreamUp(
  request: Request,
  config: UserConfig,
  sessionId: string
): Promise<Response | null> {
  const parsed = await readXhttpHeader(request, config)
  if (!parsed) return null

  const session = getOrCreateSession(sessionId, (config.dataBudgetMB || 0) * 1024 * 1024, 'upload', true)
  if (!session || session.closed || session.mode) {
    await parsed.payload.cancel('duplicate upload or mode conflict')
    return null
  }
  session.mode = 'stream-up'
  XHTTP_COUNTERS.streamUpSessions += 1
  session.targetLabel = `${parsed.header.hostname}:${parsed.header.port}`

  let nextSequence = 0
  session.streamUpload = new XhttpStreamUpload(parsed.payload, request, {
    connected: () => session.downlinkStarted,
    hasCapacity: () => session.window.hasCapacity(),
    enqueue(chunk) {
      if (session.closed) return false
      const verdict = session.window.put(nextSequence, chunk)
      if (verdict !== 'ok') return false
      nextSequence += 1
      touchSession(session, 'upload', Date.now())
      notifyChunk(session)
      return true
    },
    ended: () => notifyChunk(session),
    close: (reason) => closeSession(sessionId, session, reason),
    report: (error) =>
      recordXhttpDiagnostics(
        session.targetLabel,
        { kind: 'stream-upload', message: String(error), candidate: '' },
        'XHTTP 流式上行失败'
      ),
  })
  publishHeader(session, parsed.header)
  return session.streamUpload.response
}

/* ------------------------------------------------------------------ */
/* 统一入口                                                            */
/* ------------------------------------------------------------------ */

/** 解析 XHTTP 请求并建立出站连接，返回流式响应 */
export async function handleXhttp(
  request: Request,
  config: UserConfig,
  proxies: readonly ProxyEndpoint[],
  ctx?: ExecutionContextLike,
  preParsedRoute?: XhttpRoute
): Promise<Response | null> {
  let route = preParsedRoute ?? null
  if (!route) {
    let pathname = '/xhttp'
    try {
      pathname = new URL(request.url).pathname
    } catch {
      pathname = '/xhttp'
    }
    route = parseXhttpRoute(pathname, config.xhttpPath)
  }
  if (!route) return null

  if (route.kind === 'stream-one') {
    if (request.method !== 'POST') return null
    return await handleStreamOne(request, config, proxies, xhttpLedger, ctx)
  }
  if (route.kind === 'packet-up') {
    if (request.method !== 'POST') return null
    return await handlePacketUpChunk(request, config, route.sessionId, route.seq)
  }
  if (request.method === 'GET') {
    return await handleSessionDownlink(request, config, proxies, route.sessionId, ctx)
  }
  if (request.method === 'POST') {
    return await handleStreamUp(request, config, route.sessionId)
  }
  return null
}
