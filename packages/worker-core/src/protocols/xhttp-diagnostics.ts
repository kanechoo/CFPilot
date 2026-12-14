type XhttpFailure = { readonly kind: string; readonly message: string; readonly candidate: string }

export interface XhttpDiagnosticEntry {
  at: number
  target: string
  kind: string
  message: string
  candidate: string
  summary: string
}

export interface XhttpSessionRecord {
  at: number
  mode: 'stream-one' | 'packet-up' | 'stream-up'
  transport: 'xhttp'
  target: string
  via: string
  endpoint: string
  ulBytes: number
  dlBytes: number
  redials: number
  reason: string
}

const MAX_RECORDS = 20
const diagnostics: XhttpDiagnosticEntry[] = []
const sessions: XhttpSessionRecord[] = []

/**
 * Isolate 级 XHTTP 诊断计数器（纯内存，绝不写 KV）。
 * 时钟与 websocket-self.ts 同口径：惰性初始化（避开 workerd 模块顶层 Date.now() === 0）。
 */
const xhttpClock = { since: 0 }

export const XHTTP_COUNTERS = {
  streamOneCount: 0,
  packetUpSessions: 0,
  packetUpChunks: 0,
  streamUpSessions: 0,
  coalescedBatches: 0,
  coalescedChunks: 0,
  zeroCopyWrites: 0,
  assocTimeouts: 0,
  outOfWindowRejects: 0,
  stallRedials: 0,
  eofRedials: 0,
  alertRedials: 0,
  udpDohSessions: 0,
  doRoutedRequests: 0,
}

export function recordXhttpDiagnostics(target: string, failure: XhttpFailure, summary: string): void {
  diagnostics.unshift({ at: Date.now(), target, ...failure, summary })
  if (diagnostics.length > MAX_RECORDS) diagnostics.length = MAX_RECORDS
}

export function recentXhttpDiagnostics(): XhttpDiagnosticEntry[] {
  return diagnostics
}

export function recordXhttpSession(entry: XhttpSessionRecord): void {
  sessions.unshift(entry)
  if (sessions.length > MAX_RECORDS) sessions.length = MAX_RECORDS
}

export function recentXhttpSessions(): XhttpSessionRecord[] {
  return sessions
}

export function xhttpDiagnosticCounters(): Readonly<typeof XHTTP_COUNTERS> & { since: number; uptimeMs: number } {
  if (xhttpClock.since <= 0) xhttpClock.since = Date.now()
  return {
    ...XHTTP_COUNTERS,
    since: xhttpClock.since,
    uptimeMs: Math.max(0, Date.now() - xhttpClock.since),
  }
}

/** 仅用于测试隔离 */
export function resetXhttpDiagnostics(): void {
  diagnostics.length = 0
  sessions.length = 0
  xhttpClock.since = 0
  for (const key of Object.keys(XHTTP_COUNTERS) as Array<keyof typeof XHTTP_COUNTERS>) {
    XHTTP_COUNTERS[key] = 0
  }
}
