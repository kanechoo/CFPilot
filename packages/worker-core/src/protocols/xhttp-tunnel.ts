/**
 * XHTTP 统一出站隧道引擎（stream-one / packet-up / stream-up 共用）。
 *
 * 能力覆盖（全面对齐 protocols/websocket-self.ts 并针对 Cloudflare H2/H3 深度优化）：
 *   1. BDP 对齐的字节级背压高水位（ByteLengthQueuingStrategy 128 KiB），原生传导 H2/H3 流控；
 *   2. 静态预分配 X-Padding 切片池 + packet-up 精简 ACK 响应头，消除热路径字符串分配；
 *   3. 首字节确认前上行留存（retained，受 Isolate 32 MiB 账本约束）+ UplinkQueue 串行防乱序；
 *   4. 三类假活/坏出口自愈重拨：静默超时（stallTimer）、上游秒级 EOF、TLS Fatal Alert 拦截；
 *   5. 复用 relay-guard 护栏 + 哈希环反代调度 + endpoint-health 熔断与成功记忆；
 *   6. UDP/53 → DoH（DnsUdpSession）透明支持，取消时立即中止在飞 DoH 查询。
 */
import type { UserConfig } from '../types'
import { TrafficMeter } from '../budget'
import { dial, type DialResult, type ProxyEndpoint } from '../outbound/dial'
import { buildDialOptions } from '../outbound/dial-options'
import { hostPolicyFor } from '../outbound/pinned'
import { collectRelayEndpoints, orderRelayCandidatesFor } from '../outbound/relay'
import {
  confirmRelaySuccess,
  endpointKey,
  penalizeRelayEndpoint,
  relaySuccessFor,
  sortByEndpointHealth,
} from '../outbound/endpoint-health'
import { canSwitchToBuiltinRelay } from './relay-guard'
import { isTlsFatalAlert } from './websocket-self'
import { UplinkQueue } from './uplink-queue'
import { DnsUdpSession } from './udp-dns'
import { VLESS_COMMAND_UDP, type VlessHeader } from './vless'
import {
  recordXhttpDiagnostics,
  recordXhttpSession,
  XHTTP_COUNTERS,
} from './xhttp-diagnostics'
import type { GlobalMemoryLedger } from './xhttp-window'

/** BDP 对齐的下行字节级高水位线：128 KiB（兼顾 64 并发流与 128 MiB Isolate 堆安全裕度） */
export const DOWNLINK_HWM_BYTES = 128 * 1024

/**
 * 下行背压策略（count HWM = 1，零 JS size() 回调）：
 *   - 初始入队 VLESS 响应头 `[0, 0]` 后队列即达高水位 1，在下游真正消费 `[0, 0]` 之前
 *     不会触发 `pull()` 向目标站 TCP 投机预读（保留首包零预读门控）；
 *   - 相比自定义 `size(chunk)` 策略，使用 WHATWG 原生 count 策略可消除每块进队/出队
 *     2 次 V8↔C++ FFI 回调，显著降低非 handoff JS 路径（packet-up / stream-up / UDP DoH）的 CPU 消耗。
 */
export function createDownlinkQueuingStrategy(): QueuingStrategy<Uint8Array> {
  return { highWaterMark: 1 }
}

/** 单连接首字节确认前最大上行重放留存：8 MiB（与 WS 路径同口径） */
const MAX_RETAIN_PER_CONN_BYTES = 8 * 1024 * 1024

/** 重拨单次连接超时安全帽（与 WS 路径同口径） */
const REDIAL_DIAL_TIMEOUT_MS = 6_000

/** 静态预分配填充池：消除每次响应 'X'.repeat(padLen) 的堆分配 */
const STATIC_PADDING_POOL = 'X'.repeat(1024)

/** 固定 VLESS 空 Addons 响应头（[version=0, addonsLen=0]） */
const VLESS_RESPONSE_HEADER = new Uint8Array([0, 0])

export function buildVlessResponseHeader(): Uint8Array {
  return VLESS_RESPONSE_HEADER
}

export function fastPaddingHeader(minLen = 100, maxLen = 1000): string {
  const hi = Math.min(STATIC_PADDING_POOL.length, Math.max(minLen, maxLen))
  const lo = Math.max(0, Math.min(minLen, hi))
  const len = lo + Math.floor(Math.random() * (hi - lo + 1))
  return STATIC_PADDING_POOL.slice(0, len)
}

/** XHTTP 下行流式响应头（禁用 CF/中间代理缓冲 + 随机填充抗特征 + CORS） */
export function buildDownlinkHeaders(extra?: Record<string, string>): Record<string, string> {
  return {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-store',
    'X-Accel-Buffering': 'no',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST',
    'X-Padding': fastPaddingHeader(),
    ...extra,
  }
}

/**
 * packet-up 短 POST 200 ACK 专用极简响应头。
 *
 * 空响应体不需要 `Content-Type: text/event-stream` 与 1KB `X-Padding`，
 * 仅保留 `Cache-Control: no-store` 与 Browser Dialer 所需的 CORS 头，显著降低 H2 帧与 CPU 开销。
 */
export function buildPacketAckHeaders(): Record<string, string> {
  return {
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST',
  }
}

/** 幂等关闭出站 DialResult（弱引用防重，保证 6 并发连接槽位只释放一次且不重复报错） */
const CLOSED_DIALS = new WeakSet<object>()

export function closeDialResult(result: DialResult): Promise<void> {
  if (CLOSED_DIALS.has(result)) return Promise.resolve()
  CLOSED_DIALS.add(result)
  const tasks: Promise<unknown>[] = []
  try {
    if (!result.readable.locked) {
      tasks.push(result.readable.cancel('session closed').catch(() => undefined))
    }
  } catch {
    /* 已关闭 */
  }
  try {
    const close = result.close
    if (close) {
      tasks.push(Promise.resolve(close()).catch(() => undefined))
    } else if (!result.writable.locked) {
      tasks.push(Promise.resolve(result.writable.close()).catch(() => undefined))
    }
  } catch {
    /* 已关闭 */
  }
  return Promise.allSettled(tasks).then(() => undefined)
}

export type DownlinkStep =
  | { readonly kind: 'data'; readonly value: Uint8Array }
  | { readonly kind: 'eof'; readonly reason: string }

export interface XhttpTunnelOptions {
  readonly mode: 'stream-one' | 'packet-up' | 'stream-up'
  readonly header: VlessHeader
  readonly config: UserConfig
  readonly proxies: readonly ProxyEndpoint[]
  readonly traffic: TrafficMeter
  readonly retainLedger: GlobalMemoryLedger
  readonly onDownlinkActivity?: () => void
  readonly onFatal?: (reason: unknown, mode: 'eof' | 'error') => void
}

/**
 * 单条 XHTTP 逻辑隧道的出站状态机：
 * 统一封装初始拨号、UDP/53 DoH、串行上行写、首包留存、假活/EOF/TLS Fatal Alert 自愈重拨与清理。
 */
export class XhttpOutboundTunnel {
  readonly target: string
  readonly isUdpDns: boolean

  private closed = false
  private sessionRecorded = false
  private activeDial: DialResult | null = null
  private activeReader: ReadableStreamDefaultReader<Uint8Array> | null = null
  private activeWriter: WritableStreamDefaultWriter<Uint8Array> | null = null
  private readableHandedOff = false
  private writableHandedOff = false
  private initialDialPromise: Promise<DialResult | null> | null = null

  private readonly uplinkQueue: UplinkQueue
  private retained: Uint8Array[] = []
  private retainedBytes = 0
  /** 超出可重放尺寸（>8 MiB 或全局留存余量不足）时仅放弃重放能力，绝不误杀正常大包上传 */
  private retainDisabled = false

  private stallTimer: ReturnType<typeof setTimeout> | null = null
  private generation = 0
  private redialCount = 0
  private redialEndpointsTried = 0
  private readonly triedRelays = new Set<string>()
  private switchingPromise: Promise<boolean> | null = null

  private ulBytes = 0
  private dlBytes = 0

  // UDP/53 DoH 桥接状态
  private udpSession: DnsUdpSession | null = null
  private udpFrames: Uint8Array[] = []
  private udpWake: (() => void) | null = null

  private readonly hostStallMs: number | undefined
  private readonly hostNoRedial: boolean

  constructor(private readonly options: XhttpTunnelOptions) {
    this.target = `${options.header.hostname}:${options.header.port}`
    this.isUdpDns =
      options.header.command === VLESS_COMMAND_UDP &&
      options.config.udpDns === 'doh' &&
      options.header.port === 53

    const policy = options.config.pinnedHosts
      ? hostPolicyFor(options.config.pinnedHosts, options.header.hostname)
      : undefined
    this.hostStallMs = policy?.stallMs
    this.hostNoRedial = policy?.noRedial === true

    // XHTTP 上行由 SeqRingWindow(32 MiB) 与单消费者 pumpUpload 严格限流，
    // UplinkQueue 在这里仅承担「重拨重放与新帧绝对保序」职责，不设 8 MiB 静态上限（packet-up 单包可达 10 MiB）。
    this.uplinkQueue = new UplinkQueue({ maxQueuedBytes: 0 })
  }

  get endpoint(): string {
    return this.activeDial?.endpoint ?? (this.isUdpDns ? 'doh' : 'all')
  }

  get via(): string {
    return this.activeDial?.via ?? (this.isUdpDns ? 'doh' : '')
  }

  get uplinkByteCount(): number {
    return this.ulBytes
  }

  get downlinkByteCount(): number {
    return this.dlBytes
  }

  /** 是否已进入可移交底层 socket.readable 给原生 C++ pipeTo 的稳态（首字节已确认、非 UDP、无在途重拨） */
  canHandoffReadable(): boolean {
    return (
      !this.closed &&
      !this.isUdpDns &&
      !this.readableHandedOff &&
      this.dlBytes > 0 &&
      !this.switchingPromise &&
      this.activeDial !== null &&
      this.activeReader !== null
    )
  }

  /**
   * 释放 activeReader 锁并交出底层 socket.readable，供 stream-one 走原生 C++ pipeTo 零 JS 转发。
   * 调用方必须确保当前没有在飞的 readDownlink()（即首包 readDownlink 已返回后再移交）。
   */
  handoffReadable(): ReadableStream<Uint8Array> | null {
    if (!this.canHandoffReadable()) return null
    const reader = this.activeReader
    const dialRes = this.activeDial
    if (!reader || !dialRes) return null
    try {
      reader.releaseLock()
    } catch {
      return null
    }
    this.activeReader = null
    this.readableHandedOff = true
    return dialRes.readable
  }

  /** 是否已进入可移交底层 socket.writable 给原生 C++ pipeTo 的稳态（首字节已确认、队列已排空、无在途重拨） */
  canHandoffWritable(): boolean {
    return (
      !this.closed &&
      !this.isUdpDns &&
      !this.writableHandedOff &&
      this.dlBytes > 0 &&
      !this.switchingPromise &&
      this.uplinkQueue.isIdle &&
      this.activeDial !== null &&
      this.activeWriter !== null
    )
  }

  /**
   * 释放 activeWriter 锁并交出底层 socket.writable，供 stream-one 走原生 C++ pipeTo 零 JS 转发。
   * 调用方必须确保当前没有在飞的 writeUplink()（且 uplinkQueue.isIdle === true）。
   */
  handoffWritable(): WritableStream<Uint8Array> | null {
    if (!this.canHandoffWritable()) return null
    const writer = this.activeWriter
    const dialRes = this.activeDial
    if (!writer || !dialRes) return null
    try {
      writer.releaseLock()
    } catch {
      return null
    }
    this.activeWriter = null
    this.writableHandedOff = true
    return dialRes.writable
  }

  private effectiveStallMs(confirm: boolean): number {
    const base = this.hostStallMs ?? this.options.config.dialStallMs ?? 2500
    // 对齐 websocket-self.ts:1719：反代为两跳中转，TLS ServerHello 常需 1.2~2.5s；
    // 默认 2500ms 下给确认窗口 2000ms 下限（防误杀健康慢反代），同时不超过 base 本身。
    return confirm ? Math.min(base, Math.max(2000, Math.round(base / 2))) : base
  }

  private report(kind: string, error: unknown, candidate?: string): void {
    const message = error instanceof Error ? error.message : String(error)
    recordXhttpDiagnostics(
      this.target,
      { kind, message: message.slice(0, 200), candidate: candidate ?? this.endpoint },
      `XHTTP ${kind}：${message.slice(0, 120)}`
    )
  }

  private clearStallTimer(): void {
    if (this.stallTimer) {
      clearTimeout(this.stallTimer)
      this.stallTimer = null
    }
  }

  private clearRetained(): void {
    if (this.retainedBytes > 0) {
      this.options.retainLedger.release(this.retainedBytes)
    }
    this.retained = []
    this.retainedBytes = 0
  }

  private retainChunk(chunk: Uint8Array): void {
    if (this.retainDisabled || chunk.byteLength === 0 || this.dlBytes > 0) return
    if (
      this.retainedBytes + chunk.byteLength > MAX_RETAIN_PER_CONN_BYTES ||
      !this.options.retainLedger.reserve(chunk.byteLength)
    ) {
      // 大体量预上传本就不适合全量重放：释放已留存部分并停止留存，不中断当前连接
      this.clearRetained()
      this.retainDisabled = true
      return
    }
    this.retained.push(chunk)
    this.retainedBytes += chunk.byteLength
  }

  private armStallTimer(myGen: number, confirm: boolean): void {
    this.clearStallTimer()
    const stallMs = this.effectiveStallMs(confirm)
    if (stallMs <= 0) return
    const timer = setTimeout(() => {
      if (this.stallTimer === timer) this.stallTimer = null
      if (this.closed || myGen !== this.generation || this.dlBytes > 0 || this.retainedBytes === 0) return
      void this.triggerRedial('stall')
    }, stallMs)
    this.stallTimer = timer
  }

  private detachAndCloseCurrentSocket(): Promise<void> {
    this.clearStallTimer()
    const reader = this.activeReader
    this.activeReader = null
    const writer = this.activeWriter
    this.activeWriter = null
    const dialRes = this.activeDial
    this.activeDial = null

    const tasks: Promise<unknown>[] = []
    if (reader) {
      tasks.push(
        reader
          .cancel('socket switched or closed')
          .then(() => {
            try {
              reader.releaseLock()
            } catch {
              /* 已释放 */
            }
          })
          .catch(() => undefined)
      )
    }
    if (writer) {
      try {
        writer.releaseLock()
      } catch {
        /* 已释放 */
      }
    }
    if (dialRes) {
      tasks.push(closeDialResult(dialRes))
    }
    return Promise.allSettled(tasks).then(() => undefined)
  }

  /** 启动初始出站（TCP 拨号或 UDP/53 DoH 会话），幂等 */
  start(): Promise<boolean> {
    if (this.closed) return Promise.resolve(false)
    if (this.isUdpDns) {
      if (!this.udpSession) {
        XHTTP_COUNTERS.udpDohSessions += 1
        this.udpSession = new DnsUdpSession({
          endpoint: this.options.config.udpDnsEndpoint,
          send: (frame) => {
            if (this.closed || frame.byteLength === 0) return
            this.udpFrames.push(frame)
            const wake = this.udpWake
            this.udpWake = null
            wake?.()
          },
        })
      }
      return Promise.resolve(true)
    }

    if (!this.initialDialPromise) {
      const { config, header, proxies } = this.options
      this.initialDialPromise = dial(
        buildDialOptions(config, { hostname: header.hostname, port: header.port }, [...proxies], {
          onFailure: (failure) => {
            recordXhttpDiagnostics(
              this.target,
              failure,
              `XHTTP 出站失败（${failure.candidate}）：${failure.message}`
            )
          },
        })
      ).then(
        (res) => {
          if (this.closed) {
            void closeDialResult(res)
            return null
          }
          const myGen = ++this.generation
          this.activeDial = res
          const writer = res.writable.getWriter()
          const reader = res.readable.getReader()
          // 捕获底层 TCP RST / 边缘断流触发的 closed 拒绝（Network connection lost.），避免未捕获异常污染日志
          void writer.closed.catch(() => undefined)
          void reader.closed.catch(() => undefined)
          this.activeWriter = writer
          this.activeReader = reader
          this.armStallTimer(myGen, false)
          return res
        },
        (error: unknown) => {
          this.report('dial', error, 'all')
          return null
        }
      )
    }
    return this.initialDialPromise.then((res) => res !== null && !this.closed)
  }

  /** 串行写入上行字节（含流量计量、首包留存、换路防乱序） */
  async writeUplink(chunk: Uint8Array): Promise<boolean> {
    if (this.closed || chunk.byteLength === 0) return !this.closed
    this.ulBytes += chunk.byteLength
    if (this.options.traffic.add(chunk.byteLength)) {
      this.report('budget', 'XHTTP 上行流量超限', 'traffic')
      this.options.onFatal?.('traffic budget', 'eof')
      return false
    }

    if (this.isUdpDns) {
      if (!this.udpSession) await this.start()
      if (this.closed || !this.udpSession) return false
      this.udpSession.push(chunk)
      return true
    }

    // 重拨窗口内先等待 switchingPromise 完成再取新 activeWriter，避免直接 return false 误杀会话（C-4）
    while (!this.closed) {
      if (this.switchingPromise) {
        const switched = await this.switchingPromise
        if (!switched || this.closed) return false
        continue
      }
      if (!this.activeWriter) {
        const ok = await this.start()
        if (!ok || this.closed) return false
        if (!this.activeWriter) {
          if (this.switchingPromise) continue
          return false
        }
      }
      break
    }
    if (this.closed) return false

    const sink = this.activeWriter
    if (!sink) return false
    // 稳态直写快路径（P1-1）：下行首字节已确认（dlBytes > 0，永不再重拨换路）且队列空闲时，
    // 跳过 retainChunk 与 UplinkQueue 的每块 Promise/闭包包装，直接写入底层 WritableStream。
    if (this.dlBytes > 0 && !this.switchingPromise && this.uplinkQueue.isIdle) {
      try {
        await sink.write(chunk)
      } catch (err) {
        if (this.closed) return false
        throw err
      }
      return !this.closed
    }

    this.retainChunk(chunk)

    try {
      await this.uplinkQueue.write(() => (!this.closed && this.activeWriter === sink ? sink : null), chunk)
    } catch (err) {
      // 若写入失败发生在换路期间，或尚处零下行可重拨窗口，交给重拨流程自愈
      if (this.closed) return false
      if (this.switchingPromise || this.activeWriter !== sink) {
        if (this.switchingPromise) {
          const switched = await this.switchingPromise
          return switched && !this.closed
        }
        return !this.closed
      }
      if (this.dlBytes === 0 && this.retainedBytes > 0) {
        const switched = await this.triggerRedial('eof')
        if (switched) return !this.closed
      }
      throw err
    }
    return !this.closed
  }

  /** 触发反代自愈重拨（stall / eof / alert 共用护栏、坏反代惩罚与防并发重入） */
  private triggerRedial(trigger: 'stall' | 'eof' | 'alert'): Promise<boolean> {
    if (this.switchingPromise) return this.switchingPromise
    const { config, header, proxies } = this.options
    const relayMax = config.relayRedialMax ?? 2
    const prevDial = this.activeDial
    const scopeKey = prevDial?.relayScopeKey ?? header.hostname

    // 对齐 websocket-self.ts:1510：只要当前连接是反代且在零下行阶段触发 stall / eof / alert，
    // 无论后续是否还有重拨配额，都必须立刻记入惩罚并清除该坏入口的成功记忆，
    // 防止并发静态资源请求（如 cdn.ldstatic.com）反复撞死在同一条坏反代上。
    // stall 仅记 1 次失败（不单次熔断，防抖动换出口）；eof / alert 立即冷却。
    if (prevDial?.isRelay && prevDial.endpoint) {
      penalizeRelayEndpoint(scopeKey, prevDial.endpoint, trigger !== 'stall')
    }

    const verdict = canSwitchToBuiltinRelay({
      via: prevDial?.via,
      port: header.port,
      userProxyConfigured: proxies.length > 0,
      noRedial: this.hostNoRedial,
      aggressive: config.aggressiveRedial,
      hostname: header.hostname,
    })
    if (!verdict.allowed || this.redialEndpointsTried >= relayMax || this.closed) {
      return Promise.resolve(false)
    }

    this.switchingPromise = (async () => {
      try {
        if (trigger === 'stall') XHTTP_COUNTERS.stallRedials += 1
        else if (trigger === 'eof') XHTTP_COUNTERS.eofRedials += 1
        else XHTTP_COUNTERS.alertRedials += 1

        if (prevDial?.endpoint) this.triedRelays.add(prevDial.endpoint)

        const endpoints = await collectRelayEndpoints({
          userEntries: config.relayPool || undefined,
          useBuiltin: config.useBuiltinRelay,
        }).catch(() => [])

        const ordered = orderRelayCandidatesFor(
          endpoints.filter((e) => !this.triedRelays.has(`${e.ip}:${e.port}`)),
          scopeKey,
          relaySuccessFor(scopeKey)
        )
        const pinned = ordered[0]
        const candidates = [
          ...(pinned ? [pinned] : []),
          ...sortByEndpointHealth(
            pinned ? ordered.slice(1) : ordered,
            (e) => endpointKey('relay', e.ip, e.port),
            Date.now()
          ),
        ]
        if (candidates.length === 0) return false

        this.redialCount += 1
        // 先递增代号并关闭旧 Socket（释放 6 并发槽位并唤醒阻塞中的旧 reader.read()）
        const nextGen = ++this.generation
        await this.detachAndCloseCurrentSocket()
        if (this.closed) return false

        const remaining = Math.max(1, relayMax - this.redialEndpointsTried)
        for (const ep of candidates.slice(0, remaining)) {
          if (this.closed) return false
          this.redialEndpointsTried += 1
          this.triedRelays.add(`${ep.ip}:${ep.port}`)

          let newWriter: WritableStreamDefaultWriter<Uint8Array> | null = null
          let newReader: ReadableStreamDefaultReader<Uint8Array> | null = null
          let dialedRes: DialResult | null = null
          try {
            const res = await dial(
              buildDialOptions(
                config,
                { hostname: ep.ip, port: ep.port },
                config.aggressiveRedial ? [...proxies] : [],
                {
                  timeoutMs: Math.min(config.dialConnectMs ?? 5000, REDIAL_DIAL_TIMEOUT_MS),
                  resolvePreferred: false,
                  skipTargetPolicy: true,
                  proxyMode: config.aggressiveRedial ? config.proxyMode : undefined,
                  relay: [],
                  relayPool: undefined,
                  pinnedIps: undefined,
                  pinnedRelays: undefined,
                }
              )
            )
            // 防御单对象 mock 或流已锁定的无效重拨结果，避免测试桩/异常返回陷入循环
            if (this.closed || res === prevDial || res.readable.locked || res.writable.locked) {
              if (res !== prevDial) void closeDialResult(res)
              return false
            }

            dialedRes = res
            newWriter = res.writable.getWriter()
            newReader = res.readable.getReader()
            void newWriter.closed.catch(() => undefined)
            void newReader.closed.catch(() => undefined)

            // 经同一 UplinkQueue 串行重放首包留存后再暴露新 writer/reader，保证与后续上行绝对有序
            const snapshot = [...this.retained]
            const w = newWriter
            const r = newReader
            await this.uplinkQueue.run(async () => {
              for (const buf of snapshot) {
                if (this.closed) return
                await w.write(buf)
              }
              if (this.closed) return
              this.activeDial = { ...res, isRelay: true, relayScopeKey: scopeKey }
              this.activeWriter = w
              this.activeReader = r
            })
            if (this.closed) return false

            this.armStallTimer(nextGen, true)
            return true
          } catch {
            // 重拨拨号失败（连不上 / 超时）属于真坏入口，立即熔断冷却（对齐 websocket-self.ts:1729）
            penalizeRelayEndpoint(scopeKey, `${ep.ip}:${ep.port}`, true)
            if (dialedRes && this.activeWriter !== newWriter) {
              try { newWriter?.releaseLock() } catch { /* ignore */ }
              try { newReader?.releaseLock() } catch { /* ignore */ }
              void closeDialResult(dialedRes)
            }
            continue
          }
        }
        return false
      } finally {
        this.switchingPromise = null
      }
    })()

    return this.switchingPromise
  }

  /** 下行按需拉取（由 ReadableStream.pull 驱动，天然享受 H2/H3 字节级背压） */
  async readDownlink(): Promise<DownlinkStep> {
    if (this.closed) return { kind: 'eof', reason: 'closed' }

    // 稳态下行快路径（P1-1）：首字节已确认后不再可能触发 stall/eof/TLS-alert 重拨，
    // 跳过首包检测、重拨循环与状态快照，直接从 activeReader 读取。
    if (!this.isUdpDns && this.dlBytes > 0 && !this.switchingPromise && this.activeReader) {
      const reader = this.activeReader
      for (;;) {
        let res: ReadableStreamReadResult<Uint8Array>
        try {
          res = await reader.read()
        } catch (err) {
          if (this.closed) return { kind: 'eof', reason: 'closed' }
          throw err
        }
        if (this.closed) return { kind: 'eof', reason: 'closed' }
        if (res.done) return { kind: 'eof', reason: 'download EOF' }
        const value = res.value
        if (!value || value.byteLength === 0) continue
        this.dlBytes += value.byteLength
        this.options.onDownlinkActivity?.()
        if (this.options.traffic.add(value.byteLength)) {
          this.report('budget', 'XHTTP 下行流量超限', 'traffic')
          return { kind: 'eof', reason: 'traffic budget' }
        }
        return { kind: 'data', value }
      }
    }

    if (this.isUdpDns) {
      if (!this.udpSession) await this.start()
      for (;;) {
        if (this.closed) return { kind: 'eof', reason: 'closed' }
        const frame = this.udpFrames.shift()
        if (frame) {
          this.dlBytes += frame.byteLength
          this.options.onDownlinkActivity?.()
          if (this.options.traffic.add(frame.byteLength)) {
            this.report('budget', 'XHTTP 下行流量超限', 'traffic')
            return { kind: 'eof', reason: 'traffic budget' }
          }
          return { kind: 'data', value: frame }
        }
        await new Promise<void>((resolve) => {
          this.udpWake = resolve
        })
      }
    }

    if (!this.activeReader) {
      const ok = await this.start()
      if (!ok || this.closed) return { kind: 'eof', reason: 'dial failed' }
    }

    while (!this.closed) {
      if (this.switchingPromise) {
        const switched = await this.switchingPromise
        if (!switched || this.closed) {
          return { kind: 'eof', reason: 'redial exhausted' }
        }
      }

      const reader = this.activeReader
      const dialSnap = this.activeDial
      if (!reader) return { kind: 'eof', reason: 'no reader' }

      let done = false
      let value: Uint8Array | undefined
      try {
        const res = await reader.read()
        done = res.done
        value = res.value
      } catch (err) {
        if (this.closed) return { kind: 'eof', reason: 'closed' }
        // 按 reader 身份判定换路（H-9），避免重拨完成后旧 reader 取消/异常误杀新连接
        if (this.switchingPromise || this.activeReader !== reader) continue
        // 零下行 TCP RST 直接走自愈重拨（M-4）
        if (this.dlBytes === 0 && this.retainedBytes > 0) {
          const switched = await this.triggerRedial('eof')
          if (switched) continue
        }
        throw err
      }
      if (this.closed) return { kind: 'eof', reason: 'closed' }

      // stallTimer / 其他路径触发重拨期间取消了旧 reader，按 reader 身份精确切换下一轮（H-9）
      if (this.switchingPromise || this.activeReader !== reader) continue

      if (done) {
        if (this.dlBytes === 0 && this.retainedBytes > 0) {
          const switched = await this.triggerRedial('eof')
          if (switched) continue
        }
        return { kind: 'eof', reason: 'download EOF' }
      }

      if (!value || value.byteLength === 0) continue

      // 首包识别反代回传的 TLS Fatal Alert：由 triggerRedial 统一熔断坏入口并立即换下一个，绝不漏给客户端
      if (this.dlBytes === 0 && dialSnap?.isRelay && this.retainedBytes > 0 && isTlsFatalAlert(value)) {
        const switched = await this.triggerRedial('alert')
        if (switched) continue
      }

      if (this.dlBytes === 0) {
        this.clearStallTimer()
        this.clearRetained()
        if (dialSnap?.isRelay && dialSnap.endpoint) {
          confirmRelaySuccess(dialSnap.relayScopeKey ?? this.options.header.hostname, dialSnap.endpoint)
        }
      }

      this.dlBytes += value.byteLength
      this.options.onDownlinkActivity?.()
      if (this.options.traffic.add(value.byteLength)) {
        this.report('budget', 'XHTTP 下行流量超限', 'traffic')
        return { kind: 'eof', reason: 'traffic budget' }
      }
      return { kind: 'data', value }
    }

    return { kind: 'eof', reason: 'closed' }
  }

  /** 幂等关闭出站隧道，释放所有 Socket、定时器、DoH 查询与内存账本 */
  close(reason: unknown): Promise<void> {
    if (this.closed) return Promise.resolve()
    this.closed = true
    this.clearStallTimer()
    this.clearRetained()

    if (this.udpSession) {
      this.udpSession.close()
      this.udpSession = null
    }
    this.udpFrames.length = 0
    const wake = this.udpWake
    this.udpWake = null
    wake?.()

    if (!this.sessionRecorded) {
      this.sessionRecorded = true
      recordXhttpSession({
        at: Date.now(),
        mode: this.options.mode,
        transport: 'xhttp',
        target: this.target,
        via: this.via,
        endpoint: this.endpoint,
        ulBytes: this.ulBytes,
        dlBytes: this.dlBytes,
        redials: this.redialCount,
        reason: typeof reason === 'string' ? reason : reason instanceof Error ? reason.message : 'closed',
      })
    }

    return this.detachAndCloseCurrentSocket()
  }
}
