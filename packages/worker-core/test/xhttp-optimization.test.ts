import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { parse } from 'yaml'
import type { DialResult } from '../src/outbound/dial'
import type { RenderContext } from '../src/sub-engine'
import type { Env, UserConfig } from '../src/types'

const dialMock = vi.hoisted(() => vi.fn<(...args: readonly unknown[]) => Promise<DialResult>>())
vi.mock('../src/outbound/dial', () => ({ dial: dialMock }))

const { DEFAULT_CONFIG, configFromEnv, mergeConfig } = await import('../src/config')
const { validateConfigPatch } = await import('../src/config-validate')
const { buildConfigExport, pickImportable } = await import('../src/config-transfer')
const { vlessUri, renderClash } = await import('../src/sub-engine')
const { uuidToBytes } = await import('../src/protocols/vless')
const {
  createIsolateMemoryLedger,
  SeqRingWindow,
  COALESCE_TARGET_BYTES,
  WINDOW_SIZE,
} = await import('../src/protocols/xhttp-window')
const {
  handleXhttp,
  clearXhttpSessions,
  xhttpDiagnosticCounters,
  xhttpSessionStats,
} = await import('../src/protocols/xhttp')
const { resetXhttpDiagnostics } = await import('../src/protocols/xhttp-diagnostics')
const { EdgeSessionHub } = await import('../src/protocols/xhttp-do')
const { routeDataPlane } = await import('../src/routes/data')
const { invalidateConfig } = await import('../src/routes/shared')

const UUID = '11111111-2222-3333-4444-555555555555'

function makeConfig(extra: Partial<UserConfig> = {}): UserConfig {
  return {
    ...DEFAULT_CONFIG,
    uuid: UUID,
    xhttpPath: '/xhttp',
    enableXhttp: true,
    dataBudgetMB: 0,
    ...extra,
  }
}

function buildVlessPacket(options: {
  uuid?: string
  command?: number
  host?: string
  port?: number
  payload?: Uint8Array
} = {}): Uint8Array {
  const uuidBytes = uuidToBytes(options.uuid ?? UUID)!
  const hostBytes = new TextEncoder().encode(options.host ?? 'example.com')
  const port = options.port ?? 443
  const payload = options.payload ?? new Uint8Array([7, 8])
  const out = new Uint8Array(1 + 16 + 1 + 1 + 2 + 1 + 1 + hostBytes.length + payload.length)
  let off = 0
  out[off++] = 0x00
  out.set(uuidBytes, off)
  off += 16
  out[off++] = 0x00
  out[off++] = options.command ?? 0x01
  out[off++] = (port >> 8) & 0xff
  out[off++] = port & 0xff
  out[off++] = 0x02
  out[off++] = hostBytes.length
  out.set(hostBytes, off)
  off += hostBytes.length
  out.set(payload, off)
  return out
}

function makeMockSocket(options: {
  via?: DialResult['via']
  endpoint?: string
  isRelay?: boolean
  chunks?: Uint8Array[]
  autoClose?: boolean
} = {}) {
  const writes: Uint8Array[] = []
  const close = vi.fn()
  let downCtrl: ReadableStreamDefaultController<Uint8Array> | undefined
  const readable = new ReadableStream<Uint8Array>({
    start(controller) {
      downCtrl = controller
      for (const c of options.chunks ?? []) controller.enqueue(c)
      if (options.autoClose) controller.close()
    },
  })
  const writable = new WritableStream<Uint8Array>({
    write(chunk) {
      writes.push(chunk.slice())
    },
  })
  const result: DialResult = {
    readable,
    writable,
    via: options.via ?? 'direct',
    endpoint: options.endpoint ?? 'example.com:443',
    isRelay: options.isRelay,
    close,
  }
  return { result, writes, close, controller: downCtrl! }
}

async function readAll(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const reader = stream.getReader()
  const parts: Uint8Array[] = []
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    if (value) parts.push(value)
  }
  const total = parts.reduce((s, p) => s + p.byteLength, 0)
  const out = new Uint8Array(total)
  let off = 0
  for (const p of parts) {
    out.set(p, off)
    off += p.byteLength
  }
  return out
}

beforeEach(() => {
  clearXhttpSessions()
  resetXhttpDiagnostics()
  invalidateConfig()
  dialMock.mockReset()
})

afterEach(() => {
  clearXhttpSessions()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('SeqRingWindow 滑动窗口与无延迟聚包', () => {
  it('支持乱序重组、严格越窗拒绝、32 KiB 零延迟聚包及跨环绕内存守恒', () => {
    const ledger = createIsolateMemoryLedger(1024 * 1024)
    const win = new SeqRingWindow(ledger)

    // 乱序入槽：seq 2, 0, 1
    expect(win.put(2, new Uint8Array([3, 4]))).toBe('ok')
    expect(win.hasReady()).toBe(false)
    expect(win.put(0, new Uint8Array([1]))).toBe('ok')
    expect(win.put(1, new Uint8Array([2]))).toBe('ok')
    expect(win.put(1, new Uint8Array([9]))).toBe('duplicate')
    expect(win.put(WINDOW_SIZE, new Uint8Array([5]))).toBe('out-of-window')
    expect(ledger.usedBytes).toBe(4)

    // 3 块总长 4B <= 32 KiB：单次无延迟聚包出队
    const batch = win.drainContiguous()
    expect(batch).not.toBeNull()
    expect(batch!.chunks).toBe(3)
    expect(Array.from(batch!.payload)).toEqual([1, 2, 3, 4])
    // 写出未确认前额度仍在账本内
    expect(ledger.usedBytes).toBe(4)
    win.ackReleased(batch!.rawBytes)
    expect(ledger.usedBytes).toBe(0)

    // 跨 64 次环绕（超过 WINDOW_SIZE=32 两圈）且触发 32 KiB 聚包截断
    const half = new Uint8Array(COALESCE_TARGET_BYTES / 2 + 1024)
    for (let seq = 3; seq < 70; seq++) {
      expect(win.put(seq, half)).toBe('ok')
      const out = win.drainContiguous()
      expect(out!.chunks).toBe(1) // 单块零拷贝直通
      expect(out!.payload).toBe(half)
      win.ackReleased(out!.rawBytes)
    }
    expect(win.nextPumpSeq).toBe(70)
    expect(ledger.usedBytes).toBe(0)
  })
})

describe('XHTTP 数据面快速失败、精简 ACK 与越窗拦截', () => {
  it('错误 UUID 在 stream-one 首包立即熔断（不等 2000ms 超时）', async () => {
    let cancelled = false
    const body = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(buildVlessPacket({ uuid: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' }))
      },
      cancel() {
        cancelled = true
      },
    })
    const req = new Request('https://worker.test/xhttp', {
      method: 'POST',
      body,
      duplex: 'half',
    } as RequestInit)

    const res = await handleXhttp(req, makeConfig(), [])
    expect(res).toBeNull()
    expect(cancelled).toBe(true)
    expect(dialMock).not.toHaveBeenCalled()
  })

  it('packet-up 200 ACK 精简响应头（无 text/event-stream 与 X-Padding，保留 CORS），并拒绝越窗序号', async () => {
    const res0 = await handleXhttp(
      new Request('https://worker.test/xhttp/lean-ack/0', {
        method: 'POST',
        body: Buffer.from(buildVlessPacket()),
      }),
      makeConfig(),
      []
    )
    expect(res0!.status).toBe(200)
    expect(res0!.headers.get('Content-Type')).toBeNull()
    expect(res0!.headers.get('X-Padding')).toBeNull()
    expect(res0!.headers.get('Cache-Control')).toBe('no-store')
    expect(res0!.headers.get('Access-Control-Allow-Origin')).toBe('*')

    // seq=40 超出 [0, 32) 滑动窗口 → 直接关闭并返回中性页 null
    const badSeq = await handleXhttp(
      new Request('https://worker.test/xhttp/lean-ack/40', {
        method: 'POST',
        body: Buffer.from(new Uint8Array([1, 2])),
      }),
      makeConfig(),
      []
    )
    expect(badSeq).toBeNull()
    expect(xhttpDiagnosticCounters().outOfWindowRejects).toBe(1)
    expect(xhttpSessionStats().retainedBytes).toBe(0)
  })
})

describe('XHTTP 自愈重拨（假活 EOF / TLS Fatal Alert / 静默超时）', () => {
  it('stream-one 直连秒级零字节 EOF → 自动重拨反代并重放上行首包', async () => {
    const fakeAlive = makeMockSocket({ via: 'direct', endpoint: 'example.com:443', autoClose: true })
    const healthyRelay = makeMockSocket({
      via: 'direct',
      endpoint: '216.36.82.11:443',
      isRelay: true,
      chunks: [new Uint8Array([99, 100])],
      autoClose: true,
    })
    dialMock.mockResolvedValueOnce(fakeAlive.result).mockResolvedValueOnce(healthyRelay.result)

    const req = new Request('https://worker.test/xhttp', {
      method: 'POST',
      body: Buffer.from(buildVlessPacket({ payload: new Uint8Array([11, 22, 33]) })),
    })
    const res = (await handleXhttp(req, makeConfig(), []))!
    expect(res.status).toBe(200)
    const body = await readAll(res.body!)
    expect(Array.from(body)).toEqual([0, 0, 99, 100])
    // 上行首包已被重放到新反代连接
    expect(healthyRelay.writes.flatMap((c) => Array.from(c))).toEqual([11, 22, 33])
    expect(fakeAlive.close).toHaveBeenCalledOnce()
    expect(xhttpDiagnosticCounters().eofRedials).toBe(1)
  })

  it('首包遇到反代 TLS Fatal Alert → 拦截不发给客户端，自动切换下一个反代入口', async () => {
    const tlsAlert40 = new Uint8Array([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
    const badRelay = makeMockSocket({
      via: 'direct',
      endpoint: '216.36.82.11:443',
      isRelay: true,
      chunks: [tlsAlert40],
      autoClose: true,
    })
    const goodRelay = makeMockSocket({
      via: 'direct',
      endpoint: '137.184.228.85:443',
      isRelay: true,
      chunks: [new Uint8Array([42, 43])],
      autoClose: true,
    })
    dialMock.mockResolvedValueOnce(badRelay.result).mockResolvedValueOnce(goodRelay.result)

    const req = new Request('https://worker.test/xhttp', {
      method: 'POST',
      body: Buffer.from(buildVlessPacket({ payload: new Uint8Array([5, 6]) })),
    })
    const res = (await handleXhttp(req, makeConfig(), []))!
    const body = await readAll(res.body!)
    // 客户端绝不会收到 7 字节 Fatal Alert，直接拿到好反代的下行数据
    expect(Array.from(body)).toEqual([0, 0, 42, 43])
    expect(goodRelay.writes.flatMap((c) => Array.from(c))).toEqual([5, 6])
    expect(xhttpDiagnosticCounters().alertRedials).toBe(1)
  })

  it('直连静默超时（stallTimer）→ 自动切换反代入口并恢复下行', async () => {
    vi.useFakeTimers()
    const stalledDirect = makeMockSocket({ via: 'direct', endpoint: 'example.com:443', autoClose: false })
    const goodRelay = makeMockSocket({
      via: 'direct',
      endpoint: '216.36.82.11:443',
      isRelay: true,
      chunks: [new Uint8Array([77, 88])],
      autoClose: true,
    })
    dialMock.mockResolvedValueOnce(stalledDirect.result).mockResolvedValueOnce(goodRelay.result)

    const req = new Request('https://worker.test/xhttp', {
      method: 'POST',
      body: Buffer.from(buildVlessPacket({ payload: new Uint8Array([1, 2, 3]) })),
    })
    const res = (await handleXhttp(req, makeConfig({ dialStallMs: 500 }), []))!
    const readPromise = readAll(res.body!)
    await vi.advanceTimersByTimeAsync(600)
    const body = await readPromise
    expect(Array.from(body)).toEqual([0, 0, 77, 88])
    expect(xhttpDiagnosticCounters().stallRedials).toBe(1)
  })
})

describe('XHTTP UDP/53 转 DoH', () => {
  it('stream-one 在 udpDns=doh 时转发 53 端口 DNS 查询并回写长度前缀帧', async () => {
    const dnsQuery = new Uint8Array([
      0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ])
    const dnsResp = new Uint8Array([
      0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ])
    const fetchMock = vi.fn(async () => new Response(dnsResp, { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)

    const framedQuery = new Uint8Array(2 + dnsQuery.length)
    framedQuery[0] = 0
    framedQuery[1] = dnsQuery.length
    framedQuery.set(dnsQuery, 2)

    const req = new Request('https://worker.test/xhttp', {
      method: 'POST',
      body: Buffer.from(buildVlessPacket({ command: 0x02, host: '8.8.8.8', port: 53, payload: framedQuery })),
    })
    const res = (await handleXhttp(req, makeConfig({ udpDns: 'doh' }), []))!
    expect(res.status).toBe(200)
    const reader = res.body!.getReader()
    expect((await reader.read()).value).toEqual(new Uint8Array([0, 0]))
    const dnsFrame = (await reader.read()).value!
    expect((dnsFrame[0]! << 8) | dnsFrame[1]!).toBe(dnsResp.length)
    expect(Array.from(dnsFrame.subarray(2))).toEqual(Array.from(dnsResp))
    expect(fetchMock).toHaveBeenCalledOnce()
    expect(dialMock).not.toHaveBeenCalled()
    expect(xhttpDiagnosticCounters().udpDohSessions).toBe(1)
    await reader.cancel('done')
  })
})

describe('Tier 2 可选 Durable Object 路由与静态资源短路', () => {
  it('stream-one 永不经 XHTTP_HUB，packet-up/GET 按 sessionId 锚定到 EdgeSessionHub', async () => {
    const kvGet = vi.fn(async () => null)
    const envBase: Env = {
      KV: { get: kvGet, put: vi.fn(), delete: vi.fn() } as unknown as KVNamespace,
      UUID,
      ENABLE_XHTTP: 'true',
    }

    // 1) 静态资源短路：不触发任何 KV 读取
    const fav = await routeDataPlane(new Request('https://worker.test/favicon.ico'), envBase)
    expect(fav).toBeNull()
    expect(kvGet).not.toHaveBeenCalled()

    // 2) 配置 XHTTP_HUB 绑定：验证 packet-up 走 DO，stream-one 不走 DO
    const hub = new EdgeSessionHub({}, envBase)
    const stubFetch = vi.fn((req: Request) => hub.fetch(req))
    const idFromName = vi.fn((name: string) => ({ name }))
    const envWithDo: Env = {
      ...envBase,
      XHTTP_HUB: {
        idFromName,
        get: () => ({ fetch: stubFetch }),
      },
    }

    const sock = makeMockSocket({ chunks: [new Uint8Array([55])], autoClose: true })
    dialMock.mockResolvedValue(sock.result)

    // stream-one 不走 DO
    const s1 = await routeDataPlane(
      new Request('https://worker.test/xhttp', { method: 'POST', body: Buffer.from(buildVlessPacket()) }),
      envWithDo
    )
    expect(s1!.status).toBe(200)
    expect(idFromName).not.toHaveBeenCalled()

    // packet-up 走 DO 并锚定到 sessionId
    const p0 = await routeDataPlane(
      new Request('https://worker.test/xhttp/do-sess-1/0', { method: 'POST', body: Buffer.from(buildVlessPacket()) }),
      envWithDo
    )
    expect(p0!.status).toBe(200)
    expect(idFromName).toHaveBeenCalledWith('do-sess-1')
    expect(stubFetch).toHaveBeenCalledTimes(1)
    expect(xhttpDiagnosticCounters().doRoutedRequests).toBe(1)
  })
})

describe('控制面 XHTTP 高级配置、单值 ALPN h3、hKeepAlivePeriod 语义与导出导入', () => {
  it('校验单值 ALPN（拒绝 h3,h2）与 hKeepAlivePeriod（0 自动 / -1 关闭 / 10~120），并验证旧值平滑回落', () => {
    expect(validateConfigPatch({
      xhttpPreset: 'cdn-compat',
      xhttpMode: 'packet-up',
      xhttpAlpn: 'h3',
      xhttpXmux: true,
      xhttpMaxConcurrency: '16-32',
      xhttpHMaxRequestTimes: '600-850',
      xhttpHMaxReusableSecs: '1800-3000',
      xhttpKeepAlive: 0,
      xhttpMaxPostBytes: '262144-524288',
      xhttpMinPostIntervalMs: '30-50',
      xhttpPaddingBytes: '100-1000',
    })).toEqual([])
    // -1 表示显式关闭保活（对齐 Xray/Mihomo 源码）
    expect(validateConfigPatch({ xhttpKeepAlive: -1 })).toEqual([])
    expect(validateConfigPatch({ xhttpKeepAlive: 45 })).toEqual([])

    // Xray/Mihomo 仅在单值 alpn=["h3"] 时走 QUIC H3，拒绝无效的 h3,h2
    expect(validateConfigPatch({ xhttpAlpn: 'h3,h2' })).toHaveLength(1)
    expect(validateConfigPatch({ xhttpAlpn: 'http/1.1' })).toHaveLength(1)
    expect(validateConfigPatch({ xhttpKeepAlive: 5 })).toHaveLength(1)
    expect(validateConfigPatch({ xhttpKeepAlive: -2 })).toHaveLength(1)
    expect(validateConfigPatch({ xhttpMaxConcurrency: '50-10' })).toHaveLength(1)

    // 旧 KV 中若残留 "h3,h2"，mergeConfig 平滑回落到 h2；-1 保留不被钳制到 0
    const legacy = mergeConfig(DEFAULT_CONFIG, {
      xhttpAlpn: 'h3,h2' as unknown as UserConfig['xhttpAlpn'],
      xhttpKeepAlive: -1,
    })
    expect(legacy.xhttpAlpn).toBe('h2')
    expect(legacy.xhttpKeepAlive).toBe(-1)

    const cfg = mergeConfig(DEFAULT_CONFIG, {
      uuid: UUID,
      enableXhttp: true,
      subVariants: 'vless-xhttp',
      xhttpPreset: 'cdn-compat',
      xhttpMode: 'packet-up',
      xhttpAlpn: 'h3',
      xhttpXmux: true,
      xhttpKeepAlive: -1,
      xhttpPaddingBytes: '',
    })

    const exported = buildConfigExport(cfg, 0)
    expect(pickImportable(exported.config)).toMatchObject({
      xhttpPreset: 'cdn-compat',
      xhttpAlpn: 'h3',
      xhttpKeepAlive: -1,
    })

    const ctx: RenderContext = {
      config: cfg,
      nodes: [{ ip: '1.2.3.4', port: 443, remark: '', colo: '', latency: 0, speed: 0, source: 'official' }],
      domain: 'edge.example.com',
      port: 443,
      ports: [443],
      protocol: 'vless',
      transport: 'xhttp',
    }
    const uri = new URL(vlessUri(ctx.nodes[0]!, ctx, 'xhttp', 'node'))
    expect(uri.searchParams.get('alpn')).toBe('h3')
    const extra = JSON.parse(uri.searchParams.get('extra') ?? '{}') as Record<string, unknown>
    expect(extra).toEqual({
      scMaxEachPostBytes: '262144-524288',
      scMinPostsIntervalMs: '30-50',
      xmux: {
        maxConcurrency: '8-16',
        cMaxReuseTimes: '64-128',
        hMaxRequestTimes: '600-850',
        hMaxReusableSecs: '1800-3000',
        hKeepAlivePeriod: -1,
      },
    })

    const clash = parse(renderClash(ctx)) as { proxies: Array<Record<string, unknown>> }
    expect(clash.proxies[0]).toMatchObject({
      network: 'xhttp',
      alpn: ['h3'],
      'xhttp-opts': {
        mode: 'packet-up',
        'sc-max-each-post-bytes': '262144-524288',
        'sc-min-posts-interval-ms': '30-50',
        'reuse-settings': {
          'h-keep-alive-period': -1,
        },
      },
    })
    const opts = clash.proxies[0]!['xhttp-opts'] as Record<string, unknown>
    expect(opts['no-grpc-header']).toBeUndefined()

    // stream-one 且关闭 padding 与 xmux → 省略空 extra
    const bareCtx: RenderContext = {
      ...ctx,
      config: mergeConfig(cfg, { xhttpMode: 'stream-one', xhttpXmux: false, xhttpPaddingBytes: '' }),
    }
    const bareUri = new URL(vlessUri(ctx.nodes[0]!, bareCtx, 'xhttp', 'bare'))
    expect(bareUri.searchParams.get('extra')).toBeNull()
  })

  it('XMUX maxConcurrency 与 maxConnections 严格互斥（校验、env、merge、导入导出与 Xray/Clash 订阅）', () => {
    // 1) 校验：二选一通过，同时填或同时空报错，越界报错
    expect(validateConfigPatch({ xhttpMaxConcurrency: '', xhttpMaxConnections: '2-4' })).toEqual([])
    expect(validateConfigPatch({ xhttpMaxConcurrency: '8-16', xhttpMaxConnections: '' })).toEqual([])
    expect(validateConfigPatch({ xhttpMaxConnections: '4' })).toEqual([])
    expect(validateConfigPatch({ xhttpMaxConcurrency: '8-16', xhttpMaxConnections: '2-4' })).toHaveLength(1)
    expect(validateConfigPatch({ xhttpMaxConcurrency: '', xhttpMaxConnections: '' })).toHaveLength(1)
    expect(validateConfigPatch({ xhttpMaxConnections: '0' })).toHaveLength(1)
    expect(validateConfigPatch({ xhttpMaxConnections: '65' })).toHaveLength(1)
    expect(validateConfigPatch({ xhttpMaxConnections: '6-2' })).toHaveLength(1)

    // 2) 环境变量互斥解析
    const fromConnEnv = configFromEnv({ XHTTP_MAX_CONNECTIONS: '2-4' })
    expect(fromConnEnv.xhttpMaxConnections).toBe('2-4')
    expect(fromConnEnv.xhttpMaxConcurrency).toBe('')
    const fromBothEnv = configFromEnv({ XHTTP_MAX_CONCURRENCY: '16-32', XHTTP_MAX_CONNECTIONS: '2-4' })
    expect(fromBothEnv.xhttpMaxConcurrency).toBe('16-32')
    expect(fromBothEnv.xhttpMaxConnections).toBe('')
    const fromBadConnEnv = configFromEnv({ XHTTP_MAX_CONNECTIONS: 'bad' })
    expect(fromBadConnEnv.xhttpMaxConcurrency).toBe('8-16')
    expect(fromBadConnEnv.xhttpMaxConnections).toBe('')

    // 3) 部分 patch 合并自动清理对侧字段（含旧配置导入场景）与异常 KV 兜底
    const switchedToConn = mergeConfig(DEFAULT_CONFIG, { xhttpMaxConnections: '2-4' })
    expect(switchedToConn.xhttpMaxConnections).toBe('2-4')
    expect(switchedToConn.xhttpMaxConcurrency).toBe('')
    const switchedBackToConc = mergeConfig(switchedToConn, { xhttpMaxConcurrency: '16-32' })
    expect(switchedBackToConc.xhttpMaxConcurrency).toBe('16-32')
    expect(switchedBackToConc.xhttpMaxConnections).toBe('')
    const corruptedBoth = mergeConfig(DEFAULT_CONFIG, { xhttpMaxConcurrency: '8-16', xhttpMaxConnections: '4' })
    expect(corruptedBoth.xhttpMaxConcurrency).toBe('8-16')
    expect(corruptedBoth.xhttpMaxConnections).toBe('')
    const corruptedEmpty = mergeConfig(DEFAULT_CONFIG, { xhttpMaxConcurrency: '', xhttpMaxConnections: '' })
    expect(corruptedEmpty.xhttpMaxConcurrency).toBe('8-16')
    expect(corruptedEmpty.xhttpMaxConnections).toBe('')

    // 4) 导出与导入保留 maxConnections
    const connCfg = mergeConfig(DEFAULT_CONFIG, {
      uuid: UUID,
      enableXhttp: true,
      subVariants: 'vless-xhttp',
      xhttpMaxConnections: '2-4',
    })
    const exported = buildConfigExport(connCfg, 0)
    expect(pickImportable(exported.config)).toMatchObject({
      xhttpMaxConcurrency: '',
      xhttpMaxConnections: '2-4',
    })

    // 5) Xray URI 与 Clash YAML 仅下发 maxConnections / max-connections，不下发 maxConcurrency
    const ctx: RenderContext = {
      config: connCfg,
      nodes: [{ ip: '1.2.3.4', port: 443, remark: '', colo: '', latency: 0, speed: 0, source: 'official' }],
      domain: 'edge.example.com',
      port: 443,
      ports: [443],
      protocol: 'vless',
      transport: 'xhttp',
    }
    const uri = new URL(vlessUri(ctx.nodes[0]!, ctx, 'xhttp', 'conn-node'))
    const extra = JSON.parse(uri.searchParams.get('extra') ?? '{}') as { xmux: Record<string, unknown> }
    expect(extra.xmux.maxConnections).toBe('2-4')
    expect(extra.xmux.maxConcurrency).toBeUndefined()

    const clash = parse(renderClash(ctx)) as { proxies: Array<{ 'xhttp-opts': { 'reuse-settings': Record<string, unknown> } }> }
    const reuse = clash.proxies[0]!['xhttp-opts']['reuse-settings']
    expect(reuse['max-connections']).toBe('2-4')
    expect(reuse['max-concurrency']).toBeUndefined()
  })

  it('stream-up 服务端心跳使用 20-80s 随机周期与 100-1000B 零分配随机负载并带完整 CORS 头', async () => {
    vi.useFakeTimers()
    const sock = makeMockSocket({ chunks: [new Uint8Array([1, 2])], autoClose: false })
    dialMock.mockResolvedValue(sock.result)

    let upCtrl: ReadableStreamDefaultController<Uint8Array> | undefined
    const upBody = new ReadableStream<Uint8Array>({
      start(c) {
        upCtrl = c
        c.enqueue(buildVlessPacket())
      },
    })
    const upRes = (await handleXhttp(
      new Request('https://worker.test/xhttp/hb-sid', {
        method: 'POST',
        body: upBody,
        duplex: 'half',
      } as RequestInit),
      makeConfig(),
      []
    ))!
    expect(upRes.headers.get('Access-Control-Allow-Origin')).toBe('*')
    expect(upRes.headers.get('Access-Control-Allow-Methods')).toBe('GET, POST')

    // 关联 GET 下行，避免 30s 未关联超时关闭上传流
    const downRes = (await handleXhttp(
      new Request('https://worker.test/xhttp/hb-sid', { method: 'GET' }),
      makeConfig(),
      []
    ))!
    const downReader = downRes.body!.getReader()
    expect((await downReader.read()).value).toEqual(new Uint8Array([0, 0]))

    const reader = upRes.body!.getReader()
    const firstRead = reader.read()
    await vi.advanceTimersByTimeAsync(80_000)
    const { done, value } = await firstRead
    expect(done).toBe(false)
    expect(value!.byteLength).toBeGreaterThanOrEqual(100)
    expect(value!.byteLength).toBeLessThanOrEqual(1000)
    expect(value!.every((b) => b === 0x58)).toBe(true)

    upCtrl!.close()
    await reader.cancel('done')
    await downReader.cancel('done')
  })
})
