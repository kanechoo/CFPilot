/**
 * 数据面 10ms CPU 优化与可靠性修复 —— 回归测试。
 *
 * 覆盖 docs/dataplane-cpu-10ms-analysis.md 的全部核心改动：
 *  - P0-2：WS 上行稳态同步快路径（ArrayBuffer / ArrayBufferView 保序、混发 Blob 保序）+ DownlinkPacer 同步阈值检查
 *  - P0-3：CF 网段域名 TCP Loop 短路记忆（二次请求跳过必败直连）
 *  - P0-5：TrafficMeter 字节 + 块数双维度 1013 温和轮换
 *  - P1-1：readBodyLimited 单块零拷贝 + readXhttpHeaderRaw 直通底层 reader
 *  - P1-2：guard 预编译 CIDR + truncateCloseReason 代理对安全截断
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createHash } from 'node:crypto'
import { DownlinkPacer } from '../src/protocols/stream'
import { UplinkQueue } from '../src/protocols/uplink-queue'
import { readBodyLimited } from '../src/util'
import { blockedTarget } from '../src/outbound/guard'
import { readXhttpHeaderRaw } from '../src/protocols/xhttp-header'
import { DEFAULT_CONFIG } from '../src/config'

const connectCalls: string[] = []
let failTcpLoopHosts = new Set<string>()
let keepOpenReadable = false
const writtenChunks: Uint8Array[] = []

vi.mock('cloudflare:sockets', () => ({
  connect: (address: { hostname: string; port: number }) => {
    const host = address.hostname
    connectCalls.push(host)
    return {
      opened: (async () => {
        if (failTcpLoopHosts.has(host)) {
          throw new Error('proxy request failed, cannot connect to the specified address')
        }
      })(),
      readable: new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(new Uint8Array([1, 2, 3]))
          if (!keepOpenReadable) c.close()
        },
      }),
      writable: new WritableStream<Uint8Array>({
        write(chunk) {
          writtenChunks.push(new Uint8Array(chunk))
        },
      }),
      close: () => Promise.resolve(),
    }
  },
}))

const { dial, clearCfLoopCache } = await import('../src/outbound/dial')
const { clearDnsCache } = await import('../src/outbound/doh')
const { clearEndpointHealth, clearRelaySuccessMemory } = await import('../src/outbound/endpoint-health')
const { handleWebSocket, truncateCloseReason } = await import('../src/protocols/websocket-self')

const TROJAN_PASSWORD = 'cpu-opt-trojan-pass'

function buildTrojanHeader(password: string, hostname: string, port: number): Uint8Array {
  const digest = createHash('sha224').update(password).digest('hex')
  const name = new TextEncoder().encode(hostname)
  return new Uint8Array([
    ...new TextEncoder().encode(`${digest}\r\n`),
    0x01,
    0x03,
    name.length,
    ...name,
    (port >> 8) & 0xff,
    port & 0xff,
    ...new TextEncoder().encode('\r\n'),
  ])
}

class FakeWebSocket {
  closed: { code: number; reason: string } | null = null
  sent: Uint8Array[] = []
  binaryType = ''
  private listeners: Record<string, Array<(ev: { data: unknown }) => void>> = {}
  accept(): void {}
  send(data: Uint8Array): void {
    this.sent.push(new Uint8Array(data))
  }
  close(code?: number, reason?: string): void {
    this.closed = { code: code ?? 1005, reason: reason ?? '' }
  }
  addEventListener(type: string, fn: (ev: { data: unknown }) => void): void {
    ;(this.listeners[type] ??= []).push(fn)
  }
  emit(type: string, ev: { data: unknown }): void {
    for (const fn of this.listeners[type] ?? []) fn(ev)
  }
}

let lastPair: { client: FakeWebSocket; server: FakeWebSocket } | null = null
class RecordingWebSocketPair {
  client = new FakeWebSocket()
  server = new FakeWebSocket()
  constructor() {
    lastPair = this
  }
}

const flush = async (ticks = 15): Promise<void> => {
  for (let i = 0; i < ticks; i++) await Promise.resolve()
}

beforeEach(() => {
  connectCalls.length = 0
  writtenChunks.length = 0
  keepOpenReadable = false
  failTcpLoopHosts = new Set()
  clearCfLoopCache()
  clearDnsCache()
  clearEndpointHealth()
  clearRelaySuccessMemory()
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('P0-2：DownlinkPacer 同步阈值与 UplinkQueue.isIdle', () => {
  it('DownlinkPacer.shouldYield 同步判定，仅达阈值时返回 true', async () => {
    const yieldFn = vi.fn(async () => {})
    const pacer = new DownlinkPacer(1024, yieldFn)

    expect(pacer.shouldYield(512)).toBe(false)
    expect(pacer.shouldYield(511)).toBe(false)
    expect(yieldFn).not.toHaveBeenCalled()

    expect(pacer.shouldYield(1)).toBe(true)
    expect(pacer.yieldCount).toBe(1)
    await pacer.yieldNow()
    expect(yieldFn).toHaveBeenCalledTimes(1)
  })

  it('UplinkQueue.isIdle 精确反映链上是否有任务在飞', async () => {
    const queue = new UplinkQueue()
    expect(queue.isIdle).toBe(true)

    let release!: () => void
    const pending = queue.run(
      () =>
        new Promise<void>((resolve) => {
          release = resolve
        })
    )
    expect(queue.isIdle).toBe(false)
    await Promise.resolve()
    release()
    await pending
    await flush(4)
    expect(queue.isIdle).toBe(true)
  })
})

describe('P0-3：CF 网段域名 TCP Loop 短路记忆', () => {
  it('首次直连撞 TCP Loop 后，二次请求跳过必败直连直接走反代', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '104.16.0.10' }] }),
          { status: 200, headers: { 'content-type': 'application/dns-json' } }
        )
      )
    )
    failTcpLoopHosts = new Set(['cf-loop.example'])
    const relay = [{ ip: '198.51.100.9', port: 443, label: '198.51.100.9:443' }]

    // 首次请求：先尝试域名直连 → 撞 TCP Loop → 回退反代成功并记入短路缓存
    const first = await dial({
      hostname: 'cf-loop.example',
      port: 443,
      resolvePreferred: true,
      relay,
      timeoutMs: 1000,
    })
    expect(first.isRelay).toBe(true)
    expect(connectCalls).toContain('cf-loop.example')
    expect(connectCalls).toContain('198.51.100.9')

    // 二次请求：命中 CF TCP Loop 记忆，直接走反代，完全不再尝试 doomed 直连
    connectCalls.length = 0
    const second = await dial({
      hostname: 'cf-loop.example',
      port: 443,
      resolvePreferred: true,
      relay,
      timeoutMs: 1000,
    })
    expect(second.isRelay).toBe(true)
    expect(connectCalls).toEqual(['198.51.100.9'])
  })
})

describe('P0-2 + P0-5：WS 稳态同步上行快路径与块数温和轮换', () => {
  it('下行首字节确认后，稳态 ArrayBuffer / Uint8Array / Blob 混发严格保序，且小包块数超限触发 1013', async () => {
    ;(globalThis as { WebSocketPair?: unknown }).WebSocketPair = RecordingWebSocketPair
    lastPair = null
    keepOpenReadable = true

    const request = new Request('https://dp.example.com/t', { headers: { upgrade: 'websocket' } })
    const config = {
      ...DEFAULT_CONFIG,
      uuid: '11111111-2222-3333-4444-555555555555',
      trojanPassword: TROJAN_PASSWORD,
      enableTrojan: true,
      trojanPath: '/t',
      resolvePreferred: false,
      dataBudgetMB: 1, // 块数上限 = 512
    }

    await handleWebSocket(request, 'trojan', config, [])
    const server = lastPair!.server

    // 建连并等待下行首字节（mock readable 发出 [1, 2, 3] 且保持打开 → downlinkBytes > 0）
    server.emit('message', { data: buildTrojanHeader(TROJAN_PASSWORD, '203.0.113.5', 443).buffer })
    await flush(30)
    expect(server.sent.length).toBeGreaterThanOrEqual(1)
    expect(server.closed).toBeNull()

    // 稳态同步快路径（ArrayBuffer + Uint8Array）+ 混入异步 Blob + 紧随 ArrayBuffer
    server.emit('message', { data: new Uint8Array([10]).buffer })
    server.emit('message', { data: new Uint8Array([20]) })
    server.emit('message', { data: new Blob([new Uint8Array([30])]) })
    server.emit('message', { data: new Uint8Array([40]).buffer })
    await flush(40)
    await new Promise((r) => setTimeout(r, 20))

    // 严格 FIFO 保序（不因稳态快路径与异步 Blob 交错而换序）
    const bytes = writtenChunks.flatMap((c) => Array.from(c))
    expect(bytes).toEqual([10, 20, 30, 40])
    expect(server.closed).toBeNull()

    // 继续发送小包触发块数上限（512 块，总字节仅 ~51 KB << 1 MB）→ 1013 温和轮换
    const small = new Uint8Array(100)
    for (let i = 0; i < 520 && !server.closed; i++) {
      server.emit('message', { data: small.buffer })
    }
    await flush(20)
    expect(server.closed).not.toBeNull()
    expect(server.closed!.code).toBe(1013)
    expect(server.closed!.reason).toContain('流量')
  })
})

describe('P1-1：readBodyLimited 单块零拷贝与 readXhttpHeaderRaw 直通 reader', () => {
  it('readBodyLimited 收到单个 chunk 时零拷贝直接返回原 Uint8Array 引用', async () => {
    const original = new Uint8Array([10, 20, 30, 40])
    const req = new Request('https://dp.example.com/x', {
      method: 'POST',
      body: new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(original)
          c.close()
        },
      }),
      // @ts-expect-error Node fetch duplex option
      duplex: 'half',
    })
    const out = await readBodyLimited(req, 1024)
    expect(out).toBe(original)
  })

  it('readXhttpHeaderRaw 直接暴露 leftover 与底层 reader（无二次 ReadableStream 包装）', async () => {
    const uuid = '11111111-2222-3333-4444-555555555555'
    const uuidBytes = new Uint8Array([
      0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33,
      0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    ])
    // VLESS header: ver(0) + uuid(16) + addonLen(0) + cmd(1=TCP) + port(443) + atyp(1=IPv4) + 203.0.113.8 + leftover("HI")
    const firstChunk = new Uint8Array([
      0x00,
      ...uuidBytes,
      0x00,
      0x01,
      0x01,
      0xbb,
      0x01,
      203,
      0,
      113,
      8,
      0x48,
      0x49,
    ])
    const secondChunk = new Uint8Array([0x21, 0x22])
    const req = new Request('https://dp.example.com/xhttp', {
      method: 'POST',
      body: new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(firstChunk)
          c.enqueue(secondChunk)
          c.close()
        },
      }),
      // @ts-expect-error Node fetch duplex option
      duplex: 'half',
    })
    const res = await readXhttpHeaderRaw(req, { ...DEFAULT_CONFIG, uuid })
    expect(res).not.toBeNull()
    expect(res!.header.hostname).toBe('203.0.113.8')
    expect(res!.header.port).toBe(443)
    expect(Array.from(res!.leftover)).toEqual([0x48, 0x49])
    const next = await res!.reader.read()
    expect(next.done).toBe(false)
    expect(Array.from(next.value!)).toEqual([0x21, 0x22])
    await res!.reader.cancel()
  })
})

describe('P1-2：guard 预编译 CIDR 与 truncateCloseReason 代理对边界', () => {
  it('预编译 IPv4 策略表准确拦截私网/环回/元数据段并放行公网 IP', () => {
    expect(blockedTarget('127.0.0.1')).not.toBeNull()
    expect(blockedTarget('10.25.0.1')).not.toBeNull()
    expect(blockedTarget('172.16.0.1')).not.toBeNull()
    expect(blockedTarget('192.168.1.1')).not.toBeNull()
    expect(blockedTarget('169.254.169.254')).not.toBeNull()
    expect(blockedTarget('100.64.0.1')).not.toBeNull()
    expect(blockedTarget('203.0.113.10')).toBeNull()
    expect(blockedTarget('8.8.8.8')).toBeNull()
  })

  it('truncateCloseReason 在 4 字节 emoji 代理对处截断时不产生孤立代理字符', () => {
    const emojiStr = '🚀'.repeat(40) // 160 UTF-8 字节
    const cut = truncateCloseReason(emojiStr, 123)
    const encoded = new TextEncoder().encode(cut)
    expect(encoded.length).toBeLessThanOrEqual(123)
    expect(cut.endsWith('…')).toBe(true)
    // 往返解码无 U+FFFD
    expect(new TextDecoder().decode(encoded)).toBe(cut)
    expect(cut).not.toContain('�')
  })
})
