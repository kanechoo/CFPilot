/**
 * 生产日志排障回归测试：
 *  1. `Network connection lost.` 未捕获拒绝根治（uploadReader.closed / socket.closed / tunnel writer+reader.closed）；
 *  2. Google 自有域名（www.gstatic.com / youtube.com 等 prefersDirectOutbound 目标）跳过冗余 DoH 预解析；
 *  3. 数据面配置快照 60s 鲜活 + 300s Stale-While-Revalidate 消除 test delay 并发 KV 惊群。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { DEFAULT_CONFIG } from '../src/config'
import { getCompiledDataPlane, invalidateConfig } from '../src/routes/shared'
import type { Env, UserConfig } from '../src/types'

let connectHandler: (
  addr: { hostname: string; port: number }
) => {
  opened: Promise<unknown>
  closed?: Promise<unknown>
  readable: ReadableStream<Uint8Array>
  writable: WritableStream<Uint8Array>
  close: () => Promise<void>
} = () => {
  throw new Error('connectHandler not set')
}

vi.mock('cloudflare:sockets', () => ({
  connect: (addr: { hostname: string; port: number }) => connectHandler(addr),
}))

const { dial } = await import('../src/outbound/dial')
const { handleStreamOne } = await import('../src/protocols/xhttp-stream-one')
const { createIsolateMemoryLedger } = await import('../src/protocols/xhttp-window')

const TEST_UUID = '11111111-2222-3333-4444-555555555555'

function buildVlessHeader(uuid: string, host: string, port = 443): Uint8Array {
  const hex = uuid.replace(/-/g, '')
  const uuidBytes = new Uint8Array(16)
  for (let i = 0; i < 16; i++) uuidBytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  const hostBytes = new TextEncoder().encode(host)
  return new Uint8Array([
    0x00,
    ...uuidBytes,
    0x00,
    0x01,
    (port >> 8) & 0xff,
    port & 0xff,
    0x02,
    hostBytes.length,
    ...hostBytes,
    0x16,
    0x03,
    0x01,
  ])
}

describe('1. Network connection lost. 未捕获 Promise 拒绝根治', () => {
  let unhandled: unknown[] = []
  const onUnhandled = (reason: unknown): void => {
    unhandled.push(reason)
  }

  beforeEach(() => {
    unhandled = []
    process.on('unhandledRejection', onUnhandled)
  })

  afterEach(() => {
    process.off('unhandledRejection', onUnhandled)
    vi.unstubAllGlobals()
  })

  it('客户端在 connect() 在途期间断开导致 request.body 报 Network connection lost. 时，零未捕获拒绝且立即收尾关闭', async () => {
    let resolveOpened!: () => void
    let rejectSocketClosed!: (err: Error) => void
    let markConnected!: () => void
    const connectStarted = new Promise<void>((r) => {
      markConnected = r
    })
    let socketCloseCalls = 0
    connectHandler = () => {
      markConnected()
      return {
        opened: new Promise<void>((r) => {
          resolveOpened = r
        }),
        closed: new Promise<void>((_, rej) => {
          rejectSocketClosed = rej
        }),
        readable: new ReadableStream<Uint8Array>({ start() {} }),
        writable: new WritableStream<Uint8Array>({ write() {} }),
        close: async () => {
          socketCloseCalls += 1
        },
      }
    }

    let bodyCtrl!: ReadableStreamDefaultController<Uint8Array>
    const body = new ReadableStream<Uint8Array>({
      start(c) {
        bodyCtrl = c
        c.enqueue(buildVlessHeader(TEST_UUID, 'www.gstatic.com', 443))
      },
    })
    const req = new Request('https://dp.example.com/xhttp', {
      method: 'POST',
      body,
      // @ts-expect-error Node fetch duplex option
      duplex: 'half',
    })
    const cfg: UserConfig = {
      ...DEFAULT_CONFIG,
      uuid: TEST_UUID,
      enableXhttp: true,
      resolvePreferred: false,
    }
    const waitTasks: Promise<unknown>[] = []
    const res = await handleStreamOne(req, cfg, [], createIsolateMemoryLedger(), {
      waitUntil: (p) => waitTasks.push(p),
    })
    expect(res).not.toBeNull()

    // 等到 connect() 真正进入 ongoing 状态
    await connectStarted

    // 模拟客户端在 connect() 仍在途时重置 H2 流：request.body 与 socket.closed 同步抛 Network connection lost.
    bodyCtrl.error(new Error('Network connection lost.'))
    rejectSocketClosed(new Error('Network connection lost.'))
    await new Promise((r) => setTimeout(r, 20))

    // 之后迟到的 connect 建连成功时应被立即关闭（不泄漏句柄）
    resolveOpened()
    await Promise.allSettled(waitTasks)
    await new Promise((r) => setTimeout(r, 30))

    expect(unhandled).toEqual([])
    expect(socketCloseCalls).toBeGreaterThanOrEqual(1)
  })

  it('dial() 底层 socket.closed 异步 reject Network connection lost. 时不产生未捕获拒绝', async () => {
    let rejectClosed!: (err: Error) => void
    connectHandler = () => ({
      opened: Promise.resolve(),
      closed: new Promise<void>((_, rej) => {
        rejectClosed = rej
      }),
      readable: new ReadableStream<Uint8Array>({ start() {} }),
      writable: new WritableStream<Uint8Array>({ write() {} }),
      close: async () => {},
    })

    const dialed = await dial({
      hostname: '203.0.113.10',
      port: 443,
      resolvePreferred: false,
      timeoutMs: 1000,
    })
    rejectClosed(new Error('Network connection lost.'))
    await new Promise((r) => setTimeout(r, 20))
    await dialed.close?.()
    expect(unhandled).toEqual([])
  })
})

describe('2. Google 自有域名（prefersDirectOutbound）跳过冗余 DoH 预解析', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('www.gstatic.com 与 googlevideo.com 在 resolvePreferred=true 时跳过 DoH fetch 直接 connect', async () => {
    const fetchMock = vi.fn(async () =>
      new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '142.250.196.67' }] }), {
        status: 200,
        headers: { 'content-type': 'application/dns-json' },
      })
    )
    vi.stubGlobal('fetch', fetchMock)

    const dialedHosts: string[] = []
    connectHandler = (addr) => {
      dialedHosts.push(addr.hostname)
      return {
        opened: Promise.resolve(),
        readable: new ReadableStream<Uint8Array>({ start() {} }),
        writable: new WritableStream<Uint8Array>({ write() {} }),
        close: async () => {},
      }
    }

    await dial({ hostname: 'www.gstatic.com', port: 443, resolvePreferred: true, timeoutMs: 1000 })
    await dial({ hostname: 'rr1---sn-nx57ynsk.googlevideo.com', port: 443, resolvePreferred: true, timeoutMs: 1000 })

    expect(fetchMock).not.toHaveBeenCalled()
    expect(dialedHosts).toEqual(['www.gstatic.com', 'rr1---sn-nx57ynsk.googlevideo.com'])
  })

  it('非 Google 域名在 resolvePreferred=true 时仍正常执行 DoH 预解析', async () => {
    const fetchMock = vi.fn(async () =>
      new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] }), {
        status: 200,
        headers: { 'content-type': 'application/dns-json' },
      })
    )
    vi.stubGlobal('fetch', fetchMock)
    connectHandler = () => ({
      opened: Promise.resolve(),
      readable: new ReadableStream<Uint8Array>({ start() {} }),
      writable: new WritableStream<Uint8Array>({ write() {} }),
      close: async () => {},
    })

    await dial({ hostname: 'non-google-test.example', port: 443, resolvePreferred: true, timeoutMs: 1000 })
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })
})

describe('3. 数据面配置缓存 60s 鲜活 + 300s Stale-While-Revalidate 防惊群', () => {
  beforeEach(() => {
    invalidateConfig()
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-12-20T08:00:00Z'))
  })

  afterEach(() => {
    vi.useRealTimers()
    invalidateConfig()
  })

  it('60s 内零 KV 读取；60s~300s 突发 5 并发仅触发 1 次后台刷新且不阻塞热路径', async () => {
    let kvGets = 0
    let version = 1
    let releaseSecondRead!: () => void
    const env = {
      UUID: TEST_UUID,
      KV: {
        get: async (key: string) => {
          if (key !== 'CONFIG') return null
          kvGets += 1
          if (kvGets === 2) {
            await new Promise<void>((r) => {
              releaseSecondRead = r
            })
          }
          return JSON.stringify({ subName: `v${version}` })
        },
        put: async () => {},
        delete: async () => {},
        list: async () => ({ keys: [], list_complete: true }),
      },
    } as unknown as Env

    const bgTasks: Promise<unknown>[] = []
    const ctx = { waitUntil: (p: Promise<unknown>) => bgTasks.push(p) }

    // 冷启动首次读 KV
    const r1 = await getCompiledDataPlane(env, ctx)
    expect(r1.config.subName).toBe('v1')
    expect(kvGets).toBe(1)

    // 45s 后仍在 60s 鲜活窗口内：零 KV 读
    vi.advanceTimersByTime(45_000)
    const r2 = await getCompiledDataPlane(env, ctx)
    expect(r2).toBe(r1)
    expect(kvGets).toBe(1)

    // 70s 后进入 SWR 窗口（60s~300s）：模拟 test delay 5 并发突发
    version = 2
    vi.advanceTimersByTime(25_000)
    const burst = await Promise.all([
      getCompiledDataPlane(env, ctx),
      getCompiledDataPlane(env, ctx),
      getCompiledDataPlane(env, ctx),
      getCompiledDataPlane(env, ctx),
      getCompiledDataPlane(env, ctx),
    ])
    // 全部 5 条立即命中旧快照不阻塞，后台仅触发 1 次 KV 读取（零惊群）
    for (const r of burst) expect(r.config.subName).toBe('v1')
    expect(kvGets).toBe(2)
    expect(bgTasks).toHaveLength(1)

    // 后台刷新落定后，后续请求直接拿到新快照 v2 且零新增 KV 读
    releaseSecondRead()
    await Promise.all(bgTasks)
    const r3 = await getCompiledDataPlane(env, ctx)
    expect(r3.config.subName).toBe('v2')
    expect(kvGets).toBe(2)
  })
})
