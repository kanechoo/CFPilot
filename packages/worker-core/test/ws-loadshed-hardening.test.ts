/**
 * WebSocket `loadShed` 与级联 `internal error` 根治方案回归测试。
 *
 * 覆盖 docs/ws-loadshed-internal-error-forensics.md 全部落地改动：
 *  - 方案二：`enableWs` / `ENABLE_WS` 开关（配置、校验、导出、订阅变体过滤、数据面路由短路）
 *  - 方案三：关闭 `allowHalfOpen` 改为标准 `server.accept()` + 建连后双向空闲超时（`wsIdleTimeoutMs`）
 *  - 方案四：单 isolate 活跃 WS 软并发水位保护（超 48 条优先回收空闲 >30s 连接）与 `activeWsSessionCount` 归零
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { DEFAULT_CONFIG, configFromEnv, mergeConfig } from '../src/config'
import { validateConfigPatch } from '../src/config-validate'
import { buildConfigExport } from '../src/config-transfer'
import { resolveSubVariants } from '../src/sub-engine'
import { routeDataPlane } from '../src/routes/data'
import { invalidateConfig } from '../src/routes/shared'
import type { Env, UserConfig } from '../src/types'

let socketCloseCount = 0
let lastDownController: ReadableStreamDefaultController<Uint8Array> | null = null

vi.mock('cloudflare:sockets', () => ({
  connect: () => ({
    opened: Promise.resolve(),
    readable: new ReadableStream<Uint8Array>({
      start(controller) {
        lastDownController = controller
        controller.enqueue(new Uint8Array([0x16, 0x03, 0x03]))
      },
    }),
    writable: new WritableStream<Uint8Array>({
      write() {},
    }),
    close: () => {
      socketCloseCount += 1
      return Promise.resolve()
    },
  }),
}))

const {
  handleWebSocket,
  activeWsSessionCount,
  diagnosticCounters,
} = await import('../src/protocols/websocket-self')

const TEST_UUID = '11111111-2222-3333-4444-555555555555'

function buildVlessHeader(uuid: string, host = '203.0.113.10', port = 443): Uint8Array {
  const hex = uuid.replace(/-/g, '')
  const uuidBytes = new Uint8Array(16)
  for (let i = 0; i < 16; i++) uuidBytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  const ipParts = host.split('.').map(Number)
  return new Uint8Array([
    0x00,
    ...uuidBytes,
    0x00,
    0x01,
    (port >> 8) & 0xff,
    port & 0xff,
    0x01,
    ipParts[0]!,
    ipParts[1]!,
    ipParts[2]!,
    ipParts[3]!,
    0x41,
    0x42,
  ])
}

class MockWebSocket {
  acceptArgs: unknown[][] = []
  closed: { code: number; reason: string } | null = null
  sent: Uint8Array[] = []
  binaryType = ''
  private listeners: Record<string, Array<(ev: { data?: unknown }) => void>> = {}

  accept(...args: unknown[]): void {
    this.acceptArgs.push(args)
  }
  send(data: Uint8Array): void {
    this.sent.push(new Uint8Array(data))
  }
  close(code?: number, reason?: string): void {
    this.closed = { code: code ?? 1005, reason: reason ?? '' }
  }
  addEventListener(type: string, fn: (ev: { data?: unknown }) => void): void {
    ;(this.listeners[type] ??= []).push(fn)
  }
  emit(type: string, ev: { data?: unknown } = {}): void {
    for (const fn of this.listeners[type] ?? []) fn(ev)
  }
}

const createdPairs: Array<{ client: MockWebSocket; server: MockWebSocket }> = []
class MockWebSocketPair {
  client = new MockWebSocket()
  server = new MockWebSocket()
  constructor() {
    createdPairs.push(this)
  }
}

async function flush(ticks = 15): Promise<void> {
  for (let i = 0; i < ticks; i++) await Promise.resolve()
}

function makeConfig(extra: Partial<UserConfig> = {}): UserConfig {
  return {
    ...DEFAULT_CONFIG,
    uuid: TEST_UUID,
    wsPath: '/ws',
    enableWs: true,
    enableTrojan: false,
    enableXhttp: true,
    resolvePreferred: false,
    wsIdleTimeoutMs: 10_000,
    ...extra,
  }
}

beforeEach(() => {
  socketCloseCount = 0
  lastDownController = null
  createdPairs.length = 0
  invalidateConfig()
  ;(globalThis as { WebSocketPair?: unknown }).WebSocketPair = MockWebSocketPair
})

afterEach(() => {
  for (const pair of createdPairs) {
    pair.server.emit('close')
  }
  createdPairs.length = 0
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('方案二：enableWs 与 wsIdleTimeoutMs 配置、校验、导出与路由短路', () => {
  it('默认值、环境变量解析、夹取合并与导入导出白名单全部生效', () => {
    // 全新安装默认关闭 WS 与 Trojan，仅启用 XHTTP
    expect(DEFAULT_CONFIG.enableWs).toBe(false)
    expect(DEFAULT_CONFIG.enableTrojan).toBe(false)
    expect(DEFAULT_CONFIG.enableXhttp).toBe(true)
    expect(DEFAULT_CONFIG.wsIdleTimeoutMs).toBe(120_000)

    const envCfg = configFromEnv({
      ENABLE_WS: 'true',
      WS_IDLE_TIMEOUT_MS: '60000',
    } as unknown as Env)
    expect(envCfg.enableWs).toBe(true)
    expect(envCfg.wsIdleTimeoutMs).toBe(60_000)
    expect(configFromEnv({ ENABLE_WS: 'false' } as unknown as Env).enableWs).toBe(false)

    expect(configFromEnv({ WS_IDLE_TIMEOUT_MS: '0' } as unknown as Env).wsIdleTimeoutMs).toBe(0)
    expect(mergeConfig(DEFAULT_CONFIG, { enableWs: false, wsIdleTimeoutMs: 2000 }).wsIdleTimeoutMs).toBe(5_000)
    expect(mergeConfig(DEFAULT_CONFIG, { wsIdleTimeoutMs: 0 }).wsIdleTimeoutMs).toBe(0)
    expect(mergeConfig(DEFAULT_CONFIG, { wsIdleTimeoutMs: 9_999_999 }).wsIdleTimeoutMs).toBe(3_600_000)

    expect(validateConfigPatch({ enableWs: false, wsIdleTimeoutMs: 0 })).toEqual([])
    expect(validateConfigPatch({ wsIdleTimeoutMs: 120_000 })).toEqual([])
    expect(validateConfigPatch({ wsIdleTimeoutMs: 1000 })).toHaveLength(1)
    expect(validateConfigPatch({ wsIdleTimeoutMs: -1 })).toHaveLength(1)

    const exported = buildConfigExport(makeConfig({ enableWs: false, wsIdleTimeoutMs: 90_000 }))
    expect(exported.config.enableWs).toBe(false)
    expect(exported.config.wsIdleTimeoutMs).toBe(90_000)
  })

  it('enableWs=false 时，routeDataPlane 直接对 /ws 升级请求返回 null 且不建立 WebSocket', async () => {
    const req = new Request('https://dp.example.com/ws', {
      headers: { Upgrade: 'websocket' },
    })
    const res = await routeDataPlane(req, {
      UUID: TEST_UUID,
      WS_PATH: '/ws',
      ENABLE_WS: 'false',
      ENABLE_XHTTP: 'true',
    } as unknown as Env)
    expect(res).toBeNull()
    expect(createdPairs).toHaveLength(0)
  })

  it('enableWs=false 时，resolveSubVariants 自动剔除 vless-ws 并回落至已启用的 vless-xhttp', () => {
    const got = resolveSubVariants('vless-ws,vless-xhttp', {
      enableWs: false,
      enableTrojan: false,
      enableXhttp: true,
    })
    expect(got).toEqual(['vless-xhttp'])

    const fallback = resolveSubVariants('vless-ws', {
      enableWs: false,
      enableTrojan: false,
      enableXhttp: true,
    })
    expect(fallback).toEqual(['vless-xhttp'])
  })
})

describe('方案三与方案四：标准 accept()、双向空闲超时与并发水位回收', () => {
  it('调用标准 server.accept()（不再开启 allowHalfOpen: true）且空闲超时后自动优雅关闭并释放句柄', async () => {
    vi.useFakeTimers()
    const beforeIdleCount = diagnosticCounters().idleTimeouts
    const cfg = makeConfig({ wsIdleTimeoutMs: 10_000 })
    const req = new Request('https://dp.example.com/ws', { headers: { upgrade: 'websocket' } })

    await handleWebSocket(req, 'vless', cfg, [])
    const server = createdPairs[0]!.server
    expect(server.acceptArgs).toEqual([[]])
    expect(activeWsSessionCount()).toBe(1)

    // 发送合法 VLESS 首包，完成建连并收到首个下行块
    server.emit('message', { data: buildVlessHeader(TEST_UUID).buffer })
    await flush(30)
    expect(server.closed).toBeNull()

    // 7 秒时活跃一次上行 → 刷新 lastActivityAt，到 14 秒仍不应超时
    await vi.advanceTimersByTimeAsync(7_000)
    server.emit('message', { data: new Uint8Array([0x01]).buffer })
    await flush(10)
    await vi.advanceTimersByTimeAsync(7_000)
    expect(server.closed).toBeNull()

    // 继续完全静默超过 10 秒 → 触发空闲超时，主动 close(1000) 并归零活跃计数
    await vi.advanceTimersByTimeAsync(5_000)
    expect(server.closed).not.toBeNull()
    expect(server.closed!.code).toBe(1000)
    expect(server.closed!.reason).toContain('空闲超时')
    expect(socketCloseCount).toBe(1)
    expect(activeWsSessionCount()).toBe(0)
    expect(diagnosticCounters().idleTimeouts).toBeGreaterThan(beforeIdleCount)
  })

  it('wsIdleTimeoutMs=0 时关闭空闲超时，长静默连接保持打开直至主动关闭', async () => {
    vi.useFakeTimers()
    const cfg = makeConfig({ wsIdleTimeoutMs: 0 })
    const req = new Request('https://dp.example.com/ws', { headers: { upgrade: 'websocket' } })

    await handleWebSocket(req, 'vless', cfg, [])
    const server = createdPairs[0]!.server
    server.emit('message', { data: buildVlessHeader(TEST_UUID).buffer })
    await flush(30)

    await vi.advanceTimersByTimeAsync(600_000)
    expect(server.closed).toBeNull()
    expect(activeWsSessionCount()).toBe(1)

    server.emit('close')
    expect(activeWsSessionCount()).toBe(0)
  })

  it('单 isolate 活跃 WS 达 48 条水位时，新连接到达会优先回收空闲超过 30s 的最老连接', async () => {
    vi.useFakeTimers()
    const beforeEvictions = diagnosticCounters().pressureEvictions
    // 空闲超时设大（600s），专门验证 48 条水位下的 30s 压力回收机制
    const cfg = makeConfig({ wsIdleTimeoutMs: 600_000 })
    const headerBuf = buildVlessHeader(TEST_UUID).buffer

    // 建立 48 条已建连的 WS 会话
    for (let i = 0; i < 48; i++) {
      await handleWebSocket(new Request('https://dp.example.com/ws', { headers: { upgrade: 'websocket' } }), 'vless', cfg, [])
      createdPairs[i]!.server.emit('message', { data: headerBuf })
    }
    await flush(30)
    expect(activeWsSessionCount()).toBe(48)

    // 推进 35 秒，同时让第 1..47 条收到一次下行刷新活跃时间，唯独第 0 条保持空闲 35 秒
    await vi.advanceTimersByTimeAsync(35_000)
    for (let i = 1; i < 48; i++) {
      createdPairs[i]!.server.emit('message', { data: new Uint8Array([0x99]).buffer })
    }
    await flush(10)

    // 第 49 条新连接到达 → 触发水位保护，精准回收最老空闲的第 0 条连接
    await handleWebSocket(new Request('https://dp.example.com/ws', { headers: { upgrade: 'websocket' } }), 'vless', cfg, [])
    expect(createdPairs[0]!.server.closed).not.toBeNull()
    expect(createdPairs[0]!.server.closed!.code).toBe(1000)
    expect(createdPairs[0]!.server.closed!.reason).toContain('并发水位保护')
    expect(createdPairs[1]!.server.closed).toBeNull()
    expect(activeWsSessionCount()).toBe(48)
    expect(diagnosticCounters().pressureEvictions).toBeGreaterThan(beforeEvictions)
    expect(lastDownController).not.toBeNull()
  })
})
