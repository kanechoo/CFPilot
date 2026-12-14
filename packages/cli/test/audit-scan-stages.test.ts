/**
 * 审计回归测试：runScan 阶段编排（Stage 1.5 TLS 失败判定与自适应降速、
 * Stage 2 国家早退排除 pathOk===false、Stage 2.5 tunnelOk 生效、--expand 0 命中保护）。
 *
 * 覆盖：C-14 (scan.ts), C-15, M-42, M-43。
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  probeTlsHandshake: vi.fn(),
  probeWs101: vi.fn(),
  probeWsPing: vi.fn(),
  verifyTunnel: vi.fn(),
  probeXhttpEndpoint: vi.fn(),
  verifyXhttpTunnel: vi.fn(),
  measureProbeThroughput: vi.fn(),
  measureThroughput: vi.fn(),
}))

vi.mock('node:net', async () => {
  const { EventEmitter } = await import('node:events')
  class FakeTcpSocket extends EventEmitter {
    setTimeout(_ms: number, _cb?: () => void) { return this }
    connect(_port: number, _ip: string) {
      queueMicrotask(() => this.emit('connect'))
      return this
    }
    destroy() { return this }
  }
  return { Socket: FakeTcpSocket }
})

vi.mock('../src/scan/true-probe', () => ({
  probeTlsHandshake: mocks.probeTlsHandshake,
  probeWs101: mocks.probeWs101,
  probeWsPing: mocks.probeWsPing,
  verifyTunnel: mocks.verifyTunnel,
  probeXhttpEndpoint: mocks.probeXhttpEndpoint,
  verifyXhttpTunnel: mocks.verifyXhttpTunnel,
  measureProbeThroughput: mocks.measureProbeThroughput,
  measureThroughput: mocks.measureThroughput,
}))

const { runScan } = await import('../src/scan/scan')

beforeEach(() => {
  for (const fn of Object.values(mocks)) fn.mockReset()
})

describe('C-14: Stage 1.5 TLS 失败判定、0ms 通过与 poolAdaptive 降速', () => {
  it('失败的 TLS 探针（tlsMs=-1 + error）不进 Stage 2，0ms 成功照常放行', async () => {
    mocks.probeTlsHandshake.mockImplementation(async (ip: string) => {
      if (ip === '104.16.0.1') return { ip, tlsMs: 0, alpn: 'http/1.1' }
      return { ip, tlsMs: -1, error: 'TLS 握手超时' }
    })
    mocks.probeWsPing.mockImplementation(async () => ({
      ok: true, latencyMs: 10, colo: 'SJC', status: 101, pongVerified: true,
    }))

    const tlsObs: Array<{ ip: string; ok: boolean }> = []
    const summary = await runScan({
      host: 'data.example.com',
      port: 443,
      candidates: ['104.16.0.1', '104.16.0.2', '104.16.0.3'],
      skipSpeed: true,
      retries: 1,
      onObservation: (o) => {
        if (o.stage === 'tls') tlsObs.push({ ip: o.ip, ok: o.ok })
      },
    })

    expect(summary.stats.tlsOk).toBe(1)
    // Stage 2 只收到 TLS 通过的那 1 个 IP
    expect(mocks.probeWsPing).toHaveBeenCalledTimes(1)
    expect(mocks.probeWsPing.mock.calls[0]?.[0]).toBe('104.16.0.1')
    expect(summary.entries.map((e) => e.ip)).toEqual(['104.16.0.1'])
    expect(tlsObs.find((o) => o.ip === '104.16.0.1')?.ok).toBe(true)
    expect(tlsObs.find((o) => o.ip === '104.16.0.2')?.ok).toBe(false)
    expect(summary.observations.find((o) => o.stage === 'tls' && o.ip === '104.16.0.2')?.ok).toBe(false)
  })

  it('第一批 TLS 全失败时 poolAdaptive 能真实降速（第二批峰值并发低于初始并发）', async () => {
    // 250 个候选分两批（batchSize=200）：第一批 200 全失败 → 第二批并发减半
    const candidates = Array.from({ length: 250 }, (_, i) => `104.16.${Math.floor(i / 250)}.${(i % 250) + 1}`)
    let inFlight = 0
    let batch2Peak = 0
    let seen = 0
    mocks.probeTlsHandshake.mockImplementation(async (ip: string) => {
      const idx = seen++
      inFlight++
      if (idx >= 200 && inFlight > batch2Peak) batch2Peak = inFlight
      await new Promise((r) => setTimeout(r, 2))
      inFlight--
      return { ip, tlsMs: -1, error: 'TLS 握手超时' }
    })

    const summary = await runScan({
      host: 'data.example.com',
      port: 443,
      candidates,
      tlsConcurrency: 32,
      retries: 1,
      skipSpeed: true,
    })

    expect(summary.stats.tlsOk).toBe(0)
    // 初始 32，第一批 0% 通过 → 第二批应降至 16（不会停在 32）
    expect(batch2Peak).toBeLessThanOrEqual(16)
    expect(batch2Peak).toBeGreaterThan(0)
  })
})

describe('C-15: Stage 2.5 真实隧道校验结果 tunnelOk 生效（不再被 wsOk 覆盖）', () => {
  it('过滤掉未通过 verifyTunnel 的候选，且进度计数递增', async () => {
    mocks.probeTlsHandshake.mockImplementation(async (ip: string) => ({ ip, tlsMs: 50, alpn: 'http/1.1' }))
    mocks.probeWsPing.mockImplementation(async () => ({
      ok: true, latencyMs: 12, colo: 'NRT', status: 101, pongVerified: true,
    }))
    mocks.probeWs101.mockImplementation(async () => ({
      ok: true, latencyMs: 12, colo: 'NRT', status: 101,
    }))
    // 只有 104.16.0.2 通过真实隧道校验
    mocks.verifyTunnel.mockImplementation(async ({ ip }: { ip: string }) => ({
      ok: ip === '104.16.0.2',
      error: ip === '104.16.0.2' ? undefined : 'auth failed',
    }))
    mocks.measureProbeThroughput.mockImplementation(async () => ({
      ok: true, bytes: 1024 * 1024, ms: 1000, steadyMBps: 15, peakMBps: 20, avgMBps: 12, connections: 3,
    }))

    const tunnelProgressDone: number[] = []
    const summary = await runScan({
      host: 'data.example.com',
      port: 443,
      candidates: ['104.16.0.1', '104.16.0.2', '104.16.0.3'],
      wsPath: '/real-ws',
      uuid: '11111111-2222-3333-4444-555555555555',
      retries: 1,
      onProgress: (ev) => {
        if (ev.type === 'progress' && ev.message?.startsWith('真实隧道校验')) {
          tunnelProgressDone.push(ev.done)
        }
      },
    })

    // Stage 3 测速和最终结果都只保留 tunnelOk 中的 104.16.0.2
    expect(mocks.measureProbeThroughput).toHaveBeenCalledTimes(1)
    expect(mocks.measureProbeThroughput.mock.calls[0]?.[0]?.ip).toBe('104.16.0.2')
    expect(summary.entries.map((e) => e.ip)).toEqual(['104.16.0.2'])
    expect(summary.stats.wsFiltered).toBe(1)
    expect(tunnelProgressDone).toEqual([1, 2, 3])
  })
})

describe('M-43: Stage 2 国家早退不把 pathOk === false 计入 matchedCount', () => {
  it('探针端点命中目标国家但真实 wsPath 失败时，不触发提前收工，继续测到真正可用节点', async () => {
    const candidates = [
      '104.16.0.1',
      '104.16.0.2',
      '104.16.0.3',
      '104.16.0.4',
      '104.16.0.5',
      '104.16.0.6',
    ]
    mocks.probeTlsHandshake.mockImplementation(async (ip: string) => ({ ip, tlsMs: 20, alpn: 'http/1.1' }))
    mocks.probeWsPing.mockImplementation(async () => ({
      ok: true, latencyMs: 10, colo: 'NRT', status: 101, pongVerified: true,
    }))
    // 前 5 个真实 wsPath 失败，只有最后一个 .6 通过
    mocks.probeWs101.mockImplementation(async (ip: string) => ({
      ok: ip === '104.16.0.6',
      latencyMs: 10,
      colo: 'NRT',
      status: ip === '104.16.0.6' ? 101 : 403,
    }))

    const summary = await runScan({
      host: 'data.example.com',
      port: 443,
      candidates,
      countries: ['JP'],
      wsPath: '/secret-ws',
      probeConcurrency: 1, // 严格串行，确保早退顺序确定
      speedLimit: 2,       // earlyExitTarget = ceil(2 * 1.5) = 3；若错误计数，第 3 个就会早退
      skipSpeed: true,
      retries: 1,
    })

    expect(summary.stats.stoppedEarly).toBe(false)
    expect(summary.entries.map((e) => e.ip)).toEqual(['104.16.0.6'])
  })
})

describe('M-42: --expand 邻域扩样 0 命中时不抛错，保留主扫描结果', () => {
  it('带国家筛选时扩样轮 0 命中被捕获，主扫描命中的节点完整返回', async () => {
    mocks.probeTlsHandshake.mockImplementation(async (ip: string) => ({ ip, tlsMs: 30, alpn: 'http/1.1' }))
    // 主扫描候选 104.16.1.10 是 NRT（JP），同 /24 邻居全是 LAX（US）→ 扩样轮会抛「0 命中」
    mocks.probeWsPing.mockImplementation(async (ip: string) => ({
      ok: true,
      latencyMs: 15,
      colo: ip === '104.16.1.10' ? 'NRT' : 'LAX',
      status: 101,
      pongVerified: true,
    }))

    const messages: string[] = []
    const summary = await runScan({
      host: 'data.example.com',
      port: 443,
      candidates: ['104.16.1.10'],
      countries: ['JP'],
      expand: 6,
      expandPerNetwork: 6,
      seed: 42,
      skipSpeed: true,
      retries: 1,
      onProgress: (ev) => {
        if (ev.type === 'progress' && ev.message) messages.push(ev.message)
      },
    })

    expect(summary.entries.map((e) => e.ip)).toEqual(['104.16.1.10'])
    expect(messages.some((m) => m.includes('邻域扩样未命中') && m.includes('保留主扫描'))).toBe(true)
  })
})
