/**
 * 反代入口池优化与 XHTTP 熔断自愈回归测试：
 *  1. 用户自配反代入口（tier='user'）即使在 useBuiltinRelay=true 与出厂/动态表混合时也严格优先于内置表；
 *  2. Cloudflare 网段目标（如 linux.do、challenges.cloudflare.com、cdn.ldstatic.com）共享同一健康主反代出口
 *     （CF_PRIMARY_RELAY_KEY），避免 Turnstile / cf_clearance 跨 IP 校验失败；
 *  3. XHTTP 隧道在 0 字节 EOF / TCP RST / stall 时正确调用 penalizeRelayEndpoint 熔断坏入口，
 *     且 dial() 不会在仅完成 TCP 握手时抢先将未验证的首选写入成功记忆；
 *  4. 动态反代域名解析跳过 TXT、过滤 CF 网段、提取最多 USER_PER_DOMAIN(16) 条 IP，且 30s 后真正刷新 DoH 缓存。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { DEFAULT_CONFIG, mergeConfig } from '../src/config'
import { TrafficMeter } from '../src/budget'
import { clearDnsCache } from '../src/outbound/doh'
import {
  clearEndpointHealth,
  clearRelaySuccessMemory,
  endpointKey,
  isEndpointCooled,
  relaySuccessFor,
} from '../src/outbound/endpoint-health'
import {
  BUILTIN_RELAY_DOMAINS,
  CF_PRIMARY_RELAY_KEY,
  clearRelayCache,
  collectRelayEndpoints,
  orderRelayCandidatesFor,
  USER_PER_DOMAIN,
} from '../src/outbound/relay'
import { createIsolateMemoryLedger } from '../src/protocols/xhttp-window'

type MockSocketBehavior = 'ok-data' | 'tcp-fail' | 'eof-zero' | 'stall'

let socketBehaviors = new Map<string, MockSocketBehavior>()
let connectLog: string[] = []

vi.mock('cloudflare:sockets', () => ({
  connect: (address: { hostname: string; port: number }) => {
    const host = address.hostname
    connectLog.push(host)
    const behavior = socketBehaviors.get(host) ?? 'ok-data'

    if (behavior === 'tcp-fail') {
      return {
        opened: Promise.reject(new Error(`proxy request failed, cannot connect to ${host}`)),
        closed: Promise.resolve(),
        readable: new ReadableStream({ start(c) { c.close() } }),
        writable: new WritableStream(),
        close: async () => {},
      }
    }

    if (behavior === 'eof-zero') {
      return {
        opened: Promise.resolve(),
        closed: Promise.resolve(),
        readable: new ReadableStream({
          start(c) {
            c.close()
          },
        }),
        writable: new WritableStream(),
        close: async () => {},
      }
    }

    if (behavior === 'stall') {
      return {
        opened: Promise.resolve(),
        closed: Promise.resolve(),
        readable: new ReadableStream({
          // 永不推送数据，模拟假活反代
        }),
        writable: new WritableStream(),
        close: async () => {},
      }
    }

    return {
      opened: Promise.resolve(),
      closed: Promise.resolve(),
      readable: new ReadableStream({
        start(c) {
          // 合法 TLS ServerHello 首包（0x16 0x03 0x03 ...）
          c.enqueue(new Uint8Array([0x16, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5]))
        },
      }),
      writable: new WritableStream(),
      close: async () => {},
    }
  },
}))

const { dial } = await import('../src/outbound/dial')
const { XhttpOutboundTunnel } = await import('../src/protocols/xhttp-tunnel')

function makeDohResponse(records: Array<{ type: number; data: string }>): Response {
  return new Response(JSON.stringify({ Status: 0, Answer: records }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  })
}

describe('反代池优先级、CF 统一主出口、动态缓存与 XHTTP 熔断自愈', () => {
  beforeEach(() => {
    socketBehaviors = new Map()
    connectLog = []
    clearRelayCache()
    clearDnsCache()
    clearEndpointHealth()
    clearRelaySuccessMemory()
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    vi.useRealTimers()
  })

  it('1. useBuiltinRelay=true 且 mergeConfig 合并出厂条目时，用户自配反代仍独占 user 层并严格优先于内置表', async () => {
    const userIp1 = '198.51.100.11'
    const userIp2 = '198.51.100.12'
    const merged = mergeConfig(DEFAULT_CONFIG, {
      useBuiltinRelay: true,
      relayPool: `${userIp1}\n${userIp2}`,
    })

    const endpoints = await collectRelayEndpoints({
      userEntries: merged.relayPool,
      useBuiltin: merged.useBuiltinRelay,
      useRemoteFeed: false,
    })

    const userPart = endpoints.filter((e) => e.tier === 'user')
    const builtinPart = endpoints.filter((e) => e.tier === 'builtin')
    expect(userPart.map((e) => e.ip)).toEqual([userIp1, userIp2])
    expect(builtinPart.map((e) => e.ip)).toEqual([...BUILTIN_RELAY_DOMAINS])

    // 任意域名经过 orderRelayCandidatesFor 排序后，前两位都必须是用户自配入口，绝不被内置表稀释
    for (const host of ['linux.do', 'challenges.cloudflare.com', 'cdn.ldstatic.com', 'example.com']) {
      const ordered = orderRelayCandidatesFor(endpoints, host)
      expect(ordered.slice(0, 2).map((e) => e.ip).sort()).toEqual([userIp1, userIp2])
      expect(ordered[0]!.tier).toBe('user')
    }
  })

  it('2. linux.do、challenges.cloudflare.com 与 cdn.ldstatic.com 共享同一健康主反代出口（CF_PRIMARY_RELAY_KEY）', async () => {
    const userIps = ['198.51.100.21', '198.51.100.22', '198.51.100.23', '198.51.100.24']
    const fetchMock = vi.fn(async (input: string | URL | Request) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
      if (url.includes('name=linux.do')) {
        return makeDohResponse([{ type: 1, data: '104.26.10.1' }])
      }
      if (url.includes('name=challenges.cloudflare.com')) {
        return makeDohResponse([{ type: 1, data: '104.18.95.41' }])
      }
      if (url.includes('name=cdn.ldstatic.com')) {
        return makeDohResponse([{ type: 1, data: '172.67.70.20' }])
      }
      return makeDohResponse([])
    })
    vi.stubGlobal('fetch', fetchMock)

    // CF 目标域名直连必被 workerd 拒绝（TCP Loop）
    socketBehaviors.set('linux.do', 'tcp-fail')
    socketBehaviors.set('challenges.cloudflare.com', 'tcp-fail')
    socketBehaviors.set('cdn.ldstatic.com', 'tcp-fail')

    const relayPool = {
      userEntries: userIps.join('\n'),
      useBuiltin: true,
      useRemoteFeed: false,
    }

    const r1 = await dial({
      hostname: 'linux.do',
      port: 443,
      resolvePreferred: true,
      relayPool,
    })
    const r2 = await dial({
      hostname: 'challenges.cloudflare.com',
      port: 443,
      resolvePreferred: true,
      relayPool,
    })
    const r3 = await dial({
      hostname: 'cdn.ldstatic.com',
      port: 443,
      resolvePreferred: true,
      relayPool,
    })

    // 三者必须全部落到用户池里的同一个主出口 IP，且共享 CF_PRIMARY_RELAY_KEY
    expect(r1.isRelay).toBe(true)
    expect(r1.relayScopeKey).toBe(CF_PRIMARY_RELAY_KEY)
    expect(r2.relayScopeKey).toBe(CF_PRIMARY_RELAY_KEY)
    expect(r3.relayScopeKey).toBe(CF_PRIMARY_RELAY_KEY)
    expect(r2.endpoint).toBe(r1.endpoint)
    expect(r3.endpoint).toBe(r1.endpoint)
    expect(userIps).toContain(r1.endpoint.split(':')[0])
  })

  it('3. XHTTP 隧道遇到 TCP 通但 0 字节 EOF 的坏反代时立即熔断、换路成功并锁定健康出口', async () => {
    const relayA = '198.51.100.31'
    const relayB = '198.51.100.32'
    const ringOrder = orderRelayCandidatesFor(
      [
        { ip: relayA, port: 443, tier: 'user' as const },
        { ip: relayB, port: 443, tier: 'user' as const },
      ],
      CF_PRIMARY_RELAY_KEY
    )
    const badRelay = ringOrder[0]!.ip
    const goodRelay = ringOrder[1]!.ip

    const fetchMock = vi.fn(async (input: string | URL | Request) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
      if (url.includes('name=cdn.ldstatic.com')) {
        return makeDohResponse([{ type: 1, data: '172.67.70.20' }])
      }
      return makeDohResponse([])
    })
    vi.stubGlobal('fetch', fetchMock)

    socketBehaviors.set('cdn.ldstatic.com', 'tcp-fail')
    socketBehaviors.set(badRelay, 'eof-zero')
    socketBehaviors.set(goodRelay, 'ok-data')

    const config = mergeConfig(DEFAULT_CONFIG, {
      useBuiltinRelay: false,
      relayPool: `${relayA}\n${relayB}`,
      resolvePreferred: true,
      relayRedialMax: 2,
    })

    const tunnel = new XhttpOutboundTunnel({
      mode: 'stream-one',
      header: {
        version: 0,
        command: 1,
        hostname: 'cdn.ldstatic.com',
        port: 443,
        addressType: 2,
        addons: new Uint8Array(0),
      },
      config,
      proxies: [],
      traffic: TrafficMeter.forDataBudget(0),
      retainLedger: createIsolateMemoryLedger(),
    })

    const started = await tunnel.start()
    expect(started).toBe(true)
    // 初始仅 TCP 握手完成（未收到下行），绝不能抢先将 badRelay 写进 CF 主出口成功记忆
    expect(relaySuccessFor(CF_PRIMARY_RELAY_KEY)).toBeUndefined()

    // 发送客户端首包（TLS ClientHello）后读取下行：badRelay 返回 0 字节 EOF → 必须熔断并切到 goodRelay
    const wrote = await tunnel.writeUplink(new Uint8Array([0x16, 0x03, 0x01, 0x00, 0x04, 9, 8, 7, 6]))
    expect(wrote).toBe(true)
    const step = await tunnel.readDownlink()
    expect(step.kind).toBe('data')
    expect(tunnel.endpoint).toBe(`${goodRelay}:443`)

    // badRelay 已被立刻冷却，goodRelay 已确认进入 CF 主出口成功记忆
    expect(isEndpointCooled(endpointKey('relay', badRelay, 443), Date.now())).toBe(true)
    expect(relaySuccessFor(CF_PRIMARY_RELAY_KEY)).toEqual({ ip: goodRelay, port: 443 })

    // 后续并发连接直接命中 goodRelay，不再撞死在 badRelay 上
    connectLog = []
    const nextDial = await dial({
      hostname: 'cdn.ldstatic.com',
      port: 443,
      resolvePreferred: true,
      relayPool: { userEntries: `${relayA}\n${relayB}`, useBuiltin: false },
    })
    expect(nextDial.endpoint).toBe(`${goodRelay}:443`)
    expect(connectLog).not.toContain(badRelay)

    await tunnel.close('test done')
  })

  it('4. 动态反代域名跳过 TXT、过滤 CF 网段、最多取 USER_PER_DOMAIN(16) 条且 30s 后真正刷新 DoH 缓存', async () => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-12-21T00:00:00.000Z'))

    let round = 1
    const queriedTypes: string[] = []
    const fetchMock = vi.fn(async (input: string | URL | Request) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
      const typeMatch = /type=([A-Z]+)/.exec(url)
      if (typeMatch?.[1]) queriedTypes.push(typeMatch[1])
      if (round === 1) {
        // 混合 1 条 CF 网段 IP + 20 条第三方 IP
        return makeDohResponse([
          { type: 1, data: '104.18.95.41' },
          ...Array.from({ length: 20 }, (_, i) => ({ type: 1, data: `198.51.100.${i + 1}` })),
        ])
      }
      return makeDohResponse([{ type: 1, data: '203.0.113.88' }])
    })
    vi.stubGlobal('fetch', fetchMock)

    const first = await collectRelayEndpoints({
      userEntries: 'proxyip.dynamic.test',
      useBuiltin: false,
    })
    // 绝不发 TXT 查询
    expect(queriedTypes).not.toContain('TXT')
    // 过滤掉 CF 网段 104.18.95.41，并提取 USER_PER_DOMAIN(16) 条（不再截断成 4 条）
    expect(first).toHaveLength(USER_PER_DOMAIN)
    expect(first.every((e) => e.ip !== '104.18.95.41')).toBe(true)
    expect(first.every((e) => e.tier === 'user')).toBe(true)

    // 推进 31 秒（超过 relay 30s TTL、但仍远小于 doh.ts 默认 5 分钟 TTL）：必须重新触发 DoH 拿到新 IP
    round = 2
    vi.advanceTimersByTime(31_000)
    const refreshed = await collectRelayEndpoints({
      userEntries: 'proxyip.dynamic.test',
      useBuiltin: false,
    })
    expect(refreshed.map((e) => e.ip)).toEqual(['203.0.113.88'])
  })
})
