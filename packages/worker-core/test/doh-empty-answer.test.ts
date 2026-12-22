/**
 * DoH「空应答」必须立即短路 —— 晚高峰首包延迟回归测试。
 *
 * ## 守护的缺陷
 *
 * `queryAll()` 原先只在 `answers.length > 0` 时返回，把「服务器正常应答但
 * 该域名没有 TXT 优选库」当成查询失败，于是每个未命中缓存的新域名都要把
 * CF → 国内阿里 → 国内腾讯三家 DoH 串行问一遍。晚高峰海外节点回连国内
 * DoH 链路拥堵时，这一段直接变成几百毫秒到数秒的首包延迟。
 *
 * 这里钉住：空应答（NOERROR 无 Answer / NXDOMAIN / 无该类型记录）是
 * **权威结论**，只问第一家就该停；只有请求失败才继续尝试下一个 provider。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { clearDnsCache, isPureCloudflareHost, resolveEndpointIps } from '../src/outbound/doh'

function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'content-type': 'application/dns-json' },
  })
}

let calls: string[] = []

beforeEach(() => {
  clearDnsCache()
  calls = []
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('A 记录按需多源聚合', () => {
  it('主源返回全 CF 网段时自动补查 dns.google 并保留混合 CDN 的非 CF IP', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        calls.push(url)
        if (url.includes('cloudflare-dns.com')) {
          return jsonResponse({ Status: 0, Answer: [{ type: 1, data: '172.66.0.227' }] })
        }
        if (url.includes('dns.google')) {
          return jsonResponse({ Status: 0, Answer: [{ type: 1, data: '151.101.194.146' }] })
        }
        return jsonResponse({ Status: 0, Answer: [] })
      })
    )
    const result = await resolveEndpointIps('mixed.example', 443)
    expect(result).toEqual([
      { hostname: '172.66.0.227', port: 443 },
      { hostname: '151.101.194.146', port: 443 },
    ])
    // 主源全 CF 时补查 dns.google，且不碰国内 DoH
    expect(calls.filter((u) => u.includes('type=A'))).toHaveLength(2)
    expect(calls.some((u) => u.includes('alidns') || u.includes('doh.pub'))).toBe(false)
  })

  it('主源已返回非 CF 落地 IP 时立即返回，省掉第二次 DoH 解析', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        calls.push(url)
        if (url.includes('cloudflare-dns.com')) {
          return jsonResponse({ Status: 0, Answer: [{ type: 1, data: '151.101.194.146' }] })
        }
        return jsonResponse({ Status: 0, Answer: [{ type: 1, data: '172.66.0.227' }] })
      })
    )
    const result = await resolveEndpointIps('direct-noncf.example', 443)
    expect(result).toEqual([{ hostname: '151.101.194.146', port: 443 }])
    expect(calls.filter((u) => u.includes('type=A'))).toHaveLength(1)
    expect(calls.some((u) => u.includes('dns.google'))).toBe(false)
  })

  it('两家都网络失败时回落串行兜底链路', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        calls.push(url)
        if (url.includes('cloudflare-dns.com') || url.includes('dns.google')) {
          return new Response('bad', { status: 502 })
        }
        return jsonResponse({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] })
      })
    )
    const result = await resolveEndpointIps('fallback-a.example', 443)
    expect(result).toContainEqual({ hostname: '93.184.216.34', port: 443 })
    expect(calls.some((u) => u.includes('alidns') || u.includes('doh.pub'))).toBe(true)
  })

  it('纯 Cloudflare 自有域名（*.cloudflare.com / *.workers.dev）跳过 dns.google 二次补查', async () => {
    expect(isPureCloudflareHost('challenges.cloudflare.com')).toBe(true)
    expect(isPureCloudflareHost('foo.workers.dev')).toBe(true)
    expect(isPureCloudflareHost('mixed.example')).toBe(false)

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        calls.push(url)
        return jsonResponse({ Status: 0, Answer: [{ type: 1, data: '104.18.95.41' }] })
      })
    )
    const result = await resolveEndpointIps('challenges.cloudflare.com', 443, { skipTxt: true })
    expect(result).toEqual([{ hostname: '104.18.95.41', port: 443 }])
    expect(calls).toHaveLength(1)
    expect(calls[0]).toContain('cloudflare-dns.com')
    expect(calls.some((u) => u.includes('dns.google'))).toBe(false)
  })

  it('混合 CDN 域名二次补查 dns.google 慢超时会被短预算截断并保留主源结果', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        calls.push(url)
        if (url.includes('cloudflare-dns.com')) {
          return jsonResponse({ Status: 0, Answer: [{ type: 1, data: '172.66.0.227' }] })
        }
        // 模拟 dns.google 尾延迟卡住，依赖 AbortSignal.timeout(180ms) 中止
        return await new Promise<Response>((_, reject) => {
          const sig = init?.signal
          if (sig?.aborted) {
            reject(new Error('aborted'))
            return
          }
          sig?.addEventListener('abort', () => reject(new Error('aborted')), { once: true })
        })
      })
    )
    const t0 = Date.now()
    const result = await resolveEndpointIps('slow-secondary.example', 443, {
      skipTxt: true,
      timeoutMs: 2000,
    })
    const elapsed = Date.now() - t0
    expect(result).toEqual([{ hostname: '172.66.0.227', port: 443 }])
    expect(calls.some((u) => u.includes('dns.google'))).toBe(true)
    expect(elapsed).toBeLessThan(800)
  })
})

describe('DoH 空应答短路', () => {
  it('TXT 无记录时只问第一家 DoH，不串行跨国内', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        calls.push(url)
        return jsonResponse({ Status: 0, Answer: [] })
      })
    )

    await resolveEndpointIps('no-txt.example', 443)

    const txtCalls = calls.filter((u) => u.includes('type=TXT'))
    expect(txtCalls).toHaveLength(1)
    expect(txtCalls[0]).toContain('cloudflare-dns.com')
    // 权威空应答直接短路：A 记录同样只问主源，不碰第二家与国内 DoH
    expect(calls.filter((u) => u.includes('type=A'))).toHaveLength(1)
    expect(calls.some((u) => u.includes('alidns') || u.includes('doh.pub'))).toBe(false)
  })

  it('NXDOMAIN 也是权威应答，不继续轮询', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        calls.push(url)
        return jsonResponse({ Status: 3, Answer: [] })
      })
    )

    const result = await resolveEndpointIps('nxdomain.example', 443)
    expect(result).toEqual([])
    expect(calls.filter((u) => u.includes('type=TXT'))).toHaveLength(1)
    // NXDOMAIN 是权威应答：A 记录主源返回即停，不继续轮询
    expect(calls.filter((u) => u.includes('type=A'))).toHaveLength(1)
    expect(calls.some((u) => u.includes('alidns') || u.includes('doh.pub'))).toBe(false)
  })

  it('第一家失败时继续到海外的第二家，且不碰国内 DoH', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        calls.push(url)
        if (url.includes('cloudflare-dns.com')) return new Response('bad', { status: 502 })
        return jsonResponse({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] })
      })
    )

    const result = await resolveEndpointIps('fallback.example', 443)
    expect(result).toContainEqual({ hostname: '93.184.216.34', port: 443 })
    expect(calls.some((u) => u.includes('dns.google'))).toBe(true)
    expect(calls.some((u) => u.includes('alidns') || u.includes('doh.pub'))).toBe(false)
  })

  it('所有 provider 都失败时不抛异常，返回空数组', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new Error('network down')
      })
    )

    await expect(resolveEndpointIps('all-down.example', 443)).resolves.toEqual([])
  })

  it('TXT 优选库仍优先于 A 记录（短路不能破坏既有功能）', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        calls.push(url)
        if (url.includes('type=TXT')) {
          return jsonResponse({ Status: 0, Answer: [{ type: 16, data: '"1.2.3.4,5.6.7.8"' }] })
        }
        return jsonResponse({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] })
      })
    )

    const result = await resolveEndpointIps('has-txt-pool.example', 443)
    expect(result).toEqual([
      { hostname: '1.2.3.4', port: 443 },
      { hostname: '5.6.7.8', port: 443 },
    ])
  })

  it('隔离跨请求在途 Promise（防 Workers I/O 上下文冲突），仅缓存已完成纯数据结果', async () => {
    let seq = 0
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        calls.push(url)
        const id = ++seq
        // 模拟请求 A 提前取消/失败，验证请求 B 不会被共享在途 Promise 一起拖垮
        await new Promise((r) => setTimeout(r, 5))
        if (id === 1 && url.includes('type=A')) throw new Error('request A cancelled')
        if (url.includes('type=TXT')) return jsonResponse({ Status: 0, Answer: [] })
        return jsonResponse({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] })
      })
    )

    const [r1, r2] = await Promise.all([
      resolveEndpointIps('isolated.example', 443, { skipTxt: true }),
      resolveEndpointIps('isolated.example', 443, { skipTxt: true }),
    ])
    // 两者均能独立拿到结果，互不因对端取消产生跨请求 I/O 报错
    expect(r1).toContainEqual({ hostname: '93.184.216.34', port: 443 })
    expect(r2).toContainEqual({ hostname: '93.184.216.34', port: 443 })

    // 完成后纯数据写入缓存，后续解析零 fetch 命中
    const callsAfterWarmup = calls.length
    const r3 = await resolveEndpointIps('isolated.example', 443, { skipTxt: true })
    expect(r3).toEqual([{ hostname: '93.184.216.34', port: 443 }])
    expect(calls.length).toBe(callsAfterWarmup)
  })

  it('空应答短缓存：重复解析不再发 DoH（负缓存，审计 B14）', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        calls.push(url)
        return jsonResponse({ Status: 3, Answer: [] }) // NXDOMAIN
      })
    )

    expect(await resolveEndpointIps('neg.example', 443)).toEqual([])
    const callsAfterFirst = calls.length
    expect(await resolveEndpointIps('neg.example', 443)).toEqual([])
    // 命中负缓存，无新请求
    expect(calls.length).toBe(callsAfterFirst)
  })

  it('所有 provider 都失败（超时/网络错误）→ 不写负缓存，下一次仍会重试', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        calls.push(url)
        throw new Error('network down')
      })
    )

    // 全失败只是一次「没拿到结论」，不是权威空应答
    expect(await resolveEndpointIps('flaky.example', 443)).toEqual([])
    const callsAfterFirst = calls.length
    expect(await resolveEndpointIps('flaky.example', 443)).toEqual([])
    // 没有被 30 秒负缓存钉死：第二次仍然发起了 DoH
    expect(calls.length).toBeGreaterThan(callsAfterFirst)
  })

  it('预算已耗尽导致的空结果同样不进负缓存', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        calls.push(url)
        throw new Error('aborted')
      })
    )

    expect(await resolveEndpointIps('budget.example', 443, { deadline: Date.now() - 1 })).toEqual([])
    const callsAfterFirst = calls.length
    // 没有拿到权威结论 → 不该进负缓存；给足预算再解析时必须真的发起查询
    expect(await resolveEndpointIps('budget.example', 443)).toEqual([])
    expect(calls.length).toBeGreaterThan(callsAfterFirst)
  })
})
