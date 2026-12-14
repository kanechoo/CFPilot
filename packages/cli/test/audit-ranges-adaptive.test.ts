/**
 * 审计回归测试：CIDR 解析、IPv6 权重剪枝、自适应采样、双栈配额、小网段/v6 采样分布与诊断计数。
 *
 * 覆盖：H-45, H-46, H-47, M-29, M-40, Low (candidates.ts)。
 */
import { describe, expect, it } from 'vitest'
import {
  IPV6_ACTIVE_PREFIXES,
  expandCidrs,
  parseCidr,
} from '../src/scan/ip-ranges'
import { adaptivePool } from '../src/scan/candidates_adaptive'
import { resolveCandidatePlan } from '../src/scan/candidates'
import { pickWithDiversity } from '../src/scan/scan'
import {
  networkBucket,
  normalizeNetworkProfile,
  type ProfileStoreDocument,
} from '../src/scan/network-profile'

function makeRng(seed: number): () => number {
  let state = seed >>> 0
  return () => {
    state = (state + 0x6d2b79f5) | 0
    let v = Math.imul(state ^ (state >>> 15), 1 | state)
    v = (v + Math.imul(v ^ (v >>> 7), 61 | v)) ^ v
    return ((v ^ (v >>> 14)) >>> 0) / 4294967296
  }
}

describe('H-46: parseCidr 与 ipv6ToBigInt 严格校验', () => {
  it('拒绝空前缀长度、多余斜杠、非十进制前缀', () => {
    expect(parseCidr('104.16.0.0/')).toBeNull()
    expect(parseCidr('104.16.0.0/ ')).toBeNull()
    expect(parseCidr('104.16.0.0/24/8')).toBeNull()
    expect(parseCidr('104.16.0.0/1e1')).toBeNull()
    expect(parseCidr('104.16.0.0/0x10')).toBeNull()
    expect(parseCidr('104.16.0.0/-1')).toBeNull()
    expect(parseCidr('104.16.0.0')).toBeNull()
    expect(parseCidr('2606:4700::/')).toBeNull()
  })

  it('拒绝不含 :: 的截断 IPv6 地址，以及含 :: 但已有 8 组的非法地址', () => {
    expect(parseCidr('2606:4700/48')).toBeNull()
    expect(parseCidr('2606:4700:1:2/64')).toBeNull()
    expect(parseCidr('1:2:3:4::5:6:7:8/128')).toBeNull()
    expect(parseCidr('::1::2/128')).toBeNull()
    expect(parseCidr(':1:2:3:4:5:6:7/128')).toBeNull()
  })

  it('合法 IPv4/IPv6 CIDR 照常解析', () => {
    expect(parseCidr('0.0.0.0/0')?.prefix).toBe(0)
    expect(parseCidr('104.16.0.0/13')?.prefix).toBe(13)
    expect(parseCidr('2606:4700::/48')?.family).toBe(6)
    expect(parseCidr('2606:4700:0:0:0:0:0:1/128')?.base).toBe(parseCidr('2606:4700::1/128')?.base)
  })
})

describe('H-45: splitByWeight 剪枝必须纳入运行期 extraWeights', () => {
  it('在静态表无活跃段的 /32 中，运行期 AAAA 发现的 /48 不被静默剪枝', () => {
    // 2c0f:f248::/32 在静态表里没有任何活跃 /48
    expect(expandCidrs(['2c0f:f248::/32'], { sample: 20, seed: 7 })).toEqual([])

    const discovered = '2c0f:f248:abcd::/48'
    const out = expandCidrs(['2c0f:f248::/32'], {
      sample: 20,
      seed: 7,
      extraWeights: { [discovered]: 1 },
    })
    expect(out.length).toBe(20)
    for (const ip of out) {
      expect(networkBucket(ip)).toBe(discovered)
    }
  })
})

describe('H-47: 自适应 IPv6 采样 3 处算法修复', () => {
  it('(1) 小 IPv6 桶（/120）不过滤 .0/.255 且单桶耗尽不中断整池抽取', () => {
    // /120 = 256 个地址 + 另一个 /119 = 512 个地址，共 768 个
    const cidrs = ['2606:4700:3035::/120', '2606:4700:3037::/119']
    const picked = adaptivePool(cidrs, 400, false, false, makeRng(13))
    expect(picked).toHaveLength(400)
    // 全部 400 条无重复
    expect(new Set(picked.map((p) => p.ip)).size).toBe(400)

    // 抽满 768 条，验证 /120 的 256 个地址全部产出（含末字节 00 与 ff）
    const all = adaptivePool(cidrs, 768, false, false, makeRng(17))
    expect(all).toHaveLength(768)
    const from120 = all.filter((p) => p.ip.startsWith('2606:4700:3035:'))
    expect(from120).toHaveLength(256)
  })

  it('(2) /48 大桶偏移不被钳制在 2^53-1，覆盖完整 80 位主机空间而非单个 /75', () => {
    const picked = adaptivePool(['2606:4700:3035::/48'], 80, false, false, makeRng(29))
    expect(picked).toHaveLength(80)
    // 如果偏移被钳制在 2^53-1，第 4 组（bits 48..63）和第 5 组高 11 位恒为 0
    const fourthGroups = new Set(picked.map((p) => p.ip.split(':')[3]))
    expect(fourthGroups.size).toBeGreaterThan(20)
    expect([...fourthGroups].some((g) => g !== '0')).toBe(true)
  })

  it('(3) extraWeights 键规范化：不产生重复桶且正确命中历史观测', () => {
    const profile = normalizeNetworkProfile({ isp: 'ct', region: '上海', access: 'fixed', family: 'ipv6' })
    const now = 1794000000000
    // 准备足够多的 /48 桶（避开 5% 单前缀软上限把两桶拉平），
    // 其中 bad 组用非规范化写法（含前导零与 `::` 缩写）传进 extraWeights，
    // 验证规范化去重（不重复建桶）且精确命中档案里的 `h1:h2:h3::/48` 观测键。
    const observations: ProfileStoreDocument['observations'] = {}
    const cidrs: string[] = []
    const extraWeights: Record<string, number> = {}
    const badBuckets = new Set<string>()
    const goodBuckets = new Set<string>()
    for (let i = 0; i < 20; i++) {
      const hex = (0x100 + i).toString(16)
      const goodCanon = `2c0f:f248:${hex}::/48`
      const badHex = (0x200 + i).toString(16)
      const badCanon = `2c0f:f248:${badHex}::/48`
      // 传入多种非规范形式（前导零 / 大写）测试去重与历史对齐
      const badNonCanonA = `2C0F:F248:0${badHex}::/48`
      const badNonCanonB = `2c0f:f248:${badHex}:0:0:0:0:0/48`
      goodBuckets.add(goodCanon)
      badBuckets.add(badCanon)
      cidrs.push(goodCanon, badCanon)
      extraWeights[goodCanon] = 1
      extraWeights[badNonCanonA] = 1
      extraWeights[badNonCanonB] = 1
      observations[`g${i}`] = {
        profileId: profile.id,
        prefix: goodCanon,
        stage: 'ws',
        attempts: 200,
        successes: 200,
        failures: {},
        updatedAt: now,
      }
      observations[`b${i}`] = {
        profileId: profile.id,
        prefix: badCanon,
        stage: 'ws',
        attempts: 200,
        successes: 0,
        failures: { timeout: 200 },
        updatedAt: now,
      }
    }
    // 同时也把静态表已有的 2606:4700:0::/48 以非规范写法 2606:4700::/48 传入，
    // 并记为 0% 成功率，验证不会与静态表重复建桶
    cidrs.push('2606:4700::/48')
    extraWeights['2606:4700::/48'] = 1
    extraWeights['2606:4700:0000::/48'] = 1
    badBuckets.add('2606:4700:0::/48')
    observations['b-static'] = {
      profileId: profile.id,
      prefix: '2606:4700:0::/48',
      stage: 'ws',
      attempts: 200,
      successes: 0,
      failures: { timeout: 200 },
      updatedAt: now,
    }

    const store: ProfileStoreDocument = {
      version: 1,
      profiles: { [profile.id]: profile },
      observations,
    }
    const picked = adaptivePool(
      cidrs,
      400,
      false,
      false,
      makeRng(41),
      store,
      {
        profileIds: { v6: profile.id },
        now,
        explorationRate: 0.1,
        extraWeights,
      }
    )
    const badCount = picked.filter((p) => badBuckets.has(networkBucket(p.ip))).length
    const goodCount = picked.filter((p) => goodBuckets.has(networkBucket(p.ip))).length
    expect(goodCount).toBeGreaterThan(badCount * 3)
  })
})

describe('M-29: 双栈配额不超发奇数 top，且单族稀少时自动回补另一族', () => {
  it('pickWithDiversity：奇数 top 精确返回 top 条，单族稀少时回补', () => {
    const ranked = [
      ...Array.from({ length: 10 }, (_, i) => ({ ip: `104.${16 + i}.0.1` })),
      ...Array.from({ length: 10 }, (_, i) => ({ ip: `2606:4700:${3000 + i}::1` })),
    ]
    expect(pickWithDiversity(ranked, 5)).toHaveLength(5)
    expect(pickWithDiversity(ranked, 1)).toHaveLength(1)

    const scarceV6 = [
      ...Array.from({ length: 10 }, (_, i) => ({ ip: `104.${16 + i}.0.1` })),
      { ip: '2606:4700:3035::1' },
    ]
    const filled = pickWithDiversity(scarceV6, 8)
    expect(filled).toHaveLength(8)
    expect(filled.filter((x) => x.ip.includes(':'))).toHaveLength(1)
    expect(filled.filter((x) => !x.ip.includes(':'))).toHaveLength(7)
  })

  it('adaptivePool：奇数 limit 不超发，v4 稀少时由 v6 回补', () => {
    const odd = adaptivePool(['104.16.1.0/24', '2606:4700:3035::/48'], 5, false, false, makeRng(5))
    expect(odd).toHaveLength(5)

    // v4 /30 仅有 2 个可用地址（跳过 .0/.3? 不，size=4 时 104.16.1.0/30 去 .0 剩 3 个）
    const backfilled = adaptivePool(['104.16.1.0/30', '2606:4700:3035::/48'], 20, false, false, makeRng(6))
    expect(backfilled).toHaveLength(20)
    expect(backfilled.filter((x) => x.ip.includes(':')).length).toBeGreaterThanOrEqual(16)
  })

  it('expandCidrs：奇数 sample 不超发，v4 稀少时由 v6 回补', () => {
    const odd = expandCidrs(['104.16.1.0/24', '2606:4700:3035::/48'], { sample: 5, seed: 3 })
    expect(odd).toHaveLength(5)
    const one = expandCidrs(['104.16.1.0/24', '2606:4700:3035::/48'], { sample: 1, seed: 3 })
    expect(one).toHaveLength(1)

    const backfilled = expandCidrs(['104.16.1.0/30', '2606:4700:3035::/48'], { sample: 20, seed: 4 })
    expect(backfilled).toHaveLength(20)
    expect(backfilled.filter((ip) => !ip.includes(':'))).toHaveLength(4)
    expect(backfilled.filter((ip) => ip.includes(':'))).toHaveLength(16)
  })
})

describe('M-40: appendCidrSamples 小网段无重复+真随机 & IPv6 /48 低位不恒 0', () => {
  it('小网段高密度采样（/24 取 200 个）无重复、不含 .0/.255、随种子变化', () => {
    const a = expandCidrs(['104.16.1.0/24'], { sample: 200, seed: 101 })
    const b = expandCidrs(['104.16.1.0/24'], { sample: 200, seed: 202 })
    expect(a).toHaveLength(200)
    expect(new Set(a).size).toBe(200)
    expect(a.every((ip) => !ip.endsWith('.0') && !ip.endsWith('.255'))).toBe(true)
    expect(a).not.toEqual(b)
  })

  it('IPv6 /48 采样使用完整 BigInt 抖动，低 24 位不全为 0', () => {
    const ips = expandCidrs(['2606:4700:3035::/48'], { sample: 40, seed: 77 })
    expect(ips).toHaveLength(40)
    expect(new Set(ips).size).toBe(40)
    const nonZeroLow24 = ips.filter((ip) => {
      const parsed = parseCidr(`${ip}/128`)!
      return (parsed.base & 0xffffffn) !== 0n
    })
    expect(nonZeroLow24.length).toBeGreaterThan(30)
  })
})

describe('Low (candidates.ts): 诊断文案不重复计数与静态表重叠的 AAAA 前缀', () => {
  it('AAAA 发现与静态表重叠的前缀时，note 中的活跃前缀总数等于去重后的 v6Prefixes.length', async () => {
    const overlapping = IPV6_ACTIVE_PREFIXES[0]!
    const brandNew = '2c0f:f248:9999::/48'
    const plan = await resolveCandidatePlan({
      sample: 20,
      seed: 1,
      family: 'both',
      cidr: ['104.16.1.0/24', '2606:4700::/32', '2c0f:f248::/32'],
      extraHosts: ['example.com'],
      env: {
        discover: async () => [overlapping, brandNew],
        detect: async () => ({
          status: 'ok',
          address: '240e::1',
          interfaceName: 'en0',
          hasDefaultRoute: true,
          canaryTried: 1,
          canaryOk: 1,
          message: 'IPv6 可用',
          advice: [],
          elapsedMs: 1,
        }),
      },
    })
    expect(plan.v6Prefixes).toHaveLength(IPV6_ACTIVE_PREFIXES.length + 1)
    expect(plan.note).toContain(`活跃前缀 ${plan.v6Prefixes.length} 个`)
    expect(plan.note).not.toContain(`活跃前缀 ${IPV6_ACTIVE_PREFIXES.length + 2} 个`)
  })
})
