/**
 * 审计回归测试：部署回滚/控制面中止护栏、edge prune/detect、sources 取样/归一/同步/SSRF、shared 解析。
 *
 * 覆盖：H-50, H-51, H-52, H-53, M-30, M-46, M-47, M-48, Low (fetch, detect, args, github-mirrors)。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { deployPagesSplit, MANIFEST_KEY, type DeployManifest } from '../src/deploy/pages-deploy'
import { CloudflareError, type CloudflareClient, type ScriptBinding } from '../src/deploy/cf-api'
import { planEdgePrune } from '../src/edge/prune'
import { detectEdgeRelay } from '../src/edge/detect'
import { sampleFromPool } from '../src/sources/sample'
import { representativeIp } from '../src/sources/providers'
import { parseSourcePayload, toCandidateInputs } from '../src/sources/normalizer'
import { syncSources, type SourceFetcher } from '../src/sources/manager'
import { lightCheckCandidates } from '../src/sources/light'
import { makeSource, withSources } from '../src/sources/config'
import { isPrivateIPv6, sanitizeUrl, validateSourceUrl } from '../src/sources/fetch'
import { emptyPool, parsePool, readPoolRaw, type ExternalCandidate } from '../src/sources/pool'
import { compareSemver, parseVersion } from '../src/shared/version-util'
import { flagNumber, parseArgs } from '../src/shared/args'
import { versionFromReleaseUrl } from '../src/shared/github-mirrors'

const NOW = 1794000000000
let dir: string

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'cfpilot-audit-'))
  vi.stubEnv('CFPILOT_CONFIG_DIR', dir)
})
afterEach(() => {
  vi.unstubAllEnvs()
  vi.unstubAllGlobals()
  rmSync(dir, { recursive: true, force: true })
})

describe('H-50 & H-51: pages-deploy 回滚与控制面配置失败中止护栏', () => {
  const OLD_CTRL = 'const __CFP_BUILD__="old11111111";export default{fetch(){}};'
  const OLD_DATA = 'const __CFP_BUILD__="old11111111";export default{fetch(){}};'

  function makeMockCfFetch(opts: {
    manifest: DeployManifest
    failControlConfig?: boolean
  }) {
    const kv = new Map<string, string>([[MANIFEST_KEY, JSON.stringify(opts.manifest)]])
    const deployedProjects: string[] = []
    const ok = (result: unknown) =>
      new Response(JSON.stringify({ success: true, result, errors: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })

    const fetchMock = vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = String(input)
      const method = (init?.method ?? 'GET').toUpperCase()
      const path = new URL(url).pathname

      if (path.endsWith('/keys') && method === 'GET') {
        return ok(Array.from(kv.keys()).map((name) => ({ name })))
      }
      const kvMatch = path.match(/\/storage\/kv\/namespaces\/[^/]+\/values\/(.+)$/)
      if (kvMatch) {
        const key = decodeURIComponent(kvMatch[1]!)
        if (method === 'GET') {
          if (!kv.has(key)) return new Response('not found', { status: 404 })
          return new Response(kv.get(key)!, { status: 200 })
        }
        if (method === 'PUT') {
          kv.set(key, String(init?.body ?? ''))
          return ok({})
        }
      }
      const pagesDomains = path.match(/\/pages\/projects\/([^/]+)\/domains$/)
      if (pagesDomains && method === 'GET') return ok([])

      const pagesDeps = path.match(/\/pages\/projects\/([^/]+)\/deployments$/)
      if (pagesDeps) {
        const name = decodeURIComponent(pagesDeps[1]!)
        if (method === 'POST') {
          deployedProjects.push(name)
          return ok({ id: `dep-${name}`, url: `https://${name}.pages.dev`, latest_stage: { name: 'deploy', status: 'success' }, stages: [] })
        }
        return ok([{ id: `dep-${name}`, url: `https://${name}.pages.dev`, latest_stage: { name: 'deploy', status: 'success' }, stages: [] }])
      }
      const pagesProj = path.match(/\/pages\/projects\/([^/]+)$/)
      if (pagesProj) {
        const name = decodeURIComponent(pagesProj[1]!)
        if (method === 'PATCH') {
          if (opts.failControlConfig && name === opts.manifest.controlProject) {
            return new Response(
              JSON.stringify({ success: false, errors: [{ code: 10000, message: 'control PATCH rejected' }] }),
              { status: 500, headers: { 'Content-Type': 'application/json' } }
            )
          }
          return ok({ id: name, name, subdomain: `${name}.pages.dev`, production_branch: 'main' })
        }
        if (method === 'GET') {
          return ok({
            id: name,
            name,
            subdomain: `${name}.pages.dev`,
            production_branch: 'main',
            deployment_configs: { production: { env_vars: {}, kv_namespaces: {} } },
          })
        }
      }
      return new Response(`unhandled ${method} ${path}`, { status: 404 })
    })
    return { fetchMock, deployedProjects }
  }

  const baseManifest: DeployManifest = {
    v: 1,
    kvNamespaceId: 'kv-1',
    controlProject: 'ctrl-p',
    dataProject: 'data-p',
    controlSubdomain: 'ctrl-p.pages.dev',
    dataSubdomain: 'data-p.pages.dev',
    dataPlaneMode: 'pages',
    build: 'new99999999',
    kernelVersion: '0.75.0',
    credentials: {
      panelPath: '/panel',
      panelPassword: 'secret',
      uuid: '11111111-2222-3333-4444-555555555555',
      trojanPassword: 'tp',
      wsPath: '/ws',
    },
    at: new Date(NOW).toISOString(),
  }

  const baseDeployOpts = {
    token: 'tok-test',
    accountId: 'acc-1',
    kvNamespaceId: 'kv-1',
    controlProject: 'ctrl-p',
    dataProject: 'data-p',
    panelPath: '/panel',
    panelPassword: 'secret',
    uuid: '11111111-2222-3333-4444-555555555555',
    trojanPassword: 'tp',
    wsPath: '/ws',
    enableTrojan: true,
    enableXhttp: true,
    wait: { timeoutMs: 2000, intervalMs: 1 },
  }

  it('H-50: --kernel-version 钉旧版本时不被 wouldDowngrade 跳过，正常执行回滚部署', async () => {
    const { fetchMock, deployedProjects } = makeMockCfFetch({ manifest: baseManifest })
    vi.stubGlobal('fetch', fetchMock)
    const logs: string[] = []
    const res = await deployPagesSplit({
      ...baseDeployOpts,
      mode: 'auto',
      skipSameVersion: true,
      kernelPin: '0.73.0',
      kernelVersion: '0.73.0',
      bundles: { control: OLD_CTRL, data: OLD_DATA },
      log: (m) => logs.push(m),
    })
    expect(res.success).not.toBe(false)
    expect(deployedProjects).toEqual(['data-p', 'ctrl-p'])
    expect(logs.join('\n')).not.toContain('避免降级')
  })

  it('H-51: 控制面 configureProject 失败时中止发布、不打印「已写入」、不部署错误控制面', async () => {
    const { fetchMock, deployedProjects } = makeMockCfFetch({
      manifest: baseManifest,
      failControlConfig: true,
    })
    vi.stubGlobal('fetch', fetchMock)
    const logs: string[] = []
    const res = await deployPagesSplit({
      ...baseDeployOpts,
      mode: 'auto',
      skipSameVersion: false,
      kernelVersion: '0.76.0',
      bundles: { control: OLD_CTRL, data: OLD_DATA },
      log: (m) => logs.push(m),
    })
    expect(res.success).toBe(false)
    // 数据面已部署，但控制面绝不能在 DATA_HOST 写失败后继续发布
    expect(deployedProjects).toEqual(['data-p'])
    expect(logs.join('\n')).not.toContain('控制面配置已写入')
    expect(res.warnings.join('\n')).toContain('已中止')
  })
})

describe('H-52: sampleFromPool 保留域名候选（ipVersion === 0）', () => {
  const mk = (ip: string, ipVersion: 0 | 4 | 6): ExternalCandidate => ({
    key: ipVersion === 6 ? `[${ip}]:443` : `${ip}:443`,
    ip,
    port: 443,
    ipVersion,
    candidateType: 'entry_ip',
    sources: ['src'],
    firstSeen: NOW,
    lastSeen: NOW,
    lightCheck: null,
    fullTest: null,
    status: 'pending',
    failCount: 0,
    successCount: 0,
  })

  it('纯域名池与混合池都能正常取样，不再丢弃 ipVersion === 0', () => {
    const onlyDomains = emptyPool()
    onlyDomains.candidates = [mk('bestcf.pages.dev', 0), mk('cdn.example.org', 0)]
    const s1 = sampleFromPool(onlyDomains, { limit: 10 })
    expect(s1.candidates).toEqual(['bestcf.pages.dev', 'cdn.example.org'])
    expect(s1.counts.v4).toBe(2)

    const mixed = emptyPool()
    mixed.candidates = [mk('bestcf.pages.dev', 0), mk('104.16.0.1', 4), mk('2606:4700:3035::1', 6)]
    const s2 = sampleFromPool(mixed, { limit: 10 })
    expect(s2.candidates).toContain('bestcf.pages.dev')
    expect(s2.candidates).toHaveLength(3)
  })
})

describe('H-53: edge prune 3 处安全护栏', () => {
  const relayBindings: ScriptBinding[] = [
    { name: 'MESH_ROOM', type: 'durable_object_namespace', class_name: 'MeshRoom' },
    { name: 'DB', type: 'd1', id: 'd1-uuid-1' },
    { name: 'MONITOR_TOKEN', type: 'secret_text' },
  ]

  it('(1) --domain 未命中时清空候选，单 Worker 账号不误删无关 Worker', async () => {
    const client = {
      listScripts: vi.fn(async () => ['mobihop-prod-relay']),
      listWorkerDomains: vi.fn(async () => [
        { id: 'd1', hostname: 'prod.example.com', service: 'mobihop-prod-relay' },
      ]),
      getScriptSettings: vi.fn(async () => ({ bindings: relayBindings })),
    } as unknown as CloudflareClient

    await expect(
      planEdgePrune(client, { accountId: 'acct', domain: 'nonexistent.example.com', confirm: '' })
    ).rejects.toThrow(/找不到目标 Worker/)
  })

  it('(2) D1 引用检查识别非 DB 绑定名且检查超过 100 个脚本', async () => {
    const extraScripts = Array.from({ length: 105 }, (_, i) => `other-worker-${i}`)
    const targetRef = 'other-worker-104'
    const client = {
      listScripts: vi.fn(async () => ['mobihop-old', ...extraScripts]),
      listWorkerDomains: vi.fn(async () => []),
      listD1Databases: vi.fn(async () => [{ uuid: 'd1-uuid-1', name: 'mobihop-old-monitor' }]),
      getPagesProject: vi.fn(async () => { throw new CloudflareError('not found', 404) }),
      getScriptSettings: vi.fn(async (_a: string, name: string) => {
        if (name === 'mobihop-old') return { bindings: relayBindings }
        if (name === targetRef) {
          // 绑定名不是 DB，且排在第 105 位（超过旧的 slice(0, 100)）
          return { bindings: [{ name: 'ANALYTICS_D1', type: 'd1', id: 'd1-uuid-1' }] }
        }
        return { bindings: [] }
      }),
    } as unknown as CloudflareClient

    const plan = await planEdgePrune(client, {
      accountId: 'acct',
      workerName: 'mobihop-old',
      deleteD1: true,
      confirm: '',
    })
    expect(plan.d1ReferencedBy).toEqual([targetRef])
    expect(plan.actions.some((a) => a.startsWith('删除 D1'))).toBe(false)
  })

  it('(3) --d1-name 与 --delete-d1 拒绝非 mobihop-* 数据库', async () => {
    const client = {
      listScripts: vi.fn(async () => ['mobihop-old']),
      listWorkerDomains: vi.fn(async () => []),
      listD1Databases: vi.fn(async () => [{ uuid: 'd1-uuid-1', name: 'prod-users' }]),
      getPagesProject: vi.fn(async () => { throw new CloudflareError('not found', 404) }),
      getScriptSettings: vi.fn(async () => ({ bindings: relayBindings })),
    } as unknown as CloudflareClient

    await expect(
      planEdgePrune(client, {
        accountId: 'acct',
        workerName: 'mobihop-old',
        d1Name: 'prod-users',
        deleteD1: true,
        confirm: '',
      })
    ).rejects.toThrow(/非 mobihop-\*/)

    // 即使不传 --d1-name，绑定的库本身叫 prod-users 时也拒绝删除
    await expect(
      planEdgePrune(client, {
        accountId: 'acct',
        workerName: 'mobihop-old',
        deleteD1: true,
        confirm: '',
      })
    ).rejects.toThrow(/非 mobihop-\*/)
  })
})

describe('M-30: representativeIp 规范解析 IPv6 /48 与 IPv4 /24', () => {
  it('第 3 组为 0 与含前导 :: 的 /48 均正确生成代表 IP', () => {
    expect(representativeIp('2606:4700::/48')).toBe('2606:4700::1')
    expect(representativeIp('2400:cb00:db65::/48')).toBe('2400:cb00:db65::1')
    expect(representativeIp('0:1:2::/48')).toBe('0:1:2::1')
    expect(representativeIp('::1:0:0:0:0:0/48')).toBe('0:0:1::1')
    expect(representativeIp('999.1.1.0/24')).toBeNull()
  })
})

describe('M-46: parseVersion 剥离 -prerelease 后的 +build 元数据', () => {
  it('1.0.0-rc.1+build 旧于 1.0.0-rc.2 且构建元数据不影响相等性', () => {
    expect(parseVersion('1.0.0-rc.1+build.42')?.prerelease).toEqual(['rc', '1'])
    expect(compareSemver('1.0.0-rc.1+build', '1.0.0-rc.2')).toBeLessThan(0)
    expect(compareSemver('1.0.0-rc.1+a', '1.0.0-rc.1+b')).toBe(0)
    expect(compareSemver('1.0.0-rc.1+build', '1.0.0-rc.1')).toBe(0)
    expect(parseVersion('1.0.0-+build')).toBeNull()
  })
})

describe('M-47: normalizer.ts 域名 JSON、同 IP 多端口、不泄漏注释端口', () => {
  it('JSON 支持 DOMAIN:port 写法', () => {
    expect(parseSourcePayload('["bestcf.pages.dev:2053", {"ip":"cdn.example.org:8443"}]')).toEqual([
      { ip: 'bestcf.pages.dev', port: 2053 },
      { ip: 'cdn.example.org', port: 8443 },
    ])
  })

  it('保留同一 IP 的多个端口，不把后续端口覆盖为首个端口', () => {
    expect(parseSourcePayload('104.16.0.1:443\n104.16.0.1:8443\n104.16.0.1')).toEqual([
      { ip: '104.16.0.1', port: 443 },
      { ip: '104.16.0.1', port: 8443 },
      { ip: '104.16.0.1', port: null },
    ])
  })

  it('不把 # 行内注释里的端口泄漏到候选上', () => {
    expect(parseSourcePayload('104.16.0.1#mirror 104.16.0.1:8443\n104.16.0.2#8443')).toEqual([
      { ip: '104.16.0.1', port: null },
      { ip: '104.16.0.2', port: null },
    ])
  })
})

describe('M-48: syncSources 统一单批 lightCheck 且过滤非 CF IP', () => {
  it('多个清单源只触发一次合并后的 lightCheck，不并发击穿上限', async () => {
    await withSources((f) => {
      f.sources.push(
        makeSource({ id: 's1', type: 'custom-url', url: 'https://a.example.com/1.txt' }),
        makeSource({ id: 's2', type: 'custom-url', url: 'https://b.example.com/2.txt' }),
        makeSource({ id: 's3', type: 'custom-url', url: 'https://c.example.com/3.txt' })
      )
    })
    const fetcher: SourceFetcher = async (s) => ({
      text: s.id === 's1' ? '104.16.0.1\n104.16.0.2' : s.id === 's2' ? '104.16.0.2\n104.16.0.3' : '104.16.0.4',
      url: sanitizeUrl(s.url),
      etag: '',
      lastModified: '',
      notModified: false,
    })
    const lightCalls: number[] = []
    const probed: string[] = []
    await syncSources({
      fetcher,
      now: NOW,
      lightCheck: async (inputs) => {
        lightCalls.push(inputs.length)
        return lightCheckCandidates(inputs, {
          now: NOW,
          maxPerSync: 3,
          concurrency: 2,
          tcpProbe: async (ip) => {
            probed.push(ip)
            return true
          },
          tlsProbe: async () => ({ ok: true, tlsMs: 10 }),
        })
      },
    })
    // 必须只调 1 次 lightCheck，总探测唯一 IP 数受 maxPerSync=3 严格封顶，且重复 IP 只探 1 次
    expect(lightCalls).toEqual([5])
    expect(probed).toHaveLength(3)
    expect(new Set(probed).size).toBe(3)
    expect(parsePool(readPoolRaw()).candidates).toHaveLength(4)
  })

  it('lightCheckCandidates 跳过非 CF IP，不发探测也不消耗 maxPerSync 名额', async () => {
    const inputs = toCandidateInputs(
      parseSourcePayload('8.8.8.8\n192.168.1.1\n223.5.5.5\n104.16.0.1\n104.16.0.2'),
      's'
    )
    const probed: string[] = []
    const out = await lightCheckCandidates(inputs, {
      now: NOW,
      maxPerSync: 2,
      tcpProbe: async (ip) => {
        probed.push(ip)
        return true
      },
      tlsProbe: async () => ({ ok: true, tlsMs: 9 }),
    })
    expect(probed).toEqual(['104.16.0.1', '104.16.0.2'])
    expect(out[0]!.lightCheck).toBeUndefined()
    expect(out[1]!.lightCheck).toBeUndefined()
    expect(out[3]!.lightCheck?.tlsOk).toBe(true)
    expect(out[4]!.lightCheck?.tlsOk).toBe(true)
  })
})

describe('Low 修复项：fetch / detect / args / github-mirrors', () => {
  it('fetch.ts: isPrivateIPv6 拒绝 ff00::/8、fec0::/10、::127.0.0.1、2001:db8::/32', () => {
    for (const bad of [
      'ff00::1',
      'ff02::1',
      'fec0::1',
      '::127.0.0.1',
      '::7f00:1',
      '2001:db8::1',
      '2002:7f00:0001::1',
    ]) {
      expect(isPrivateIPv6(bad), bad).toBe(true)
      expect(() => validateSourceUrl(`https://[${bad}]/ips.txt`), bad).toThrow(/私网/)
    }
    expect(isPrivateIPv6('2606:4700::1')).toBe(false)
    expect(validateSourceUrl('https://[2606:4700::1]/ips.txt').hostname).toBe('[2606:4700::1]')
  })

  it('detect.ts: 账号超 12 个 Worker 时优先探测匹配 opts.domain 的 Worker', async () => {
    const manyScripts = [
      ...Array.from({ length: 14 }, (_, i) => `app-${String(i).padStart(2, '0')}`),
      'zzz-custom-gw',
    ]
    const relayBindings: ScriptBinding[] = [
      { type: 'durable_object_namespace', name: 'MESH_ROOM', class_name: 'MeshRoom' },
      { type: 'd1', name: 'DB', id: 'db-1' },
      { type: 'plain_text', name: 'MONITOR_TOKEN', text: 'tok' },
    ]
    const client = {
      listScripts: vi.fn(async () => manyScripts),
      listWorkerDomains: vi.fn(async () => [
        { id: 'dom-1', hostname: 'gw.example.com', service: 'zzz-custom-gw', enabled: true },
      ]),
      listD1Databases: vi.fn(async () => [{ uuid: 'db-1', name: 'mobihop-gw-monitor' }]),
      listPagesProjects: vi.fn(async () => []),
      listZones: vi.fn(async () => [{ id: 'z-1', name: 'example.com', status: 'active' }]),
      getWorkersSubdomain: vi.fn(async () => ''),
      getScriptSettings: vi.fn(async (_a: string, name: string) => ({
        bindings: name === 'zzz-custom-gw' ? relayBindings : [],
      })),
    } as unknown as CloudflareClient

    const res = await detectEdgeRelay(client, {
      accountId: 'acc',
      domain: 'gw.example.com',
      probe: false,
    })
    expect(res.instances.map((i) => i.workerName)).toEqual(['zzz-custom-gw'])
  })

  it('args.ts: --port= 与空白值退回 fallback，不变 0', () => {
    expect(flagNumber(parseArgs(['scan', '--port=']), 'port', 443)).toBe(443)
    expect(flagNumber(parseArgs(['scan', '--port=   ']), 'port', 443)).toBe(443)
    expect(flagNumber(parseArgs(['scan', '--port=0']), 'port', 443)).toBe(0)
    expect(flagNumber(parseArgs(['scan', '--port=8443']), 'port', 443)).toBe(8443)
  })

  it('github-mirrors.ts: versionFromReleaseUrl 保留预发布标签', () => {
    expect(versionFromReleaseUrl('https://github.com/o/r/releases/tag/v1.0.0-rc.1')).toBe('1.0.0-rc.1')
    expect(versionFromReleaseUrl('https://github.com/o/r/releases/download/v0.8.1-beta.2/app.zip')).toBe('0.8.1-beta.2')
    expect(versionFromReleaseUrl('https://github.com/o/r/releases/tag/v0.8.1?foo=bar')).toBe('0.8.1')
  })
})
