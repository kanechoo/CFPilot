/**
 * CLI 面板路径默认 `/` 与 `--panel-host` 控制面自定义域名回归测试：
 *  1. 全新部署不传 panelPath 时默认为 `/`，不再生成随机 `/p-xxxx`，且允许显式传 `/` 与 `admin`；
 *  2. 同版本更新时修改 panelPath（如 `/p-old` → `/`）必须穿透 skipSameVersion 并写回环境变量与清单；
 *  3. 指定 panelHost 时：校验 Zone 与防串号、绑定到控制面 Pages、自动补齐 Proxied CNAME、轮询确认并写入 manifest.controlCustomDomain；
 *  4. 控制面域名与数据面域名相同、或被其它 Worker/Pages 占用时必须直接拦截。
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { deployPagesSplit, normalizePanelPath } from '../src/deploy/pages-deploy'
import { findControlHostClash } from '../src/deploy/workers-deploy'
import { CloudflareClient } from '../src/deploy/cf-api'

interface MockOptions {
  manifest?: Record<string, unknown> | null
  workerDomains?: Array<{ id: string; hostname: string; service: string; zone_id?: string }>
  pagesProjects?: Array<{ id: string; name: string; subdomain: string; domains: string[] }>
  dnsRecords?: Array<{ id: string; type: string; name: string; content: string; proxied?: boolean }>
  build?: string
}

function makeControlHostMockFetch(opts: MockOptions = {}) {
  const build = opts.build ?? 'src12345678'
  const patchedEnvs: Array<{ project: string; env: Record<string, { value: string }> }> = []
  const addedPagesDomains: Array<{ project: string; domain: string }> = []
  const createdDns: Array<{ zoneId: string; type: string; name: string; content: string; proxied: boolean }> = []
  const writtenKv: Record<string, string> = {}
  const activeDomains = new Map<string, string[]>()

  const ok = (result: unknown) =>
    new Response(JSON.stringify({ success: true, result, errors: [] }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })

  const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
    const method = (init?.method ?? 'GET').toUpperCase()

    if (url.includes('cloudflare-dns.com/dns-query') || url.includes('dns.google/resolve')) {
      return new Response(
        JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '104.21.1.1' }] }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      )
    }

    if (url.endsWith('/__cfp_version')) {
      return new Response(JSON.stringify({ build, version: '0.82.0' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })
    }

    if (url.includes('/zones?')) {
      return ok([{ id: 'zone-1', name: 'example.com' }])
    }

    if (url.includes('/zones/zone-1/dns_records')) {
      if (method === 'GET') {
        return ok(opts.dnsRecords ?? [])
      }
      if (method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          type: string
          name: string
          content: string
          proxied: boolean
        }
        createdDns.push({ zoneId: 'zone-1', ...body })
        return ok({ id: 'dns-1', ...body })
      }
    }

    if (url.includes('/workers/domains') && method === 'GET') {
      return ok(opts.workerDomains ?? [])
    }

    if (url.endsWith('/values/CFP_DEPLOY_MANIFEST') && method === 'GET') {
      if (opts.manifest === null || opts.manifest === undefined) {
        return new Response('not found', { status: 404 })
      }
      return new Response(JSON.stringify(opts.manifest), { status: 200 })
    }

    if (url.endsWith('/values/CONFIG') && method === 'GET') {
      return new Response('not found', { status: 404 })
    }

    if (url.includes('/storage/kv/namespaces/') && url.includes('/keys') && method === 'GET') {
      return ok(opts.manifest ? [{ name: 'CFP_DEPLOY_MANIFEST' }] : [])
    }

    if (url.includes('/storage/kv/namespaces/') && url.includes('/values/') && method === 'PUT') {
      const m = /\/values\/([^?]+)$/.exec(url)
      if (m?.[1]) writtenKv[decodeURIComponent(m[1])] = String(init?.body ?? '')
      return ok({})
    }

    if (url.endsWith('/pages/projects') && method === 'GET') {
      return ok(opts.pagesProjects ?? [])
    }

    if (url.endsWith('/pages/projects') && method === 'POST') {
      const body = JSON.parse(String(init?.body ?? '{}')) as { name: string }
      return ok({
        id: body.name,
        name: body.name,
        subdomain: `${body.name}.pages.dev`,
        production_branch: 'main',
        domains: [`${body.name}.pages.dev`],
      })
    }

    if (url.includes('/pages/projects/') && url.endsWith('/domains')) {
      const m = /\/pages\/projects\/([^/]+)\/domains$/.exec(url)
      const project = m?.[1] ?? 'unknown'
      if (method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { name: string }
        addedPagesDomains.push({ project, domain: body.name })
        const list = activeDomains.get(project) ?? []
        list.push(body.name)
        activeDomains.set(project, list)
        return ok({ name: body.name, status: 'active' })
      }
      const list = activeDomains.get(project) ?? []
      return ok(list.map((name) => ({ name, status: 'active' })))
    }

    if (url.includes('/pages/projects/') && url.endsWith('/deployments')) {
      const m = /\/pages\/projects\/([^/]+)\/deployments$/.exec(url)
      const name = m?.[1] ?? 'unknown'
      const dep = {
        id: `dep-${name}`,
        latest_stage: { name: 'deploy', status: 'success' },
        stages: [],
        url: `https://${name}.pages.dev`,
      }
      return method === 'POST' ? ok(dep) : ok([dep])
    }

    if (url.includes('/pages/projects/') && method === 'PATCH') {
      const m = /\/pages\/projects\/([^/?]+)/.exec(url)
      const name = m?.[1] ?? 'proj'
      const body = JSON.parse(String(init?.body ?? '{}')) as {
        deployment_configs?: { production?: { env_vars?: Record<string, { value: string }> } }
      }
      patchedEnvs.push({
        project: name,
        env: body.deployment_configs?.production?.env_vars ?? {},
      })
      return ok({ id: name, name, subdomain: `${name}.pages.dev` })
    }

    if (url.includes('/pages/projects/') && method === 'GET') {
      const m = /\/pages\/projects\/([^/?]+)/.exec(url)
      const name = m?.[1] ?? 'proj'
      return ok({
        id: name,
        name,
        subdomain: `${name}.pages.dev`,
        production_branch: 'main',
        domains: [`${name}.pages.dev`, ...(activeDomains.get(name) ?? [])],
        deployment_configs: { production: { env_vars: {}, kv_namespaces: {} } },
      })
    }

    return ok({})
  })

  return { fetchMock, patchedEnvs, addedPagesDomains, createdDns, writtenKv }
}

describe('PANEL_PATH 默认 `/` 与 `--panel-host` 控制面自定义域名', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('normalizePanelPath 正确处理空值、根路径与单段路径，并保留 MSYS 异常值交由校验拦截', () => {
    expect(normalizePanelPath('')).toBe('')
    expect(normalizePanelPath('   ')).toBe('')
    expect(normalizePanelPath('/')).toBe('/')
    expect(normalizePanelPath('///')).toBe('/')
    expect(normalizePanelPath('admin')).toBe('/admin')
    expect(normalizePanelPath('/admin/')).toBe('/admin')
    expect(normalizePanelPath('C:/Users/demo/p-abc')).toBe('C:/Users/demo/p-abc')
  })

  it('全新部署不传 panelPath 时默认为 `/`（不再随机生成），且 `--panel-host` 自动绑定 Pages 与 Proxied CNAME', async () => {
    const build = 'srcdeadbeef'
    const { fetchMock, patchedEnvs, addedPagesDomains, createdDns, writtenKv } =
      makeControlHostMockFetch({ manifest: null, build })
    vi.stubGlobal('fetch', fetchMock)

    const bundle = `export default { fetch() { return new Response("${build}") } }; const __CFP_BUILD__ = "${build}";`
    const logs: string[] = []
    const res = await deployPagesSplit({
      token: 'tok',
      accountId: 'acc',
      kvNamespaceId: 'kv-fresh',
      controlProject: 'ctrl-p',
      dataProject: 'data-p',
      panelPath: '',
      panelPassword: 'secret',
      uuid: '11111111-2222-3333-4444-555555555555',
      trojanPassword: 'tp',
      wsPath: '/ws',
      enableWs: false,
      enableTrojan: false,
      enableXhttp: true,
      panelHost: 'panel.example.com',
      mode: 'fresh',
      bundles: { control: bundle, data: bundle },
      localBuild: build,
      wait: { timeoutMs: 2000, intervalMs: 1 },
      domainWait: { timeoutMs: 5000, scheduleMs: [0] },
      log: (m) => logs.push(m),
    })

    expect(res.success).toBe(true)
    expect(res.panelPath).toBe('/')
    expect(res.panelHost).toBe('panel.example.com')

    const controlPatch = patchedEnvs.find((p) => p.project === 'ctrl-p')
    expect(controlPatch?.env.PANEL_PATH?.value).toBe('/')

    expect(addedPagesDomains).toEqual([{ project: 'ctrl-p', domain: 'panel.example.com' }])
    expect(createdDns).toEqual([
      {
        zoneId: 'zone-1',
        type: 'CNAME',
        name: 'panel.example.com',
        content: 'ctrl-p.pages.dev',
        proxied: true,
        ttl: 1,
      },
    ])

    const savedManifest = JSON.parse(writtenKv.CFP_DEPLOY_MANIFEST ?? '{}') as {
      controlCustomDomain?: string
      credentials?: { panelPath?: string }
    }
    expect(savedManifest.credentials?.panelPath).toBe('/')
    expect(savedManifest.controlCustomDomain).toBe('panel.example.com')
  })

  it('同版本更新传入 `--panel-path /` 覆盖旧随机路径时，穿透同版本跳过并更新环境变量与清单', async () => {
    const build = 'src11223344'
    const oldManifest = {
      v: 1,
      kvNamespaceId: 'kv-1',
      controlProject: 'ctrl-p',
      dataProject: 'data-p',
      controlSubdomain: 'ctrl-p.pages.dev',
      dataSubdomain: 'data-p.pages.dev',
      build,
      kernelVersion: '0.82.0',
      at: '2026-12-20T00:00:00.000Z',
      credentials: {
        uuid: '11111111-2222-3333-4444-555555555555',
        trojanPassword: 'tp',
        wsPath: '/ws',
        panelPath: '/p-oldrandom',
        panelPassword: 'secret',
      },
    }
    const { fetchMock, patchedEnvs, writtenKv } = makeControlHostMockFetch({
      manifest: oldManifest,
      build,
    })
    vi.stubGlobal('fetch', fetchMock)

    const bundle = `export default { fetch() { return new Response("${build}") } }; const __CFP_BUILD__ = "${build}";`
    const logs: string[] = []
    const res = await deployPagesSplit({
      token: 'tok',
      accountId: 'acc',
      kvNamespaceId: 'kv-1',
      controlProject: 'ctrl-p',
      dataProject: 'data-p',
      panelPath: '/',
      panelPassword: '',
      uuid: '',
      trojanPassword: '',
      wsPath: '',
      enableWs: false,
      enableTrojan: false,
      enableXhttp: true,
      mode: 'update',
      skipSameVersion: true,
      bundles: { control: bundle, data: bundle },
      localBuild: build,
      wait: { timeoutMs: 2000, intervalMs: 1 },
      log: (m) => logs.push(m),
    })

    expect(res.success).toBe(true)
    expect(res.panelPath).toBe('/')
    expect(logs.join('\n')).toContain('本次变更了面板路径（/p-oldrandom → /）')
    const controlPatch = patchedEnvs.find((p) => p.project === 'ctrl-p')
    expect(controlPatch?.env.PANEL_PATH?.value).toBe('/')
    const savedManifest = JSON.parse(writtenKv.CFP_DEPLOY_MANIFEST ?? '{}') as {
      credentials?: { panelPath?: string }
    }
    expect(savedManifest.credentials?.panelPath).toBe('/')
  })

  it('拒绝控制面与数据面使用相同自定义域名，以及拒绝 MSYS 污染的 panelPath', async () => {
    await expect(
      deployPagesSplit({
        token: 'tok',
        accountId: 'acc',
        kvNamespaceId: 'kv-1',
        controlProject: 'ctrl-p',
        dataProject: 'data-p',
        panelPath: '/',
        panelPassword: 'pw',
        uuid: '11111111-2222-3333-4444-555555555555',
        trojanPassword: 'tp',
        wsPath: '/ws',
        enableWs: false,
        enableTrojan: false,
        enableXhttp: true,
        dataHost: 'same.example.com',
        panelHost: 'same.example.com',
      })
    ).rejects.toThrow(/不能相同/)

    await expect(
      deployPagesSplit({
        token: 'tok',
        accountId: 'acc',
        kvNamespaceId: 'kv-1',
        controlProject: 'ctrl-p',
        dataProject: 'data-p',
        panelPath: 'C:/Program Files/Git/p-abc',
        panelPassword: 'pw',
        uuid: '11111111-2222-3333-4444-555555555555',
        trojanPassword: 'tp',
        wsPath: '/ws',
        enableWs: false,
        enableTrojan: false,
        enableXhttp: true,
      })
    ).rejects.toThrow(/PANEL_PATH 含非法字符/)
  })

  it('findControlHostClash 拦截已被 Worker 或其它 Pages 项目占用的域名，并放行本控制面项目已有绑定', async () => {
    const client = {
      listWorkerDomains: async () => [{ id: 'd1', hostname: 'w.example.com', service: 'my-worker' }],
      listPagesDomainRecords: async () => [],
      listPagesProjects: async () => [
        { id: 'ctrl-p', name: 'ctrl-p', subdomain: 'ctrl-p.pages.dev', domains: ['panel.example.com'] },
        { id: 'other-p', name: 'other-p', subdomain: 'other-p.pages.dev', domains: ['other.example.com'] },
      ],
    } as unknown as CloudflareClient

    expect(await findControlHostClash(client, 'acc', 'ctrl-p', 'data-p', 'w.example.com')).toContain(
      'Worker（my-worker）'
    )
    expect(await findControlHostClash(client, 'acc', 'ctrl-p', 'data-p', 'other.example.com')).toContain(
      '另一个 Pages 项目（other-p）'
    )
    expect(await findControlHostClash(client, 'acc', 'ctrl-p', 'data-p', 'panel.example.com')).toBe('')
  })

  it('同版本更新新增 `--panel-host` 时，穿透同版本跳过并完成控制面域名绑定与清单记录', async () => {
    const build = 'src55667788'
    const oldManifest = {
      v: 1,
      kvNamespaceId: 'kv-1',
      controlProject: 'ctrl-p',
      dataProject: 'data-p',
      controlSubdomain: 'ctrl-p.pages.dev',
      dataSubdomain: 'data-p.pages.dev',
      build,
      kernelVersion: '0.82.0',
      at: '2026-12-20T00:00:00.000Z',
      credentials: {
        uuid: '11111111-2222-3333-4444-555555555555',
        trojanPassword: 'tp',
        wsPath: '/ws',
        panelPath: '/',
        panelPassword: 'secret',
      },
    }
    const { fetchMock, addedPagesDomains, writtenKv } = makeControlHostMockFetch({
      manifest: oldManifest,
      build,
    })
    vi.stubGlobal('fetch', fetchMock)

    const bundle = `export default { fetch() { return new Response("${build}") } }; const __CFP_BUILD__ = "${build}";`
    const logs: string[] = []
    const res = await deployPagesSplit({
      token: 'tok',
      accountId: 'acc',
      kvNamespaceId: 'kv-1',
      controlProject: 'ctrl-p',
      dataProject: 'data-p',
      panelPath: '',
      panelPassword: '',
      uuid: '',
      trojanPassword: '',
      wsPath: '',
      enableWs: false,
      enableTrojan: false,
      enableXhttp: true,
      panelHost: 'panel2.example.com',
      mode: 'update',
      skipSameVersion: true,
      bundles: { control: bundle, data: bundle },
      localBuild: build,
      wait: { timeoutMs: 2000, intervalMs: 1 },
      domainWait: { timeoutMs: 5000, scheduleMs: [0] },
      log: (m) => logs.push(m),
    })

    expect(res.success).toBe(true)
    expect(res.panelHost).toBe('panel2.example.com')
    expect(logs.join('\n')).toContain('本次变更了控制面自定义域名（未绑定 → panel2.example.com）')
    expect(addedPagesDomains).toEqual([{ project: 'ctrl-p', domain: 'panel2.example.com' }])
    const savedManifest = JSON.parse(writtenKv.CFP_DEPLOY_MANIFEST ?? '{}') as {
      controlCustomDomain?: string
    }
    expect(savedManifest.controlCustomDomain).toBe('panel2.example.com')
  })
})
