/**
 * 本地 Web 全新部署控制台回归测试：
 *   1. fresh-config：默认随机化、全量 KV CONFIG 构造、参数校验、JSON 导出剥离 CF Token、JSON 导入映射；
 *   2. fresh-deploy：Pages 双面 + 双自定义域名非阻塞绑定、Workers 数据面 + XHTTP DO 非阻塞绑定；
 *   3. web-server：GET / 页面渲染、GET /api/defaults、POST /api/deploy NDJSON 流式推送与 Origin 403 防护。
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  buildExportConfigFile,
  buildInitialKvConfig,
  createDefaultFreshConfig,
  DEPLOY_CONFIG_SCHEMA,
  parseImportedConfig,
  validateFreshDeployRequest,
  type FreshDeployRequest,
} from '../src/deploy/fresh-config'
import { runFreshDeploy, type DeployEvent } from '../src/deploy/fresh-deploy'
import { startDeployWebServer } from '../src/deploy/web-server'
import { MANIFEST_KEY } from '../src/deploy/pages-deploy'

function jsonOk(result: unknown): Response {
  return new Response(JSON.stringify({ success: true, result, errors: [] }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  })
}

const FAKE_CTRL = 'const __CFP_BUILD__="srcdeadbeef";export default{fetch(){return new Response("ok")}};'
const FAKE_DATA =
  'const __CFP_BUILD__="srcdeadbeef";export class EdgeSessionHub{}export default{fetch(){return new Response("ok")}};'

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('fresh-config：随机生成、校验、KV 构造与 JSON 导入导出（不含 Token）', () => {
  it('createDefaultFreshConfig 生成合法随机值，且控制面/数据面项目名不重复', () => {
    const cfg = createDefaultFreshConfig()
    expect(cfg.panelPath).toBe('/')
    expect(cfg.controlProject).toMatch(/^[a-z][a-z0-9]{7,9}$/)
    expect(cfg.dataProject).toMatch(/^[a-z][a-z0-9]{7,9}$/)
    expect(cfg.controlProject).not.toBe(cfg.dataProject)
    expect(cfg.uuid).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)
    expect(cfg.panelPassword.length).toBeGreaterThanOrEqual(8)
    expect(cfg.wsPath.startsWith('/')).toBe(true)
    expect(cfg.enableXhttp).toBe(true)
    expect(cfg.enableWs).toBe(false)
    expect(cfg.enableTrojan).toBe(false)
  })

  it('buildExportConfigFile 严格剔除 cfToken 等敏感键；parseImportedConfig 正确还原并不覆盖 Token', () => {
    const base = createDefaultFreshConfig()
    const exported = buildExportConfigFile({
      ...base,
      cfToken: 'should-never-appear',
      token: 'also-stripped',
      CLOUDFLARE_API_TOKEN: 'stripped-too',
      dataPlaneMode: 'workers',
      dataHost: 'node.example.com',
      panelHost: 'panel.example.com',
      panelPath: '/admin-ops',
      relayPool: '198.51.100.10\nproxy.example.net',
      ech: true,
      subUdp: true,
      dataBudgetMB: 128,
      udpDns: 'doh',
    })

    expect(exported.schema).toBe(DEPLOY_CONFIG_SCHEMA)
    const rawJson = JSON.stringify(exported)
    expect(rawJson).not.toContain('should-never-appear')
    expect(rawJson).not.toContain('also-stripped')
    expect(rawJson).not.toContain('stripped-too')
    expect(rawJson).not.toContain('cfToken')

    // 导入包装格式（同时故意夹带 cfToken，确保被忽略）
    const imported = parseImportedConfig({
      ...exported,
      config: { ...exported.config, cfToken: 'injected-token' },
    })
    expect(imported.ignoredKeys).toContain('cfToken')
    expect(imported.config.dataPlaneMode).toBe('workers')
    expect(imported.config.dataHost).toBe('node.example.com')
    expect(imported.config.panelHost).toBe('panel.example.com')
    expect(imported.config.panelPath).toBe('/admin-ops')
    expect(imported.config.relayPool).toBe('198.51.100.10\nproxy.example.net')
    expect(imported.config.ech).toBe(true)
    expect(imported.config.subUdp).toBe(true)
    expect(imported.config.dataBudgetMB).toBe(128)
    expect(imported.config.udpDns).toBe('doh')
    expect('cfToken' in imported.config).toBe(false)
  })

  it('validateFreshDeployRequest 拦住关键非法参数', () => {
    const base = createDefaultFreshConfig()
    const bad: FreshDeployRequest = {
      ...base,
      cfToken: '',
      dataPlaneMode: 'workers',
      dataHost: '',
      controlProject: 'sameproj',
      dataProject: 'sameproj',
      uuid: 'not-a-uuid',
      enableXhttp: false,
      enableWs: false,
      enableTrojan: false,
    }
    const errs = validateFreshDeployRequest(bad)
    expect(errs.some((e) => e.includes('API Token'))).toBe(true)
    expect(errs.some((e) => e.includes('Workers 数据面模式必须填写'))).toBe(true)
    expect(errs.some((e) => e.includes('不能相同'))).toBe(true)
    expect(errs.some((e) => e.includes('UUID'))).toBe(true)
    expect(errs.some((e) => e.includes('至少需要启用一个入站协议'))).toBe(true)
  })

  it('buildInitialKvConfig 在 relayPool 为空时不覆盖出厂默认池，非空时写入用户自定义反代池', () => {
    const cfg = createDefaultFreshConfig()
    const kvDefault = buildInitialKvConfig(cfg)
    expect('relayPool' in kvDefault).toBe(false)
    expect(kvDefault.uuid).toBe(cfg.uuid)
    expect(kvDefault.xhttpMode).toBe('stream-one')

    const kvCustom = buildInitialKvConfig({ ...cfg, relayPool: '203.0.113.5' })
    expect(kvCustom.relayPool).toBe('203.0.113.5')
  })
})

describe('fresh-deploy：非阻塞自定义域名绑定与全量初始化部署', () => {
  it('Pages 全新部署：写入全量 CONFIG，双自定义域名提交 CF 无报错即成功（不等待 DNS/SSL 轮询）', async () => {
    const kvPut = new Map<string, string>()
    const pagesDomainPosts: Array<{ project: string; name: string }> = []
    const dnsPosts: Array<{ name: string; content: string; proxied: boolean }> = []
    const envPatches = new Map<string, Record<string, { value: string }>>()

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: string | URL, init?: RequestInit) => {
        const u = new URL(String(input))
        const method = (init?.method ?? 'GET').toUpperCase()
        const bodyText = typeof init?.body === 'string' ? init.body : ''

        if (u.pathname.endsWith('/accounts')) {
          return jsonOk([{ id: 'acc-1', name: 'Demo Account' }])
        }
        if (u.pathname.endsWith('/zones') && method === 'GET') {
          return jsonOk([{ id: 'zone-1', name: 'example.com', status: 'active' }])
        }
        if (u.pathname.endsWith('/workers/domains') && method === 'GET') {
          return jsonOk([])
        }
        if (u.pathname.endsWith('/pages/projects') && method === 'GET') {
          return jsonOk([])
        }
        if (u.pathname.endsWith('/pages/projects') && method === 'POST') {
          const parsed = JSON.parse(bodyText) as { name: string }
          return jsonOk({
            id: parsed.name,
            name: parsed.name,
            subdomain: `${parsed.name}.pages.dev`,
            production_branch: 'main',
          })
        }
        if (u.pathname.endsWith('/storage/kv/namespaces') && method === 'POST') {
          return jsonOk({ id: 'kv-fresh-1', title: 'cfpilot-fresh' })
        }
        const kvVal = u.pathname.match(/\/storage\/kv\/namespaces\/[^/]+\/values\/(.+)$/)
        if (kvVal && method === 'PUT') {
          kvPut.set(decodeURIComponent(kvVal[1]!), bodyText)
          return jsonOk({})
        }
        const projPatch = u.pathname.match(/\/pages\/projects\/([^/]+)$/)
        if (projPatch && method === 'PATCH') {
          const name = decodeURIComponent(projPatch[1]!)
          const parsed = JSON.parse(bodyText) as {
            deployment_configs?: { production?: { env_vars?: Record<string, { value: string }> } }
          }
          envPatches.set(name, parsed.deployment_configs?.production?.env_vars ?? {})
          return jsonOk({ id: name, name, subdomain: `${name}.pages.dev`, production_branch: 'main' })
        }
        const projDep = u.pathname.match(/\/pages\/projects\/([^/]+)\/deployments$/)
        if (projDep) {
          const name = decodeURIComponent(projDep[1]!)
          const dep = {
            id: `dep-${name}`,
            url: `https://${name}.pages.dev`,
            latest_stage: { name: 'deploy', status: 'success' },
            stages: [],
          }
          return jsonOk(method === 'POST' ? dep : [dep])
        }
        const projDom = u.pathname.match(/\/pages\/projects\/([^/]+)\/domains$/)
        if (projDom) {
          const project = decodeURIComponent(projDom[1]!)
          if (method === 'GET') return jsonOk([])
          if (method === 'POST') {
            const parsed = JSON.parse(bodyText) as { name: string }
            pagesDomainPosts.push({ project, name: parsed.name })
            return jsonOk({ id: `dom-${parsed.name}`, name: parsed.name, status: 'initializing' })
          }
        }
        if (u.pathname.endsWith('/dns_records') && method === 'GET') {
          return jsonOk([])
        }
        if (u.pathname.endsWith('/dns_records') && method === 'POST') {
          const parsed = JSON.parse(bodyText) as { name: string; content: string; proxied: boolean }
          dnsPosts.push(parsed)
          return jsonOk({ id: `dns-${parsed.name}`, type: 'CNAME', ...parsed })
        }
        // 绝不能发起 /__cfp_version 或 DoH 轮询！
        if (u.pathname.includes('__cfp_version') || u.hostname.includes('dns')) {
          throw new Error(`意外触发了阻塞轮询请求：${u.toString()}`)
        }
        return new Response(`unhandled ${method} ${u.pathname}`, { status: 404 })
      })
    )

    const cfg = createDefaultFreshConfig()
    const events: DeployEvent[] = []
    const res = await runFreshDeploy(
      {
        ...cfg,
        cfToken: 'tok-fresh-test',
        dataPlaneMode: 'pages',
        dataHost: 'data.example.com',
        panelHost: 'panel.example.com',
        panelPath: '/',
        relayPool: '198.51.100.22',
        ech: true,
        subUdp: true,
        dataBudgetMB: 128,
      },
      {
        bundles: { control: FAKE_CTRL, data: FAKE_DATA },
        pagesWait: { timeoutMs: 2000, intervalMs: 1 },
        onEvent: (e) => events.push(e),
      }
    )

    expect(res.success).toBe(true)
    expect(res.domainAsyncNotice).toBe(true)
    expect(res.panelUrl).toBe('https://panel.example.com/')
    expect(res.dataHost).toBe('data.example.com')
    expect(res.subUrl).toBe(`https://panel.example.com/sub/${cfg.uuid}`)

    // 确认两个自定义域名均已提交绑定 + 创建 Proxied CNAME
    expect(pagesDomainPosts).toEqual([
      { project: cfg.dataProject, name: 'data.example.com' },
      { project: cfg.controlProject, name: 'panel.example.com' },
    ])
    expect(dnsPosts.map((d) => ({ name: d.name, proxied: d.proxied }))).toEqual([
      { name: 'data.example.com', proxied: true },
      { name: 'panel.example.com', proxied: true },
    ])

    // 确认控制面 DATA_HOST 指向数据面自定义域名，PANEL_PATH 为 /
    const ctrlEnv = envPatches.get(cfg.controlProject)
    expect(ctrlEnv?.DATA_HOST?.value).toBe('data.example.com')
    expect(ctrlEnv?.PANEL_PATH?.value).toBe('/')

    // 确认全量初始化 CONFIG 与 MANIFEST 均写入 KV
    const storedConfig = JSON.parse(kvPut.get('CONFIG') ?? '{}') as Record<string, unknown>
    expect(storedConfig.relayPool).toBe('198.51.100.22')
    expect(storedConfig.ech).toBe(true)
    expect(storedConfig.subUdp).toBe(true)
    expect(storedConfig.dataBudgetMB).toBe(128)
    expect(kvPut.has(MANIFEST_KEY)).toBe(true)
    expect(events.some((e) => e.type === 'done')).toBe(true)
  })

  it('Workers 全新部署 + XHTTP DO：提交 Worker 自定义域名无报错即成功，无需轮询', async () => {
    let uploadedWorker = false
    let workerDomainPut: { hostname?: string; service?: string } | null = null

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: string | URL, init?: RequestInit) => {
        const u = new URL(String(input))
        const method = (init?.method ?? 'GET').toUpperCase()
        const bodyText = typeof init?.body === 'string' ? init.body : ''

        if (u.pathname.endsWith('/accounts')) return jsonOk([{ id: 'acc-1', name: 'Demo' }])
        if (u.pathname.endsWith('/zones')) return jsonOk([{ id: 'zone-1', name: 'example.com', status: 'active' }])
        if (u.pathname.endsWith('/workers/scripts') && method === 'GET') return jsonOk([])
        if (u.pathname.endsWith('/workers/subdomain') && method === 'GET') return jsonOk({ subdomain: 'demo' })
        if (u.pathname.endsWith('/workers/domains') && method === 'GET') return jsonOk([])
        if (u.pathname.endsWith('/workers/domains') && method === 'PUT') {
          workerDomainPut = JSON.parse(bodyText) as { hostname?: string; service?: string }
          return jsonOk({ id: 'wd-1', ...workerDomainPut })
        }
        if (u.pathname.includes('/workers/scripts/') && u.pathname.endsWith('/subdomain') && method === 'POST') {
          return jsonOk({ enabled: false })
        }
        if (u.pathname.includes('/workers/scripts/') && method === 'PUT') {
          uploadedWorker = true
          return jsonOk({ id: 'script-ok' })
        }
        if (u.pathname.endsWith('/pages/projects') && method === 'GET') return jsonOk([])
        if (u.pathname.endsWith('/pages/projects') && method === 'POST') {
          const parsed = JSON.parse(bodyText) as { name: string }
          return jsonOk({ id: parsed.name, name: parsed.name, subdomain: `${parsed.name}.pages.dev`, production_branch: 'main' })
        }
        if (u.pathname.endsWith('/storage/kv/namespaces') && method === 'POST') {
          return jsonOk({ id: 'kv-w-1', title: 'cfpilot-w' })
        }
        if (u.pathname.includes('/storage/kv/namespaces/') && method === 'PUT') return jsonOk({})
        if (u.pathname.match(/\/pages\/projects\/[^/]+$/) && method === 'PATCH') {
          return jsonOk({ id: 'ctrl', name: 'ctrl', subdomain: 'ctrl.pages.dev', production_branch: 'main' })
        }
        if (u.pathname.endsWith('/deployments')) {
          const dep = { id: 'd1', url: 'https://ctrl.pages.dev', latest_stage: { name: 'deploy', status: 'success' }, stages: [] }
          return jsonOk(method === 'POST' ? dep : [dep])
        }
        if (u.pathname.includes('__cfp_version')) {
          throw new Error('Workers 非阻塞绑定不应轮询 __cfp_version')
        }
        return new Response(`unhandled ${method} ${u.pathname}`, { status: 404 })
      })
    )

    const cfg = createDefaultFreshConfig()
    const res = await runFreshDeploy(
      {
        ...cfg,
        cfToken: 'tok-w-test',
        dataPlaneMode: 'workers',
        dataHost: 'edge.example.com',
        xhttpDo: true,
      },
      {
        bundles: { control: FAKE_CTRL, data: FAKE_DATA },
        pagesWait: { timeoutMs: 2000, intervalMs: 1 },
      }
    )

    expect(uploadedWorker).toBe(true)
    expect(workerDomainPut).toEqual({
      hostname: 'edge.example.com',
      service: cfg.dataProject,
      zone_id: 'zone-1',
      environment: 'production',
    })
    expect(res.dataPlaneMode).toBe('workers')
    expect(res.dataHost).toBe('edge.example.com')
    expect(res.xhttpDo).toBe(true)
    expect(res.domainAsyncNotice).toBe(true)
  })
})

describe('web-server：本地部署控制台 HTTP 接口与安全防护', () => {
  it('提供赛博朋克页面、默认配置 API、NDJSON 流式部署并拒绝跨站 Origin', async () => {
    const handle = await startDeployWebServer({
      port: 0,
      localBuild: 'src75c3e1f3',
      deployRunner: async (req, opts) => {
        opts.onEvent?.({ type: 'step', index: 1, total: 6, title: '模拟部署' })
        opts.onEvent?.({ type: 'log', message: `开始部署 ${req.controlProject}` })
        const fakeResult = {
          success: true as const,
          accountId: 'acc-1',
          accountName: 'Test',
          kvNamespaceId: 'kv-1',
          kvTitle: req.kvTitle,
          dataPlaneMode: req.dataPlaneMode,
          controlProject: req.controlProject,
          dataProject: req.dataProject,
          xhttpDo: false,
          xhttpDoWorker: '',
          controlHost: `${req.controlProject}.pages.dev`,
          controlSubdomain: `${req.controlProject}.pages.dev`,
          panelPath: '/',
          panelUrl: `https://${req.controlProject}.pages.dev/`,
          panelFallbackUrl: `https://${req.controlProject}.pages.dev/`,
          panelPassword: req.panelPassword,
          dataHost: `${req.dataProject}.pages.dev`,
          dataSubdomain: `${req.dataProject}.pages.dev`,
          subUrl: `https://${req.controlProject}.pages.dev/sub/${req.uuid}`,
          subFallbackUrl: `https://${req.controlProject}.pages.dev/sub/${req.uuid}`,
          uuid: req.uuid,
          trojanPassword: req.trojanPassword,
          wsPath: req.wsPath,
          trojanPath: req.trojanPath,
          xhttpPath: req.xhttpPath,
          build: 'src75c3e1f3',
          kernelVersion: '0.82.0',
          domainAsyncNotice: false,
          warnings: [],
        }
        opts.onEvent?.({ type: 'done', result: fakeResult })
        return fakeResult
      },
    })

    try {
      // 1. 首页纯原生 HTML+CSS+JS（无 React/Vue）
      const pageRes = await fetch(handle.url)
      expect(pageRes.status).toBe(200)
      const html = await pageRes.text()
      expect(html).toContain('CFPILOT // DEPLOY CONSOLE')
      expect(html).toContain('FRESH DEPLOY ONLY')
      expect(html).toContain('导出配置 JSON')
      expect(html).toContain('导入配置 JSON')
      expect(html).toContain('probe-grid')
      expect(html).toContain('renderProbeResult')
      expect(html).not.toMatch(/react\.production|vue\.global/i)

      // 2. GET /api/defaults
      const defRes = await fetch(`${handle.url}/api/defaults`)
      expect(defRes.status).toBe(200)
      const defJson = (await defRes.json()) as {
        ok: boolean
        build: string
        config: { uuid: string; panelPath: string }
      }
      expect(defJson.ok).toBe(true)
      expect(defJson.build).toBe('src75c3e1f3')
      expect(defJson.config.panelPath).toBe('/')
      expect(defJson.config.uuid).toMatch(/^[0-9a-f-]{36}$/i)

      // 3. POST /api/deploy NDJSON 流式推送
      const depRes = await fetch(`${handle.url}/api/deploy`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...defJson.config, cfToken: 'tok-abc' }),
      })
      expect(depRes.status).toBe(200)
      const lines = (await depRes.text())
        .trim()
        .split('\n')
        .map((l) => JSON.parse(l) as DeployEvent)
      expect(lines.map((l) => l.type)).toEqual(['step', 'log', 'done'])

      // 4. 跨站 Origin 必须 403 拒绝
      const evilRes = await fetch(`${handle.url}/api/defaults`, {
        headers: { Origin: 'https://evil.example.com' },
      })
      expect(evilRes.status).toBe(403)
    } finally {
      await handle.close()
    }
  })
})
