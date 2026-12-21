/**
 * 本地构建产物优先部署回归测试：
 *  1. 默认 deployPagesSplit 绝不请求 github.com / api.github.com，直接读取本地 build 产物并打印路径；
 *  2. 本地 fork 版本号（0.82.0）低于线上上游包版本号（0.83.1）时，不被 wouldDowngrade 误跳过。
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { deployPagesSplit } from '../src/deploy/pages-deploy'

const LOCAL_CONTROL_PLACEHOLDER = '/* __CFP_BUILD__ = "srcdeadbeef" */'

function makeMockFetch(manifestVersion = '0.83.1', manifestBuild = 'src00000000') {
  const githubCalls: string[] = []
  const deployed: Array<{ project: string; size: number }> = []
  const manifest = {
    v: 1,
    kvNamespaceId: 'kv-1',
    controlProject: 'ctrl-p',
    dataProject: 'data-p',
    controlSubdomain: 'ctrl-p.pages.dev',
    dataSubdomain: 'data-p.pages.dev',
    build: manifestBuild,
    kernelVersion: manifestVersion,
    at: '2026-12-20T00:00:00.000Z',
    credentials: {
      uuid: '11111111-2222-3333-4444-555555555555',
      trojanPassword: 'tp',
      wsPath: '/ws',
      panelPath: '/panel',
      panelPassword: 'pw',
    },
  }
  const ok = (result: unknown) =>
    new Response(JSON.stringify({ success: true, result, errors: [] }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })

  const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
    const method = (init?.method ?? 'GET').toUpperCase()
    if (url.includes('github.com') || url.includes('ghfast') || url.includes('gh-proxy')) {
      githubCalls.push(url)
      throw new Error(`不应访问远程 GitHub：${url}`)
    }
    if (url.endsWith('/values/CFP_DEPLOY_MANIFEST') && method === 'GET') {
      return new Response(JSON.stringify(manifest), { status: 200 })
    }
    if (url.endsWith('/values/CONFIG') && method === 'GET') {
      return new Response(JSON.stringify({ uuid: manifest.credentials.uuid }), { status: 200 })
    }
    if (url.includes('/storage/kv/namespaces/') && url.includes('/keys') && method === 'GET') {
      return ok([{ name: 'CFP_DEPLOY_MANIFEST' }, { name: 'CONFIG' }])
    }
    if (url.includes('/storage/kv/namespaces/') && method === 'PUT') {
      return ok({})
    }
    if (url.includes('/pages/projects/') && url.endsWith('/domains')) {
      return ok([])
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
      if (method === 'POST') {
        const bodyLen =
          init?.body instanceof FormData ? 1 : typeof init?.body === 'string' ? init.body.length : 1
        deployed.push({ project: name, size: bodyLen })
        return ok(dep)
      }
      return ok([dep])
    }
    if (url.includes('/pages/projects/') && url.includes('/deployments/dep-') && method === 'GET') {
      return ok({
        id: 'dep-1',
        latest_stage: { name: 'deploy', status: 'success' },
        stages: [],
        url: 'https://example.pages.dev',
      })
    }
    if (url.includes('/pages/projects/') && (method === 'GET' || method === 'PATCH')) {
      const m = /\/pages\/projects\/([^/?]+)/.exec(url)
      const name = m?.[1] ?? 'proj'
      return ok({
        id: name,
        name,
        subdomain: `${name}.pages.dev`,
        production_branch: 'main',
        domains: [`${name}.pages.dev`],
        deployment_configs: { production: { env_vars: {}, kv_namespaces: {} } },
      })
    }
    return ok({})
  })
  return { fetchMock, githubCalls, deployed }
}

describe('CLI 默认部署本地 build 产物', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('不传 useRemoteKernel 时零 GitHub 请求，直接加载本地产物并允许覆盖高 semver 上游实例', async () => {
    const { fetchMock, githubCalls, deployed } = makeMockFetch('0.83.1', 'src00000000')
    vi.stubGlobal('fetch', fetchMock)

    const logs: string[] = []
    const res = await deployPagesSplit({
      token: 'tok',
      accountId: 'acc',
      kvNamespaceId: 'kv-1',
      controlProject: 'ctrl-p',
      dataProject: 'data-p',
      panelPath: '/panel',
      panelPassword: 'pw',
      uuid: '11111111-2222-3333-4444-555555555555',
      trojanPassword: 'tp',
      wsPath: '/ws',
      enableWs: false,
      enableTrojan: false,
      enableXhttp: true,
      mode: 'update',
      skipSameVersion: true,
      wait: { timeoutMs: 2000, intervalMs: 1 },
      log: (m) => logs.push(m),
    })

    expect(githubCalls).toEqual([])
    expect(res.success).toBe(true)
    expect(deployed.map((d) => d.project)).toEqual(['data-p', 'ctrl-p'])
    const logText = logs.join('\n')
    expect(logText).toContain('内核来源：本地构建')
    expect(logText).toContain('控制面产物：')
    expect(logText).toContain('数据面产物：')
    expect(logText).not.toContain('避免降级')
    expect(LOCAL_CONTROL_PLACEHOLDER.length).toBeGreaterThan(0)
  })
})
