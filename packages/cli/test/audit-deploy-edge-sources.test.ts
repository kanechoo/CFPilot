/**
 * 审计回归测试：部署回滚/控制面中止护栏、shared 解析（args / github-mirrors / version-util）。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { deployPagesSplit, MANIFEST_KEY, type DeployManifest } from '../src/deploy/pages-deploy'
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
          return ok({
            id: `dep-${name}`,
            url: `https://${name}.pages.dev`,
            latest_stage: { name: 'deploy', status: 'success' },
            stages: [],
          })
        }
        return ok([
          {
            id: `dep-${name}`,
            url: `https://${name}.pages.dev`,
            latest_stage: { name: 'deploy', status: 'success' },
            stages: [],
          },
        ])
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
    expect(deployedProjects).toEqual(['data-p'])
    expect(logs.join('\n')).not.toContain('控制面配置已写入')
    expect(res.warnings.join('\n')).toContain('已中止')
  })
})

describe('shared 解析回归（args / github-mirrors / version-util）', () => {
  it('args.ts: --port= 与空白值退回 fallback，不变 0', () => {
    expect(flagNumber(parseArgs(['deploy', '--port=']), 'port', 443)).toBe(443)
    expect(flagNumber(parseArgs(['deploy', '--port=   ']), 'port', 443)).toBe(443)
    expect(flagNumber(parseArgs(['deploy', '--port=0']), 'port', 443)).toBe(0)
    expect(flagNumber(parseArgs(['deploy', '--port=8443']), 'port', 443)).toBe(8443)
  })

  it('github-mirrors.ts: versionFromReleaseUrl 保留预发布标签', () => {
    expect(versionFromReleaseUrl('https://github.com/o/r/releases/tag/v1.0.0-rc.1')).toBe('1.0.0-rc.1')
    expect(versionFromReleaseUrl('https://github.com/o/r/releases/download/v0.8.1-beta.2/app.zip')).toBe('0.8.1-beta.2')
    expect(versionFromReleaseUrl('https://github.com/o/r/releases/tag/v0.8.1?foo=bar')).toBe('0.8.1')
  })

  it('version-util.ts: semver 解析与比较', () => {
    expect(parseVersion('v1.2.3')).toBeTruthy()
    expect(compareSemver('0.82.0', '0.81.0')).toBeGreaterThan(0)
  })
})
