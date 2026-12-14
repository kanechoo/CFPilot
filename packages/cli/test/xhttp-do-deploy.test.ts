import { afterEach, describe, expect, it, vi } from 'vitest'
import { CloudflareError, type CloudflareClient } from '../src/deploy/cf-api'
import { deployPagesSplit, MANIFEST_KEY, type DeployManifest } from '../src/deploy/pages-deploy'
import {
  assertDataCodeSupportsXhttpDo,
  deployWorkersDataPlane,
  deployXhttpDoHostWorker,
  workersBindings,
  XHTTP_DO_BINDING,
  XHTTP_DO_CLASS,
  xhttpDoExports,
} from '../src/deploy/workers-deploy'

const VALID_DATA_BUNDLE =
  'const __CFP_BUILD__="src11112222";class dr{}export{dr as EdgeSessionHub,dr as default};'
const VALID_CTRL_BUNDLE = 'const __CFP_BUILD__="src11112222";export default{fetch(){}};'

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('XHTTP Durable Object 部署原语', () => {
  it('workersBindings 默认不含 DO，仅 enableXhttpDo=true 时注入 XHTTP_HUB → EdgeSessionHub', () => {
    const base = {
      kvNamespaceId: 'kv-1',
      uuid: '11111111-2222-3333-4444-555555555555',
      trojanPassword: 'tp',
      wsPath: '/ws',
      enableTrojan: true,
      enableXhttp: true,
    }
    const off = workersBindings(base)
    expect(off.find((b) => b.name === XHTTP_DO_BINDING)).toBeUndefined()

    const on = workersBindings({ ...base, enableXhttpDo: true })
    expect(on.find((b) => b.name === XHTTP_DO_BINDING)).toEqual({
      type: 'durable_object_namespace',
      name: XHTTP_DO_BINDING,
      class_name: XHTTP_DO_CLASS,
    })
  })

  it('assertDataCodeSupportsXhttpDo 放行含 EdgeSessionHub 的新版内核，拦截旧内核', () => {
    expect(() => assertDataCodeSupportsXhttpDo(VALID_DATA_BUNDLE)).not.toThrow()
    expect(() => assertDataCodeSupportsXhttpDo('export default { fetch() {} }')).toThrow(
      /EdgeSessionHub/
    )
  })

  it('deployWorkersDataPlane 仅在 enableXhttpDo=true 时携带 doExports', async () => {
    const uploads: Array<{ doExports?: unknown }> = []
    const makeClient = () =>
      ({
        listPagesDomainRecords: async () => [],
        getPagesProject: async () => ({ domains: [] }),
        listWorkerDomains: async () => [
          { id: 'dom-1', hostname: 'w.example.com', service: 'data-w', zone_id: 'z-1' },
        ],
        uploadScript: async (_acc: string, _name: string, opts: { doExports?: unknown }) => {
          uploads.push({ doExports: opts.doExports })
        },
        getWorkersSubdomain: async () => 'sub',
        putScriptSubdomain: async () => ({ enabled: false }),
        getWorkerDomain: async () => ({ id: 'dom-1', hostname: 'w.example.com', service: 'data-w' }),
      }) as unknown as CloudflareClient

    const fetchOk = vi.fn(
      async () => new Response(JSON.stringify({ build: 'src11112222' }), { status: 200 })
    )

    // 关闭 DO
    await deployWorkersDataPlane({
      client: makeClient(),
      accountId: 'acc-1',
      name: 'data-w',
      code: VALID_DATA_BUNDLE,
      bindings: [],
      dataHost: 'w.example.com',
      zoneId: 'z-1',
      expectedBuild: 'src11112222',
      enableXhttpDo: false,
      domainScheduleMs: [0],
      fetchImpl: fetchOk as unknown as typeof fetch,
      log: () => {},
      warnings: [],
    })
    expect(uploads[0]?.doExports).toBeUndefined()

    // 开启 DO
    await deployWorkersDataPlane({
      client: makeClient(),
      accountId: 'acc-1',
      name: 'data-w',
      code: VALID_DATA_BUNDLE,
      bindings: [],
      dataHost: 'w.example.com',
      zoneId: 'z-1',
      expectedBuild: 'src11112222',
      enableXhttpDo: true,
      domainScheduleMs: [0],
      fetchImpl: fetchOk as unknown as typeof fetch,
      log: () => {},
      warnings: [],
    })
    expect(uploads[1]?.doExports).toEqual(xhttpDoExports())
  })

  it('deployXhttpDoHostWorker 上传伴生 Worker 并解析 DO 命名空间 ID，缺权限时给出明确提示', async () => {
    const uploaded: Array<{ name: string; doExports?: unknown }> = []
    const client = {
      listScripts: async () => [],
      uploadScript: async (_acc: string, name: string, opts: { doExports?: unknown }) => {
        uploaded.push({ name, doExports: opts.doExports })
      },
      listDoNamespaces: async () => [
        { id: 'do-ns-99', script: 'hub-w1', class: XHTTP_DO_CLASS },
      ],
    } as unknown as CloudflareClient

    const res = await deployXhttpDoHostWorker({
      client,
      accountId: 'acc-1',
      workerName: 'hub-w1',
      code: VALID_DATA_BUNDLE,
      bindings: [],
      log: () => {},
    })
    expect(res).toEqual({ workerName: 'hub-w1', namespaceId: 'do-ns-99' })
    expect(uploaded[0]?.doExports).toEqual(xhttpDoExports())

    const deniedClient = {
      listScripts: async () => {
        throw new CloudflareError('Authentication error', 403)
      },
    } as unknown as CloudflareClient
    await expect(
      deployXhttpDoHostWorker({
        client: deniedClient,
        accountId: 'acc-1',
        workerName: 'hub-w1',
        code: VALID_DATA_BUNDLE,
        bindings: [],
        log: () => {},
      })
    ).rejects.toThrow(/Workers Scripts/)
  })
})

describe('deployPagesSplit 端到端 XHTTP DO 生命周期（Pages 数据面）', () => {
  function createMockCfApi() {
    const kv = new Map<string, string>()
    const pagesConfigs = new Map<string, Record<string, unknown>>()
    const uploadedWorkers = new Map<string, Record<string, unknown>>()
    const deletedWorkers: string[] = []
    const doNamespaces: Array<{ id: string; script: string; class: string }> = []

    const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
      const method = (init?.method ?? 'GET').toUpperCase()
      const path = new URL(url).pathname

      const ok = (result: unknown) =>
        new Response(JSON.stringify({ success: true, result, errors: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })

      // KV keys
      if (path.endsWith('/keys') && method === 'GET') {
        return ok(Array.from(kv.keys()).map((name) => ({ name })))
      }
      // KV values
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
      // Workers scripts list
      if (path.endsWith('/workers/scripts') && method === 'GET') {
        return ok(Array.from(uploadedWorkers.keys()).map((id) => ({ id })))
      }
      // Workers script upload / delete
      const scriptMatch = path.match(/\/workers\/scripts\/([^/]+)$/)
      if (scriptMatch) {
        const name = decodeURIComponent(scriptMatch[1]!)
        if (method === 'PUT') {
          const form = init?.body as FormData
          const metaBlob = form.get('metadata') as Blob
          const meta = JSON.parse(await metaBlob.text()) as Record<string, unknown>
          uploadedWorkers.set(name, meta)
          if (meta.exports && typeof meta.exports === 'object' && XHTTP_DO_CLASS in meta.exports) {
            if (!doNamespaces.some((n) => n.script === name && n.class === XHTTP_DO_CLASS)) {
              doNamespaces.push({ id: `do-ns-${name}`, script: name, class: XHTTP_DO_CLASS })
            }
          }
          return ok({ id: name })
        }
        if (method === 'DELETE') {
          uploadedWorkers.delete(name)
          deletedWorkers.push(name)
          return ok({})
        }
      }
      // DO namespaces
      if (path.endsWith('/workers/durable_objects/namespaces') && method === 'GET') {
        return ok(doNamespaces)
      }
      // Pages project create / get / patch
      if (path.endsWith('/pages/projects') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { name: string }
        return ok({ id: body.name, name: body.name, subdomain: `${body.name}.pages.dev`, production_branch: 'main' })
      }
      const pagesDomains = path.match(/\/pages\/projects\/([^/]+)\/domains$/)
      if (pagesDomains && method === 'GET') {
        return ok([])
      }
      const pagesDeps = path.match(/\/pages\/projects\/([^/]+)\/deployments$/)
      if (pagesDeps) {
        if (method === 'POST') {
          return ok({ id: 'dep-1', url: 'https://dep.pages.dev', latest_stage: { name: 'deploy', status: 'success' }, stages: [] })
        }
        return ok([{ id: 'dep-1', url: 'https://dep.pages.dev', latest_stage: { name: 'deploy', status: 'success' }, stages: [] }])
      }
      const pagesProj = path.match(/\/pages\/projects\/([^/]+)$/)
      if (pagesProj) {
        const name = decodeURIComponent(pagesProj[1]!)
        if (method === 'PATCH') {
          const body = JSON.parse(String(init?.body ?? '{}')) as {
            deployment_configs?: { production?: Record<string, unknown> }
          }
          pagesConfigs.set(name, body.deployment_configs?.production ?? {})
          return ok({ id: name, name, subdomain: `${name}.pages.dev`, production_branch: 'main' })
        }
        if (method === 'GET') {
          return ok({
            id: name,
            name,
            subdomain: `${name}.pages.dev`,
            production_branch: 'main',
            deployment_configs: { production: pagesConfigs.get(name) ?? {} },
          })
        }
      }

      return new Response(`unhandled ${method} ${path}`, { status: 404 })
    })

    return { kv, pagesConfigs, uploadedWorkers, deletedWorkers, fetchMock }
  }

  it('默认关闭不创建 DO → 显式开启绕过同版本跳过并只绑定在数据面 → 显式关闭解绑并清理伴生 Worker', async () => {
    const mock = createMockCfApi()
    vi.stubGlobal('fetch', mock.fetchMock)

    const baseOpts = {
      token: 'tok-test',
      accountId: 'acc-1',
      kvNamespaceId: 'kv-1',
      controlProject: 'ctrl-p',
      dataProject: 'data-p',
      panelPath: '/p-test',
      panelPassword: 'pw',
      uuid: '11111111-2222-3333-4444-555555555555',
      trojanPassword: 'tp',
      wsPath: '/ws-test',
      enableTrojan: true,
      enableXhttp: true,
      localBuild: 'src11112222',
      kernelVersion: '0.82.0',
      bundles: { control: VALID_CTRL_BUNDLE, data: VALID_DATA_BUNDLE },
      wait: { timeoutMs: 2000, intervalMs: 1 },
      log: () => {},
    }

    // 1) 首次部署（未传 enableXhttpDo）→ 不创建任何 DO Worker，不绑定 XHTTP_HUB
    const r1 = await deployPagesSplit({ ...baseOpts, mode: 'fresh' })
    expect(r1.success).not.toBe(false)
    expect(r1.xhttpDo).toBe(false)
    expect(mock.uploadedWorkers.size).toBe(0)
    expect(mock.pagesConfigs.get('data-p')?.durable_object_namespaces).toBeUndefined()
    expect(mock.pagesConfigs.get('ctrl-p')?.durable_object_namespaces).toBeUndefined()

    // 2) 同版本更新 + 开启 enableXhttpDo: true → 必须绕过同版本跳过、创建伴生 Worker、且仅绑定在数据面
    const r2 = await deployPagesSplit({ ...baseOpts, mode: 'auto', enableXhttpDo: true })
    expect(r2.success).not.toBe(false)
    expect(r2.xhttpDo).toBe(true)
    expect(r2.xhttpDoWorker).toBeTruthy()
    const hubWorker = r2.xhttpDoWorker!
    expect(mock.uploadedWorkers.has(hubWorker)).toBe(true)
    expect(mock.pagesConfigs.get('data-p')?.durable_object_namespaces).toEqual({
      [XHTTP_DO_BINDING]: { namespace_id: `do-ns-${hubWorker}` },
    })
    // 控制面绝不绑定 DO
    expect(mock.pagesConfigs.get('ctrl-p')?.durable_object_namespaces).toBeUndefined()

    const m2 = JSON.parse(mock.kv.get(MANIFEST_KEY)!) as DeployManifest
    expect(m2.xhttpDo).toBe(true)
    expect(m2.xhttpDoWorker).toBe(hubWorker)

    // 3) 再次同版本更新且未传 enableXhttpDo → 沿用已开启状态并命中同版本跳过
    const r3 = await deployPagesSplit({ ...baseOpts, mode: 'auto' })
    expect(r3.xhttpDo).toBe(true)
    expect(r3.xhttpDoWorker).toBe(hubWorker)

    // 4) 同版本更新 + 关闭 enableXhttpDo: false → 移除数据面绑定、删除伴生 Worker
    const r4 = await deployPagesSplit({ ...baseOpts, mode: 'auto', enableXhttpDo: false })
    expect(r4.success).not.toBe(false)
    expect(r4.xhttpDo).toBe(false)
    expect(r4.xhttpDoWorker).toBeUndefined()
    expect(mock.pagesConfigs.get('data-p')?.durable_object_namespaces).toEqual({
      [XHTTP_DO_BINDING]: null,
    })
    expect(mock.deletedWorkers).toContain(hubWorker)
  })
})
