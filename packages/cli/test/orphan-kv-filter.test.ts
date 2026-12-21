/**
 * 残留 KV 过滤回归测试：
 *
 * 在 Cloudflare 控制台删除 Pages 项目或 Worker 脚本时，平台不会自动删除绑定的 KV 命名空间。
 * 旧实现里 listCfPilotNamespaces 只查 KV 中的 CFP_DEPLOY_MANIFEST，不核对线上项目是否仍存在，
 * 导致已删除实例的残留 KV 被当成在线实例，触发「该账号下有多个 CFPilot 实例，请用 --kv 指定」。
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { CloudflareClient } from '../src/deploy/cf-api'
import {
  listCfPilotNamespaces,
  MANIFEST_KEY,
  type DeployManifest,
} from '../src/deploy/pages-deploy'
import { listKvInstances } from '../src/deploy/command'

function makeManifest(overrides: Partial<DeployManifest>): DeployManifest {
  return {
    v: 1,
    kvNamespaceId: 'kv-live',
    controlProject: 'ctrl-live',
    dataProject: 'data-live',
    controlSubdomain: 'ctrl-live.pages.dev',
    dataSubdomain: 'data-live.pages.dev',
    dataPlaneMode: 'pages',
    build: 'src75c3e1f3',
    kernelVersion: '0.82.0',
    at: '2026-12-20T10:00:00.000Z',
    credentials: {
      panelPath: '/',
      panelPassword: 'secret',
      uuid: '11111111-2222-3333-4444-555555555555',
      trojanPassword: 'tp',
      wsPath: '/ws',
    },
    ...overrides,
  }
}

function jsonOk(result: unknown): Response {
  return new Response(JSON.stringify({ success: true, result, errors: [] }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  })
}

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  process.exitCode = undefined
})

describe('listCfPilotNamespaces 过滤已删除项目的残留 KV', () => {
  it('1 个在线 Pages 实例 + 5 个已删除残留 KV → 默认只返回 1 个在线实例', async () => {
    const manifests: Record<string, DeployManifest> = {
      'kv-live': makeManifest({ kvNamespaceId: 'kv-live', controlProject: 'ctrl-live', dataProject: 'data-live' }),
      'kv-dead-1': makeManifest({ kvNamespaceId: 'kv-dead-1', controlProject: 'ctrl-d1', dataProject: 'data-d1' }),
      'kv-dead-2': makeManifest({ kvNamespaceId: 'kv-dead-2', controlProject: 'ctrl-d2', dataProject: 'data-d2' }),
      'kv-dead-3': makeManifest({ kvNamespaceId: 'kv-dead-3', controlProject: 'ctrl-d3', dataProject: 'data-d3' }),
      'kv-dead-4': makeManifest({ kvNamespaceId: 'kv-dead-4', controlProject: 'ctrl-d4', dataProject: 'data-d4' }),
      'kv-dead-5': makeManifest({ kvNamespaceId: 'kv-dead-5', controlProject: 'ctrl-d5', dataProject: 'data-d5' }),
    }

    const client = {
      listKvNamespaces: vi.fn(async () =>
        Object.keys(manifests).map((id) => ({ id, title: `cfpilot-${id}` }))
      ),
      getKvValue: vi.fn(async (_acc: string, nsId: string, key: string) =>
        key === MANIFEST_KEY && manifests[nsId] ? JSON.stringify(manifests[nsId]) : null
      ),
      listPagesProjects: vi.fn(async () => [
        { id: '1', name: 'ctrl-live', subdomain: 'ctrl-live.pages.dev', production_branch: 'main' },
        { id: '2', name: 'data-live', subdomain: 'data-live.pages.dev', production_branch: 'main' },
      ]),
      listScripts: vi.fn(async () => []),
    } as unknown as CloudflareClient

    const active = await listCfPilotNamespaces(client, 'acc-1')
    expect(active.map((i) => i.id)).toEqual(['kv-live'])
    expect(active[0]?.orphaned).toBe(false)
    // 全是 pages 模式时不额外调用 listScripts（避免 Pages-only Token 触发无谓 403）
    expect(client.listScripts).not.toHaveBeenCalled()

    const all = await listCfPilotNamespaces(client, 'acc-1', { includeOrphaned: true })
    expect(all).toHaveLength(6)
    expect(all.filter((i) => i.orphaned).map((i) => i.id)).toEqual([
      'kv-dead-1',
      'kv-dead-2',
      'kv-dead-3',
      'kv-dead-4',
      'kv-dead-5',
    ])
  })

  it('Workers 数据面模式：控制面 Pages 与数据面 Worker 都已删除才判残留，留其一则保留为在线', async () => {
    const manifests: Record<string, DeployManifest> = {
      'kv-w-dead': makeManifest({
        kvNamespaceId: 'kv-w-dead',
        controlProject: 'ctrl-w-dead',
        dataProject: 'worker-dead',
        dataPlaneMode: 'workers',
      }),
      'kv-w-pending': makeManifest({
        kvNamespaceId: 'kv-w-pending',
        controlProject: 'ctrl-not-yet-created',
        dataProject: 'worker-alive',
        dataPlaneMode: 'workers',
        phase: 'domain-pending',
      }),
      'kv-p-partial': makeManifest({
        kvNamespaceId: 'kv-p-partial',
        controlProject: 'ctrl-only-alive',
        dataProject: 'data-deleted',
        dataPlaneMode: 'pages',
      }),
    }

    const client = {
      listKvNamespaces: vi.fn(async () =>
        Object.keys(manifests).map((id) => ({ id, title: id }))
      ),
      getKvValue: vi.fn(async (_acc: string, nsId: string, key: string) =>
        key === MANIFEST_KEY && manifests[nsId] ? JSON.stringify(manifests[nsId]) : null
      ),
      listPagesProjects: vi.fn(async () => [
        { id: '1', name: 'ctrl-only-alive', subdomain: 'ctrl-only-alive.pages.dev', production_branch: 'main' },
      ]),
      listScripts: vi.fn(async () => ['worker-alive']),
    } as unknown as CloudflareClient

    const active = await listCfPilotNamespaces(client, 'acc-1')
    expect(active.map((i) => i.id).sort()).toEqual(['kv-p-partial', 'kv-w-pending'])
  })

  it('接口报错或无权读取项目列表时保守保留，绝不误把在线实例过滤为残留', async () => {
    const manifests: Record<string, DeployManifest> = {
      'kv-w-1': makeManifest({
        kvNamespaceId: 'kv-w-1',
        controlProject: 'ctrl-missing',
        dataProject: 'worker-unknown',
        dataPlaneMode: 'workers',
      }),
    }

    const client = {
      listKvNamespaces: vi.fn(async () => [{ id: 'kv-w-1', title: 'kv-w-1' }]),
      getKvValue: vi.fn(async () => JSON.stringify(manifests['kv-w-1'])),
      listPagesProjects: vi.fn(async () => []),
      // 模拟 Pages-only Token 没有 Workers Scripts 权限返回 403
      listScripts: vi.fn(async () => {
        throw new Error('HTTP 403 Forbidden')
      }),
    } as unknown as CloudflareClient

    const active = await listCfPilotNamespaces(client, 'acc-1')
    expect(active.map((i) => i.id)).toEqual(['kv-w-1'])
    expect(active[0]?.orphaned).toBe(false)
  })

  it('Pages 项目超过每页 10 个时自动翻页，第 2 页的在线实例不会被误判为残留', async () => {
    const page1 = Array.from({ length: 10 }, (_, i) => ({
      id: `p-${i}`,
      name: `other-proj-${i}`,
      subdomain: `other-proj-${i}.pages.dev`,
      production_branch: 'main',
    }))
    const page2 = [
      { id: 'p-10', name: 'ctrl-page2', subdomain: 'ctrl-page2.pages.dev', production_branch: 'main' },
      { id: 'p-11', name: 'data-page2', subdomain: 'data-page2.pages.dev', production_branch: 'main' },
    ]

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: string | URL) => {
        const u = new URL(String(input))
        if (u.pathname.endsWith('/pages/projects')) {
          const page = Number(u.searchParams.get('page') ?? '1')
          return jsonOk(page === 1 ? page1 : page === 2 ? page2 : [])
        }
        if (u.pathname.endsWith('/storage/kv/namespaces')) {
          return jsonOk([
            { id: 'kv-p2', title: 'cfpilot-p2' },
            { id: 'kv-dead', title: 'cfpilot-dead' },
          ])
        }
        if (u.pathname.includes('/kv-p2/values/')) {
          return new Response(
            JSON.stringify(
              makeManifest({ kvNamespaceId: 'kv-p2', controlProject: 'ctrl-page2', dataProject: 'data-page2' })
            ),
            { status: 200 }
          )
        }
        if (u.pathname.includes('/kv-dead/values/')) {
          return new Response(
            JSON.stringify(
              makeManifest({ kvNamespaceId: 'kv-dead', controlProject: 'ctrl-gone', dataProject: 'data-gone' })
            ),
            { status: 200 }
          )
        }
        return new Response('not found', { status: 404 })
      })
    )

    const client = new CloudflareClient({ token: 'tok-test' })
    const active = await listCfPilotNamespaces(client, 'acc-1')
    expect(active.map((i) => i.id)).toEqual(['kv-p2'])
  })

  it('listKvInstances 区分在线实例与已删除项目残留 KV，并给出清理提示', async () => {
    const out: string[] = []
    vi.spyOn(process.stdout, 'write').mockImplementation(((chunk: string | Uint8Array) => {
      out.push(String(chunk))
      return true
    }) as typeof process.stdout.write)

    const manifests: Record<string, DeployManifest> = {
      'kv-live': makeManifest({ kvNamespaceId: 'kv-live', controlProject: 'ctrl-live', dataProject: 'data-live' }),
      'kv-dead': makeManifest({ kvNamespaceId: 'kv-dead', controlProject: 'ctrl-dead', dataProject: 'data-dead' }),
    }
    const client = {
      listKvNamespaces: vi.fn(async () => [
        { id: 'kv-live', title: 'cfpilot-live' },
        { id: 'kv-dead', title: 'cfpilot-dead' },
        { id: 'kv-other', title: 'unrelated-kv' },
      ]),
      getKvValue: vi.fn(async (_acc: string, nsId: string, key: string) =>
        key === MANIFEST_KEY && manifests[nsId] ? JSON.stringify(manifests[nsId]) : null
      ),
      listPagesProjects: vi.fn(async () => [
        { id: '1', name: 'ctrl-live', subdomain: 'ctrl-live.pages.dev', production_branch: 'main' },
        { id: '2', name: 'data-live', subdomain: 'data-live.pages.dev', production_branch: 'main' },
      ]),
      listPagesDomainRecords: vi.fn(async () => []),
    } as unknown as CloudflareClient

    await listKvInstances(client, 'acc-1')
    const text = out.join('')
    expect(text).toContain('● kv-live')
    expect(text).toContain('◌ kv-dead')
    expect(text).toContain('残留 KV')
    expect(text).toContain('○ kv-other')
    expect(text).toContain('共 1 个在线 CFPilot 实例（另有 1 个已删除项目的残留 KV')
  })
})
