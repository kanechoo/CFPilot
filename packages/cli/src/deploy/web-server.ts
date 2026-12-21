/**
 * CFPilot 本地全新部署 Web 服务（仅监听 127.0.0.1）。
 *
 * 路由：
 *   GET  /              返回赛博朋克风格单页部署控制台 HTML
 *   GET  /api/defaults  返回全新随机初始化配置与内置内核版本指纹
 *   POST /api/probe     校验 Cloudflare API Token，返回账号列表、Zone 列表与权限摘要
 *   POST /api/deploy    校验并执行全新部署，通过 NDJSON 实时流式推送部署日志与最终结果
 *
 * 安全约束：
 *   - 仅绑定 127.0.0.1，不暴露到局域网/公网；
 *   - 校验 Host / Origin 仅允许 127.0.0.1 / localhost，防止跨站请求或 DNS 重绑定攻击；
 *   - CF Token 仅存在于内存请求上下文中，绝不落盘、绝不打印到日志。
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import { spawn } from 'node:child_process'
import type { AddressInfo } from 'node:net'
import { CloudflareClient } from './cf-api'
import { checkTokenPermissions, type TokenCheckResult } from './token-check'
import { extractBuildVersion, loadBuiltinBundle } from './kernel-remote'
import { createDefaultFreshConfig, type FreshDeployRequest } from './fresh-config'
import { runFreshDeploy, type DeployEvent, type FreshDeployOptions } from './fresh-deploy'
import { DEPLOY_WEB_UI_HTML } from './web-ui.generated'
import { VERSION } from '../shared/version'

export interface DeployWebServerOptions {
  /** 指定监听端口；0 表示随机空闲端口；未指定时优先尝试 18787，冲突自动退回随机空闲端口 */
  port?: number
  /** 测试可注入自定义部署执行器 */
  deployRunner?: (req: FreshDeployRequest, opts: FreshDeployOptions) => Promise<unknown>
  /** 测试可注入自定义内核构建指纹 */
  localBuild?: string
}

export interface DeployWebServerHandle {
  server: Server
  port: number
  url: string
  close: () => Promise<void>
}

const DEFAULT_PORT = 18787
const MAX_BODY_BYTES = 512 * 1024

function isLoopbackHost(raw: string | undefined): boolean {
  if (!raw) return false
  const host = raw.trim().toLowerCase().replace(/:\d+$/, '')
  return host === '127.0.0.1' || host === 'localhost' || host === '[::1]'
}

function isAllowedOrigin(origin: string | undefined): boolean {
  if (!origin) return true
  try {
    const u = new URL(origin)
    return (u.protocol === 'http:' || u.protocol === 'https:') && isLoopbackHost(u.hostname)
  } catch {
    return false
  }
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = []
  let total = 0
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    total += buf.length
    if (total > MAX_BODY_BYTES) {
      throw new Error('请求体超过 512 KB 上限')
    }
    chunks.push(buf)
  }
  const text = Buffer.concat(chunks).toString('utf8').trim()
  if (!text) return {}
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    throw new Error('请求体不是合法 JSON')
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('请求体顶层必须是 JSON 对象')
  }
  return parsed as Record<string, unknown>
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body)
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  })
  res.end(payload)
}

async function readLocalKernelBuild(override?: string): Promise<string> {
  if (override !== undefined) return override
  try {
    const control = await loadBuiltinBundle('control.js')
    return extractBuildVersion(control)
  } catch {
    return ''
  }
}

function listenOnPort(server: Server, port: number): Promise<number> {
  return new Promise((resolve, reject) => {
    const onErr = (err: NodeJS.ErrnoException): void => {
      server.off('listening', onListening)
      reject(err)
    }
    const onListening = (): void => {
      server.off('error', onErr)
      const addr = server.address() as AddressInfo | null
      resolve(addr?.port ?? port)
    }
    server.once('error', onErr)
    server.once('listening', onListening)
    server.listen(port, '127.0.0.1')
  })
}

/** 启动本地全新部署 Web 服务 */
export async function startDeployWebServer(
  options: DeployWebServerOptions = {}
): Promise<DeployWebServerHandle> {
  const runDeploy = options.deployRunner ?? runFreshDeploy
  let deploying = false

  const server = createServer(async (req, res) => {
    // Host / Origin 校验，防御 DNS 重绑定与跨站请求访问本地 API
    if (!isLoopbackHost(req.headers.host) || !isAllowedOrigin(req.headers.origin)) {
      sendJson(res, 403, { ok: false, error: '拒绝非本机来源请求（仅允许 127.0.0.1 / localhost）' })
      return
    }

    const method = (req.method ?? 'GET').toUpperCase()
    const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname

    if (method === 'GET' && (path === '/' || path === '/index.html')) {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Frame-Options': 'DENY',
      })
      res.end(DEPLOY_WEB_UI_HTML)
      return
    }

    if (method === 'GET' && path === '/api/defaults') {
      const build = await readLocalKernelBuild(options.localBuild)
      sendJson(res, 200, {
        ok: true,
        version: VERSION,
        build,
        config: createDefaultFreshConfig(),
      })
      return
    }

    if (method === 'POST' && path === '/api/probe') {
      try {
        const body = await readJsonBody(req)
        const cfToken = String(body.cfToken ?? '').trim()
        if (!cfToken) {
          sendJson(res, 400, { ok: false, error: '缺少 Cloudflare API Token' })
          return
        }
        const client = new CloudflareClient({ token: cfToken })
        const accounts = await client.listAccounts()
        if (accounts.length === 0) {
          sendJson(res, 400, { ok: false, error: '该 Token 没有可访问的 Cloudflare 账号' })
          return
        }
        let zones: Array<{ id: string; name: string }> = []
        try {
          const list = await client.listZones()
          zones = list.map((z) => ({ id: z.id, name: z.name }))
        } catch {
          zones = []
        }

        let tokenCheck: Omit<TokenCheckResult, 'accounts'> | null = null
        try {
          const expectWorkers = String(body.dataPlaneMode ?? '').toLowerCase() === 'workers'
          const check = await checkTokenPermissions({
            token: cfToken,
            accountId: accounts[0]!.id,
            expectCustomDomain: zones.length > 0,
            expectWorkers,
          })
          tokenCheck = {
            ok: check.ok,
            accountId: check.accountId,
            accountName: check.accountName,
            zoneName: check.zoneName,
            missing: check.missing,
            rows: check.rows,
          }
        } catch {
          /* 权限汇总失败不阻断账号/Zone 返回 */
        }

        sendJson(res, 200, {
          ok: true,
          accounts,
          zones,
          tokenCheck,
        })
      } catch (err) {
        sendJson(res, 400, {
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        })
      }
      return
    }

    if (method === 'POST' && path === '/api/deploy') {
      if (deploying) {
        sendJson(res, 409, { ok: false, error: '已有一次部署任务正在执行中，请等待当前任务完成' })
        return
      }
      let body: Record<string, unknown>
      try {
        body = await readJsonBody(req)
      } catch (err) {
        sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : String(err) })
        return
      }

      deploying = true
      res.writeHead(200, {
        'Content-Type': 'application/x-ndjson; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
      })

      const writeEvent = (ev: DeployEvent): void => {
        if (!res.writableEnded) {
          res.write(`${JSON.stringify(ev)}\n`)
        }
      }

      try {
        await runDeploy(body as unknown as FreshDeployRequest, {
          onEvent: writeEvent,
        })
      } catch (err) {
        writeEvent({
          type: 'error',
          message: err instanceof Error ? err.message : String(err),
        })
      } finally {
        deploying = false
        if (!res.writableEnded) res.end()
      }
      return
    }

    sendJson(res, 404, { ok: false, error: `未知路径：${method} ${path}` })
  })

  let actualPort: number
  if (options.port !== undefined) {
    actualPort = await listenOnPort(server, options.port)
  } else {
    try {
      actualPort = await listenOnPort(server, DEFAULT_PORT)
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'EADDRINUSE') {
        actualPort = await listenOnPort(server, 0)
      } else {
        throw err
      }
    }
  }

  return {
    server,
    port: actualPort,
    url: `http://127.0.0.1:${actualPort}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()))
      }),
  }
}

/** 尽力在系统默认浏览器中打开 URL（无桌面环境时静默忽略） */
export function openBrowserUrl(url: string): void {
  try {
    let cmd: string
    let args: string[]
    if (process.platform === 'darwin') {
      cmd = 'open'
      args = [url]
    } else if (process.platform === 'win32') {
      cmd = 'cmd'
      args = ['/c', 'start', '', url]
    } else {
      cmd = 'xdg-open'
      args = [url]
    }
    const child = spawn(cmd, args, { stdio: 'ignore', detached: true })
    child.on('error', () => {
      /* 无图形界面 / 缺少 xdg-open 时不报错，用户可手动复制 URL */
    })
    child.unref()
  } catch {
    /* 忽略 */
  }
}
