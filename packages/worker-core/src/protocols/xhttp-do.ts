/**
 * Tier 2 可选 Workers Durable Object 会话锚点（EdgeSessionHub）。
 *
 * 定位（见 docs/xhttp-optimization-plan.md §4.2）：
 *   - stream-one 永不经过 DO（零开销、1 次请求直通）；
 *   - 仅当数据面部署在 Workers 且 wrangler 显式绑定 `XHTTP_HUB` 指向 `EdgeSessionHub` 时，
 *     packet-up / stream-up 按 `sessionId` 路由到唯一 DO 实例，彻底消除跨 Isolate 失配；
 *   - 类名保持中性（不含协议词），满足 8000119 静态脱敏要求；
 *   - 纯易失内存运行，绝不调用 state.storage / SQLite 写入，避免任何存储账单。
 */
import type { Env } from '../types'
import { getCompiledDataPlane } from '../routes/shared'
import { neutralPage } from '../ui/neutral'
import { handleXhttp, parseXhttpRoute } from './xhttp'

export class EdgeSessionHub {
  constructor(
    private readonly state: { waitUntil?(promise: Promise<unknown>): void } | undefined,
    private readonly env: Env
  ) {}

  async fetch(request: Request): Promise<Response> {
    try {
      const ctx =
        typeof this.state?.waitUntil === 'function'
          ? { waitUntil: (promise: Promise<unknown>) => this.state!.waitUntil!(promise) }
          : undefined
      const runtime = await getCompiledDataPlane(this.env, ctx)
      const url = new URL(request.url)
      const route = parseXhttpRoute(url.pathname, runtime.xhttpBase)
      if (!route || !runtime.config.enableXhttp) return neutralPage(200)
      return (
        (await handleXhttp(request, runtime.config, runtime.proxies, ctx, route)) ??
        neutralPage(200)
      )
    } catch {
      return neutralPage(500)
    }
  }
}
