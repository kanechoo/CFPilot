/**
 * XHTTP stream-one：单请求 H2/H3 全双工（Cloudflare 边缘最优一等公民模式）。
 *
 * 相比旧版实现的核心升级：
 *   - 接入统一 XhttpOutboundTunnel：具备首包留存、静默/早 EOF/TLS Fatal Alert 自动切反代、UDP/53 DoH；
 *   - 下行采用 ByteLengthQueuingStrategy(128 KiB)：BDP 对齐的原生 H2/H3 字节级背压；
 *   - 响应头使用静态 X-Padding 切片池与无缓冲标记；
 *   - 接入 ctx?.waitUntil 确保异常断连时的异步清理与 Socket 释放不被截断。
 */
import type { UserConfig } from '../types'
import { TrafficMeter } from '../budget'
import type { ProxyEndpoint } from '../outbound/dial'
import { readXhttpHeader } from './xhttp-header'
import { recordXhttpDiagnostics, XHTTP_COUNTERS } from './xhttp-diagnostics'
import {
  buildDownlinkHeaders,
  buildVlessResponseHeader,
  createDownlinkQueuingStrategy,
  XhttpOutboundTunnel,
} from './xhttp-tunnel'
import type { GlobalMemoryLedger } from './xhttp-window'

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void
}

/** Independent upload/download with one owner for cancellation and socket lifetime. */
export async function handleStreamOne(
  request: Request,
  config: UserConfig,
  proxies: readonly ProxyEndpoint[],
  retainLedger: GlobalMemoryLedger,
  ctx?: ExecutionContextLike
): Promise<Response | null> {
  const parsed = await readXhttpHeader(request, config)
  if (!parsed) return null

  XHTTP_COUNTERS.streamOneCount += 1

  const target = `${parsed.header.hostname}:${parsed.header.port}`
  const traffic = new TrafficMeter((config.dataBudgetMB || 0) * 1024 * 1024)
  const uploadReader = parsed.payload.getReader()

  let output: ReadableStreamDefaultController<Uint8Array> | undefined
  let closed = false
  let uploadStarted = false
  let uploadFinished = false
  let cleanup = Promise.resolve()

  const report = (kind: string, error: unknown): void => {
    const message = error instanceof Error ? error.message : String(error)
    recordXhttpDiagnostics(
      target,
      { kind, message: message.slice(0, 200), candidate: tunnel.endpoint },
      `XHTTP ${kind}：${message.slice(0, 120)}`
    )
  }

  const finish = (reason: unknown, mode: 'eof' | 'error' | 'cancel'): Promise<void> => {
    if (closed) return cleanup
    closed = true
    request.signal.removeEventListener('abort', abort)
    const tasks: Promise<unknown>[] = []
    if (!uploadFinished) {
      tasks.push(
        uploadReader.cancel(reason).then(() => {
          if (!uploadStarted) uploadReader.releaseLock()
        })
      )
    }
    tasks.push(tunnel.close(reason))
    cleanup = Promise.allSettled(tasks).then((results) => {
      for (const r of results) {
        if (r.status === 'rejected') report('stream-cleanup', r.reason)
      }
    })
    ctx?.waitUntil(cleanup)
    if (mode === 'eof') {
      try {
        output?.close()
      } catch {
        /* 已关闭 */
      }
    } else if (mode === 'error') {
      try {
        output?.error(reason)
      } catch {
        /* 已关闭 */
      }
    }
    return cleanup
  }

  const tunnel = new XhttpOutboundTunnel({
    mode: 'stream-one',
    header: parsed.header,
    config,
    proxies,
    traffic,
    retainLedger,
    onFatal: (reason, mode) => {
      void finish(reason, mode)
    },
  })

  const abort = (): void => {
    void finish(request.signal.reason, 'eof')
  }

  const pumpUpload = async (): Promise<void> => {
    uploadStarted = true
    let phase = 'read'
    try {
      while (!closed) {
        phase = 'read'
        const chunk = await uploadReader.read()
        if (closed || chunk.done) break
        if (!chunk.value || chunk.value.byteLength === 0) continue
        phase = 'write'
        const ok = await tunnel.writeUplink(chunk.value)
        if (!ok) break
      }
    } catch (error) {
      if (!closed) {
        report(`relay-${phase}`, error)
        void finish(error, 'error')
      }
    } finally {
      uploadFinished = true
      try {
        uploadReader.releaseLock()
      } catch {
        /* 已释放 */
      }
    }
  }

  request.signal.addEventListener('abort', abort, { once: true })
  if (request.signal.aborted) {
    void finish(request.signal.reason, 'cancel')
    return null
  }

  const started = tunnel.start().then((ok) => {
    if (closed) return false
    if (!ok) {
      void finish('dial failed', 'eof')
      return false
    }
    void pumpUpload().catch((error: unknown) => report('upload-pump', error))
    return true
  })

  const response = new ReadableStream<Uint8Array>(
    {
      start(controller) {
        output = controller
        controller.enqueue(buildVlessResponseHeader())
      },
      async pull(controller) {
        const ok = await started
        if (closed || !ok) return
        try {
          const step = await tunnel.readDownlink()
          if (closed) return
          if (step.kind === 'eof') {
            void finish(step.reason, 'eof')
            return
          }
          controller.enqueue(step.value)
        } catch (error) {
          if (!closed) {
            report('relay-downstream', error)
            void finish(error, 'error')
          }
        }
      },
      cancel(reason) {
        return finish(reason, 'cancel')
      },
    },
    createDownlinkQueuingStrategy()
  )

  return new Response(response, { status: 200, headers: buildDownlinkHeaders() })
}
