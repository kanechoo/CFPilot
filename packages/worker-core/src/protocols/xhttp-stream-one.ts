/**
 * XHTTP stream-one：单请求 H2/H3 全双工（Cloudflare 边缘最优一等公民模式）。
 *
 * 两阶段流式转发架构（详见 docs/steep-voice-7217-cpu-limit-forensics.md 方案一/二）：
 *   - Phase 1（首字节确认前）：经 XhttpOutboundTunnel 完整保留首包留存、静默/早 EOF/TLS Fatal Alert
 *     自愈重拨与首包流量预算拦截；VLESS `[0, 0]` 响应头写入高水位为 0 的 TransformStream，
 *     天然保留「下游消费前不对目标 TCP 投机预读」门控；
 *   - Phase 2（首字节确认后，dlBytes > 0）：释放 JS reader/writer 锁，将双方向移交至 workerd 原生 C++
 *     `IdentityTransformStream` + `pipeTo()`（`kj::AsyncInputStream::pumpTo`），稳态大数据吞吐
 *     完全绕过 V8 JS 事件循环（每块 ~0 µs 计费 CPU），根治 Free 10 ms CPU 墙与级联重试风暴；
 *   - UDP/53 DoH 路径：零 JS `size()` 回调 + 仅首次 `await started`，避免每包冗余微任务与 FFI 穿越。
 */
import type { UserConfig } from '../types'
import { TrafficMeter } from '../budget'
import type { ProxyEndpoint } from '../outbound/dial'
import { readXhttpHeaderRaw } from './xhttp-header'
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

/** 优先使用 workerd 原生 C++ IdentityTransformStream（零 JS 转换器，支持 kj::AsyncInputStream::pumpTo 直通） */
function createNativePassthrough(): TransformStream<Uint8Array, Uint8Array> {
  const Ctor = (
    globalThis as { IdentityTransformStream?: new () => TransformStream<Uint8Array, Uint8Array> }
  ).IdentityTransformStream
  return typeof Ctor === 'function' ? new Ctor() : new TransformStream<Uint8Array, Uint8Array>()
}

/** Independent upload/download with one owner for cancellation and socket lifetime. */
export async function handleStreamOne(
  request: Request,
  config: UserConfig,
  proxies: readonly ProxyEndpoint[],
  retainLedger: GlobalMemoryLedger,
  ctx?: ExecutionContextLike
): Promise<Response | null> {
  const parsed = await readXhttpHeaderRaw(request, config)
  if (!parsed) return null

  XHTTP_COUNTERS.streamOneCount += 1

  const target = `${parsed.header.hostname}:${parsed.header.port}`
  const traffic = TrafficMeter.forDataBudget(config.dataBudgetMB || 0)
  // 直接持有底层 request.body reader，消除 wrapRemainder 双层 JS ReadableStream 搬运
  const uploadReader = parsed.reader
  let leftover: Uint8Array | null = parsed.leftover.byteLength > 0 ? parsed.leftover : null

  let closed = false
  let uploadStarted = false
  let uploadFinished = false
  let releasingUploadReader = false
  let cleanup = Promise.resolve()

  const report = (kind: string, error: unknown): void => {
    const message = error instanceof Error ? error.message : String(error)
    recordXhttpDiagnostics(
      target,
      { kind, message: message.slice(0, 200), candidate: tunnel.endpoint },
      `XHTTP ${kind}：${message.slice(0, 120)}`
    )
  }

  let onFatalFinish: (reason: unknown, mode: 'eof' | 'error' | 'cancel') => Promise<void> = () => Promise.resolve()

  // 客户端在拨号（connect）尚未完成、pumpUpload 尚未启动期间提前断开 H2 流时，
  // workerd 会直接 reject uploadReader.closed（Error: Network connection lost.）；
  // 在此处挂载回调既可消除未捕获 Promise 拒绝，又能立刻中止无意义的在途拨号与清理。
  void uploadReader.closed.catch((reason: unknown) => {
    if (!closed && !uploadFinished && !releasingUploadReader) {
      void onFatalFinish(reason, 'cancel')
    }
  })

  const tunnel = new XhttpOutboundTunnel({
    mode: 'stream-one',
    header: parsed.header,
    config,
    proxies,
    traffic,
    retainLedger,
    onFatal: (reason, mode) => {
      void onFatalFinish(reason, mode)
    },
  })

  // ── 路径 A：UDP/53 → DoH（方案二：无 JS size() 回调 + 仅首包 await started）──
  if (tunnel.isUdpDns) {
    let output: ReadableStreamDefaultController<Uint8Array> | undefined

    const finish = (reason: unknown, mode: 'eof' | 'error' | 'cancel'): Promise<void> => {
      if (closed) return cleanup
      closed = true
      request.signal.removeEventListener('abort', abort)
      const tasks: Promise<unknown>[] = []
      if (!uploadFinished) {
        tasks.push(
          uploadReader.cancel(reason).then(() => {
            if (!uploadStarted) {
              try {
                uploadReader.releaseLock()
              } catch {
                /* 已释放 */
              }
            }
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
    onFatalFinish = finish

    const abort = (): void => {
      void finish(request.signal.reason, 'eof')
    }

    const pumpUploadUdp = async (): Promise<void> => {
      uploadStarted = true
      let phase = 'read'
      try {
        if (leftover && !closed) {
          const first = leftover
          leftover = null
          phase = 'write'
          const ok = await tunnel.writeUplink(first)
          if (!ok) return
        }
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

    let startedOk = false
    const started = tunnel.start().then((ok) => {
      if (closed) return false
      if (!ok) {
        void finish('dial failed', 'eof')
        return false
      }
      startedOk = true
      void pumpUploadUdp().catch((error: unknown) => report('upload-pump', error))
      return true
    })

    const response = new ReadableStream<Uint8Array>(
      {
        start(controller) {
          output = controller
          controller.enqueue(buildVlessResponseHeader())
        },
        async pull(controller) {
          if (!startedOk) {
            const ok = await started
            if (closed || !ok) return
          }
          if (closed) return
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

  // ── 路径 B：TCP 全双工两阶段引擎（Phase 1 自愈 → Phase 2 原生 C++ pipeTo 零 JS 转发）──
  const downlinkTs = createNativePassthrough()
  let downlinkWriter: WritableStreamDefaultWriter<Uint8Array> | null = downlinkTs.writable.getWriter()
  const pipeAbort = new AbortController()
  let downlinkHandedOff = false
  let uplinkHandedOff = false
  let downlinkPipePromise: Promise<void> | null = null
  let uplinkPipePromise: Promise<void> | null = null

  const finish = (reason: unknown, mode: 'eof' | 'error' | 'cancel'): Promise<void> => {
    if (closed) return cleanup
    closed = true
    request.signal.removeEventListener('abort', abort)
    if (!pipeAbort.signal.aborted) {
      try {
        pipeAbort.abort(reason)
      } catch {
        /* ignore */
      }
    }

    const tasks: Promise<unknown>[] = []

    // 1. 停止上行：Phase 1 取消 uploadReader；Phase 2 等待被 pipeAbort 中断的 request.body.pipeTo 收尾
    if (!uploadFinished) {
      if (uplinkHandedOff) {
        if (uplinkPipePromise) tasks.push(uplinkPipePromise)
      } else {
        tasks.push(
          uploadReader.cancel(reason).then(() => {
            if (!uploadStarted) {
              releasingUploadReader = true
              try {
                uploadReader.releaseLock()
              } catch {
                /* 已释放 */
              }
            }
          })
        )
      }
    }

    // 2. 停止下行输出流：Phase 1 直接操作 downlinkWriter；Phase 2 等 pipeTo(preventAbort:true) 释放锁后再按 mode 收尾
    const writer = downlinkWriter
    downlinkWriter = null
    if (writer) {
      if (mode === 'eof') {
        tasks.push(writer.close().catch(() => undefined))
      } else if (mode === 'error') {
        tasks.push(writer.abort(reason).catch(() => undefined))
      } else {
        try {
          writer.releaseLock()
        } catch {
          /* 已释放 */
        }
      }
    } else if (downlinkHandedOff) {
      const dp = downlinkPipePromise ?? Promise.resolve()
      tasks.push(
        dp.then(() => {
          if (mode === 'eof') {
            return downlinkTs.writable.close().catch(() => undefined)
          }
          if (mode === 'error') {
            return downlinkTs.writable.abort(reason).catch(() => undefined)
          }
          return undefined
        })
      )
    }

    // 3. 立即幂等关闭底层 Socket（释放并发槽位；closeDialResult 会避开已锁定流并在 close() 可用时立即释放）
    tasks.push(tunnel.close(reason))

    cleanup = Promise.allSettled(tasks).then((results) => {
      for (const r of results) {
        if (r.status === 'rejected') report('stream-cleanup', r.reason)
      }
    })
    ctx?.waitUntil(cleanup)
    return cleanup
  }
  onFatalFinish = finish

  const abort = (): void => {
    void finish(request.signal.reason, 'eof')
  }

  request.signal.addEventListener('abort', abort, { once: true })
  if (request.signal.aborted) {
    void finish(request.signal.reason, 'cancel')
    return null
  }

  // Phase 1 下游取消（例如 reader.cancel()）会立即拒绝 downlinkWriter.closed，唤醒并触发清理
  void downlinkWriter.closed.catch((reason: unknown) => {
    if (!closed && !downlinkHandedOff) {
      void finish(reason, 'cancel')
    }
  })

  // 包装 readable.cancel，确保调用方 `await response.body.cancel()` 会等待 upload/socket 清理落定
  const readable = downlinkTs.readable
  try {
    const origCancel = readable.cancel.bind(readable)
    Object.defineProperty(readable, 'cancel', {
      configurable: true,
      writable: true,
      value: (reason?: unknown) =>
        Promise.allSettled([origCancel(reason), finish(reason, 'cancel')]).then(() => undefined),
    })
  } catch {
    /* 若运行时冻结 ReadableStream 属性，仍可通过 writer.closed / pipeTo 异常分支触发清理 */
  }

  /** 上行 Phase 1 → Phase 2 移交：首字节已确认且当前无在飞 uploadReader.read() 时，直接交给原生 pipeTo */
  const tryHandoffUplink = (): boolean => {
    if (closed || uplinkHandedOff || !request.body || !tunnel.canHandoffWritable()) return false
    const socketWritable = tunnel.handoffWritable()
    if (!socketWritable) return false
    releasingUploadReader = true
    try {
      uploadReader.releaseLock()
    } catch {
      releasingUploadReader = false
      return false
    }
    uplinkHandedOff = true
    uplinkPipePromise = request.body
      .pipeTo(socketWritable, { signal: pipeAbort.signal, preventClose: true })
      .then(
        () => {
          // 上行自然 EOF：preventClose: true 保持下行可读，不终止会话
          uploadFinished = true
        },
        (error: unknown) => {
          uploadFinished = true
          if (!closed && !pipeAbort.signal.aborted) {
            report('relay-write', error)
            void finish(error, 'error')
          }
        }
      )
    return true
  }

  const pumpUpload = async (): Promise<void> => {
    uploadStarted = true
    let phase = 'read'
    try {
      if (leftover && !closed) {
        const first = leftover
        leftover = null
        phase = 'write'
        const ok = await tunnel.writeUplink(first)
        if (!ok || closed) return
      }
      // 若写完首包时下行首字节已确认，立即移交上行至原生 pipeTo
      if (tryHandoffUplink()) return

      while (!closed) {
        phase = 'read'
        const chunk = await uploadReader.read()
        if (closed || chunk.done) break
        if (chunk.value && chunk.value.byteLength > 0) {
          phase = 'write'
          const ok = await tunnel.writeUplink(chunk.value)
          if (!ok || closed) break
        }
        // 首字节确认后的首个后续上行写完 → 立即释放锁并移交原生 pipeTo，后续上行零 JS 执行
        if (tryHandoffUplink()) return
      }
    } catch (error) {
      if (!closed) {
        report(`relay-${phase}`, error)
        void finish(error, 'error')
      }
    } finally {
      if (!uplinkHandedOff) {
        uploadFinished = true
        try {
          uploadReader.releaseLock()
        } catch {
          /* 已释放 */
        }
      }
    }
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

  const pumpDownlink = async (): Promise<void> => {
    try {
      // 1. 写入 VLESS 响应头 [0, 0]（readable HWM = 0：在下游消费前不会向目标 TCP 投机预读）
      if (!downlinkWriter || closed) return
      await downlinkWriter.write(buildVlessResponseHeader())
      if (closed) return

      // 2. 等待初始拨号完成
      const ok = await started
      if (closed || !ok) return

      // 3. Phase 1：经 XhttpOutboundTunnel 拉取首包（保留静默/早 EOF/TLS Fatal Alert 自愈重拨与首包预算）
      const first = await tunnel.readDownlink()
      if (closed) return
      if (first.kind === 'eof') {
        void finish(first.reason, 'eof')
        return
      }
      if (!downlinkWriter || closed) return
      await downlinkWriter.write(first.value)
      if (closed) return

      // 4. Phase 2：首字节已确认（dlBytes > 0，永不再重拨）→ 释放锁并移交原生 C++ pipeTo 零 JS 快路径
      const socketReadable = tunnel.handoffReadable()
      if (socketReadable && downlinkWriter && !closed) {
        downlinkHandedOff = true
        const w = downlinkWriter
        downlinkWriter = null
        try {
          w.releaseLock()
        } catch {
          /* 已释放 */
        }
        downlinkPipePromise = socketReadable
          .pipeTo(downlinkTs.writable, { signal: pipeAbort.signal, preventAbort: true })
          .then(
            () => {
              if (!closed) void finish('download EOF', 'eof')
            },
            (error: unknown) => {
              if (!closed && !pipeAbort.signal.aborted) {
                if (error instanceof Error) report('relay-downstream', error)
                void finish(error, 'error')
              }
            }
          )
        return
      }

      // 兜底循环（仅当 handoffReadable 不可用时触发）
      while (!closed) {
        const step = await tunnel.readDownlink()
        if (closed) return
        if (step.kind === 'eof') {
          void finish(step.reason, 'eof')
          return
        }
        if (!downlinkWriter || closed) return
        await downlinkWriter.write(step.value)
      }
    } catch (error) {
      if (!closed) {
        report('relay-downstream', error)
        void finish(error, 'error')
      }
    }
  }

  void pumpDownlink()

  return new Response(readable, { status: 200, headers: buildDownlinkHeaders() })
}
