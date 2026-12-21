type UploadHooks = {
  readonly hasCapacity: () => boolean
  readonly connected: () => boolean
  readonly enqueue: (chunk: Uint8Array) => boolean
  readonly ended: () => void
  readonly close: (reason: unknown) => void
  readonly report: (error: unknown) => void
}

const ASSOCIATE_MS = 30_000
/**
 * 对齐 Xray `scStreamUpServerSecs: "20-80"` 与 `xPaddingBytes: "100-1000"`：
 * 既压在 Cloudflare 100s 下行空闲掐断阈值以内，又消除固定周期/固定包长指纹，
 * 且通过静态 1000B 缓冲区 `.subarray()` 实现零堆分配。
 */
const HEARTBEAT_MIN_MS = 20_000
const HEARTBEAT_MAX_MS = 80_000
const HEARTBEAT_MIN_BYTES = 100
const HEARTBEAT_MAX_BYTES = 1000
const STREAM_UP_HEARTBEAT_POOL = new Uint8Array(HEARTBEAT_MAX_BYTES).fill(0x58)

function nextHeartbeatDelayMs(): number {
  return HEARTBEAT_MIN_MS + Math.floor(Math.random() * (HEARTBEAT_MAX_MS - HEARTBEAT_MIN_MS + 1))
}

function nextHeartbeatChunk(): Uint8Array {
  const len = HEARTBEAT_MIN_BYTES + Math.floor(Math.random() * (HEARTBEAT_MAX_BYTES - HEARTBEAT_MIN_BYTES + 1))
  return STREAM_UP_HEARTBEAT_POOL.subarray(0, len)
}

/** Reads in the POST context; only bounded byte chunks pass to the GET context. */
export class XhttpStreamUpload {
  readonly response: Response
  done = false
  private stopped = false
  private responseCancelled = false
  private readonly completion: Promise<void>
  private stopRead: (() => void) | undefined
  private wake: (() => void) | undefined

  constructor(payload: ReadableStream<Uint8Array>, request: Request, private readonly hooks: UploadHooks) {
    const reader = payload.getReader()
    void reader.closed.catch(() => undefined)
    let responseController: ReadableStreamDefaultController<Uint8Array> | undefined
    let heartbeat: ReturnType<typeof setTimeout> | undefined
    const body = new ReadableStream<Uint8Array>({
      start: (controller) => {
        responseController = controller
        const sendHeartbeat = (): void => {
          if (this.stopped) return
          if ((controller.desiredSize ?? 0) > 0) controller.enqueue(nextHeartbeatChunk())
          heartbeat = setTimeout(sendHeartbeat, nextHeartbeatDelayMs())
        }
        heartbeat = setTimeout(sendHeartbeat, nextHeartbeatDelayMs())
      },
      cancel: (reason) => {
        this.responseCancelled = true
        this.hooks.close(reason)
        this.stop()
        return this.completion
      },
    })
    this.response = new Response(body, { status: 200, headers: {
      'Content-Type': 'application/octet-stream',
      'Cache-Control': 'no-store',
      'X-Accel-Buffering': 'no',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST',
    } })
    const abort = (): void => { this.hooks.close(request.signal.reason); this.stop() }
    request.signal.addEventListener('abort', abort, { once: true })
    const association = setTimeout(() => {
      if (!this.hooks.connected()) { this.hooks.close('stream upload association timeout'); this.stop() }
    }, ASSOCIATE_MS)

    const run = async (): Promise<void> => {
      try {
        if (request.signal.aborted) abort()
        while (!this.stopped) {
          while (!this.stopped && !this.hooks.hasCapacity()) {
            await new Promise<void>((resolve) => { this.wake = resolve })
          }
          if (this.stopped) break
          const chunk = await this.readOrStop(reader)
          if (this.stopped || chunk.done) break
          if (chunk.value.byteLength && !this.hooks.enqueue(chunk.value)) {
            this.hooks.close('stream upload buffer limit')
            this.stop()
          }
        }
      } catch (error) {
        if (!this.stopped) { this.hooks.report(error); this.hooks.close(error); this.stop() }
      } finally {
        this.done = true
        clearTimeout(heartbeat)
        clearTimeout(association)
        request.signal.removeEventListener('abort', abort)
        if (this.stopped) {
          try { await reader.cancel('stream upload closed') } catch (error) { this.hooks.report(error) }
        }
        reader.releaseLock()
        if (!this.responseCancelled) responseController?.close()
        this.hooks.ended()
      }
    }
    this.completion = run().catch((error: unknown) => { this.hooks.report(error); this.hooks.close(error) })
  }

  notify(): void {
    this.wake?.()
    this.wake = undefined
  }

  private readOrStop(reader: ReadableStreamDefaultReader<Uint8Array>): Promise<ReadableStreamReadResult<Uint8Array>> {
    return new Promise((resolve, reject) => {
      const stop = (): void => resolve({ done: true, value: undefined })
      this.stopRead = stop
      void reader.read().then((result) => {
        if (this.stopRead === stop) this.stopRead = undefined
        resolve(result)
      }, (error: unknown) => {
        if (this.stopRead === stop) this.stopRead = undefined
        reject(error)
      })
    })
  }

  stop(): void {
    if (this.stopped) return
    this.stopped = true
    this.stopRead?.()
    this.stopRead = undefined
    this.notify()
  }
}
