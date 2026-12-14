type UploadHooks = {
  readonly hasCapacity: () => boolean
  readonly connected: () => boolean
  readonly enqueue: (chunk: Uint8Array) => boolean
  readonly ended: () => void
  readonly close: (reason: unknown) => void
  readonly report: (error: unknown) => void
}

const HEARTBEAT_MS = 30_000
const ASSOCIATE_MS = 30_000
/** 静态只读心跳帧：消除每 30 秒一次的堆分配与 GC 压力 */
const STREAM_UP_HEARTBEAT = new Uint8Array(64).fill(0x58)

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
    let responseController: ReadableStreamDefaultController<Uint8Array> | undefined
    let heartbeat: ReturnType<typeof setTimeout> | undefined
    const body = new ReadableStream<Uint8Array>({
      start: (controller) => {
        responseController = controller
        const sendHeartbeat = (): void => {
          if (this.stopped) return
          if ((controller.desiredSize ?? 0) > 0) controller.enqueue(STREAM_UP_HEARTBEAT)
          heartbeat = setTimeout(sendHeartbeat, HEARTBEAT_MS)
        }
        heartbeat = setTimeout(sendHeartbeat, HEARTBEAT_MS)
      },
      cancel: (reason) => {
        this.responseCancelled = true
        this.hooks.close(reason)
        this.stop()
        return this.completion
      },
    })
    this.response = new Response(body, { status: 200, headers: {
      'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no',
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
