import { vi } from 'vitest'
import { DEFAULT_CONFIG } from '../src/config'
import { uuidToBytes } from '../src/protocols/vless'
import type { DialResult } from '../src/outbound/dial'

export const config = { ...DEFAULT_CONFIG, uuid: '11111111-2222-3333-4444-555555555555', dataBudgetMB: 0 }

export function firstPacket(payload: readonly number[] = [7]): Uint8Array {
  const uuid = uuidToBytes(config.uuid)
  if (!uuid) throw new Error('Invalid fixture UUID')
  const hostname = new TextEncoder().encode('example.com')
  return new Uint8Array([0, ...uuid, 0, 1, 1, 187, 2, hostname.length, ...hostname, ...payload])
}

export function upload(path: string, initial = firstPacket(), signal?: AbortSignal) {
  const state: { controller?: ReadableStreamDefaultController<Uint8Array> } = {}
  const cancelled = vi.fn()
  const body = new ReadableStream<Uint8Array>({
    start(controller) { state.controller = controller; controller.enqueue(initial) },
    cancel: cancelled,
  })
  const controller = state.controller
  if (!controller) throw new Error('Missing fixture controller')
  const options = { method: 'POST', body, duplex: 'half', ...(signal ? { signal } : {}) }
  return { request: new Request(`https://worker.test${path}`, options), controller, cancelled }
}

export function downstream() {
  const state: { controller?: ReadableStreamDefaultController<Uint8Array> } = {}
  const cancelled = vi.fn()
  const readable = new ReadableStream<Uint8Array>({
    start(controller) { state.controller = controller },
    cancel: cancelled,
  })
  const controller = state.controller
  if (!controller) throw new Error('Missing downstream controller')
  const writes: number[][] = []
  const close = vi.fn()
  const result: DialResult = {
    readable,
    writable: new WritableStream<Uint8Array>({ write(chunk) { writes.push([...chunk]) } }),
    via: 'direct', endpoint: 'example.com:443', close,
  }
  return { result, controller, writes, close, cancelled }
}

export function responseReader(response: Response | null): ReadableStreamDefaultReader<Uint8Array> {
  if (!response?.body) throw new Error('Expected streaming response')
  return response.body.getReader()
}
