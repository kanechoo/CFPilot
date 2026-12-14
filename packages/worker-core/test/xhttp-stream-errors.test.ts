import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { DialResult } from '../src/outbound/dial'
import { ByteStream } from '../src/protocols/stream'
import { config, downstream, firstPacket, responseReader, upload } from './xhttp-streaming-fixtures'

const dialMock = vi.hoisted(() => vi.fn<(...args: readonly unknown[]) => Promise<DialResult>>())
vi.mock('../src/outbound/dial', () => ({ dial: dialMock }))
const { handleXhttp, clearXhttpSessions } = await import('../src/protocols/xhttp')
beforeEach(() => { clearXhttpSessions(); dialMock.mockReset() })
afterEach(() => { clearXhttpSessions(); vi.useRealTimers() })

it('ByteStream payload cancellation forwards the owned reader promise', async () => {
  let completed = false
  let finish: (() => void) | undefined
  const source = new ReadableStream<Uint8Array>({
    cancel: () => new Promise<void>((resolve) => { finish = () => { completed = true; resolve() } }),
  })
  const released = new ByteStream(source).release()
  let settled = false
  const cancellation = released.cancel('cancelled').then(() => { settled = true })
  await Promise.resolve()
  await Promise.resolve()
  expect(settled).toBe(false)
  expect(completed).toBe(false)
  if (!finish) throw new Error('Source cancellation was not called')
  finish()
  await cancellation
  expect(completed).toBe(true)
})

describe('streaming errors and budgets', () => {
  it.each(['/xhttp', '/xhttp/deferred-stream'])('response cancellation awaits owned upload cleanup at %s', async (path) => {
    const target = downstream()
    dialMock.mockResolvedValue(target.result)
    const upstream = upload(path)
    let finishSource: (() => void) | undefined
    upstream.cancelled.mockImplementation(() => new Promise<void>((resolve) => { finishSource = resolve }))
    const response = await handleXhttp(upstream.request, config, [])
    let resolved = false
    const cancellation = response?.body?.cancel('cancelled').then(() => { resolved = true })
    try {
      await vi.waitFor(() => expect(upstream.cancelled).toHaveBeenCalledOnce())
      await Promise.resolve()
      await Promise.resolve()
      expect(resolved).toBe(false)
    } finally {
      finishSource?.()
      await cancellation
    }
    expect(resolved).toBe(true)
  })

  it('untrusted GETs cannot consume the admission slots for an authenticated stream upload', async () => {
    for (let index = 0; index < 20; index++) {
      await handleXhttp(new Request(`https://worker.test/xhttp/untrusted-${index}`), config, [])
    }
    const upstream = upload('/xhttp/authenticated-stream')
    const response = await handleXhttp(upstream.request, config, [])
    expect(response?.status).toBe(200)
    await response?.body?.cancel('finished')
  })

  it('packet-up established socket cancellation remains idempotent', async () => {
    const target = downstream()
    dialMock.mockResolvedValue(target.result)
    await handleXhttp(new Request('https://worker.test/xhttp/packet-cancel/0', {
      method: 'POST', body: Buffer.from(firstPacket()),
    }), config, [])
    const reader = responseReader(await handleXhttp(new Request('https://worker.test/xhttp/packet-cancel'), config, []))
    await reader.read()
    await vi.waitFor(() => expect(target.writes.flat()).toEqual([7]))
    await reader.cancel('finished')
    expect(target.close).toHaveBeenCalledOnce()
  })

  it('upload write failure errors the response and cancels the remaining upload', async () => {
    const target = downstream()
    const failure = new Error('write reset')
    const result = { ...target.result, writable: new WritableStream<Uint8Array>({ write() { throw failure } }) }
    dialMock.mockResolvedValue(result)
    const upstream = upload('/xhttp')
    const response = await handleXhttp(upstream.request, config, [])
    const reader = responseReader(response)
    expect((await reader.read()).value).toEqual(new Uint8Array([0, 0]))
    await expect(reader.read()).rejects.toThrow('write reset')
    await vi.waitFor(() => expect(upstream.cancelled).toHaveBeenCalledOnce())
    expect(target.close).toHaveBeenCalledOnce()
  })

  it('download error cancels the upload and closes the socket', async () => {
    const target = downstream()
    dialMock.mockResolvedValue(target.result)
    const upstream = upload('/xhttp')
    const reader = responseReader(await handleXhttp(upstream.request, config, []))
    await reader.read()
    await vi.waitFor(() => expect(target.writes.flat()).toEqual([7]))
    target.controller.error(new Error('downstream reset'))
    await expect(reader.read()).rejects.toThrow('downstream reset')
    await vi.waitFor(() => expect(upstream.cancelled).toHaveBeenCalledOnce())
    expect(target.close).toHaveBeenCalledOnce()
  })

  it('an abort during an incomplete header cancels immediately without dialing', async () => {
    const abort = new AbortController()
    const upstream = upload('/xhttp', firstPacket().subarray(0, 8), abort.signal)
    const pending = handleXhttp(upstream.request, config, [])
    abort.abort('header cancelled')
    expect(await pending).toBeNull()
    expect(upstream.cancelled).toHaveBeenCalledOnce()
    expect(dialMock).not.toHaveBeenCalled()
  })

  it('stream-up stops pulling after its bounded pending queue fills', async () => {
    vi.useFakeTimers()
    let pulled = 0
    let cancelled = false
    const body = new ReadableStream<Uint8Array>({
      pull(controller) { controller.enqueue(pulled++ === 0 ? firstPacket() : new Uint8Array([8])) },
      cancel() { cancelled = true },
    }, { highWaterMark: 0 })
    const options = { method: 'POST', body, duplex: 'half' }
    const response = await handleXhttp(new Request('https://worker.test/xhttp/bounded-upload', options), config, [])
    expect(response?.status).toBe(200)
    await vi.advanceTimersByTimeAsync(10)
    expect(pulled).toBeLessThanOrEqual(32)
    const pausedAt = pulled
    await vi.advanceTimersByTimeAsync(10)
    expect(pulled).toBe(pausedAt)
    await response?.body?.cancel('test finished')
    await vi.advanceTimersByTimeAsync(10)
    expect(cancelled).toBe(true)
    expect(dialMock).not.toHaveBeenCalled()
  })

  it('stream-up without a GET expires and cancels its upload', async () => {
    vi.useFakeTimers()
    const upstream = upload('/xhttp/unassociated')
    const reader = responseReader(await handleXhttp(upstream.request, config, []))
    await vi.advanceTimersByTimeAsync(30_010)
    expect(upstream.cancelled).toHaveBeenCalledOnce()
    while (!(await reader.read()).done) { /* Discard upload response heartbeat. */ }
    expect(dialMock).not.toHaveBeenCalled()
  })

  it('stream-one traffic cutoff cancels both readers', async () => {
    const target = downstream()
    dialMock.mockResolvedValue(target.result)
    const upstream = upload('/xhttp')
    const reader = responseReader(await handleXhttp(upstream.request, { ...config, dataBudgetMB: 1 / (1024 * 1024) }, []))
    await reader.read()
    await vi.waitFor(() => expect(target.writes.flat()).toEqual([7]))
    target.controller.enqueue(new Uint8Array([9]))
    expect((await reader.read()).done).toBe(true)
    await vi.waitFor(() => expect(upstream.cancelled).toHaveBeenCalledOnce())
    expect(target.close).toHaveBeenCalledOnce()
  })
})
