/**
 * XHTTP stream-one 两阶段零 JS pipeTo 移交 + 非移交路径瘦身 + 冷启动优化回归测试。
 *
 * 对应 docs/steep-voice-7217-cpu-limit-forensics.md 全部三项落地计划：
 *  - 方案一（P0）：Phase 1 首字节自愈确认 → Phase 2 双向原生 C++ IdentityTransformStream + pipeTo() 移交
 *  - 方案二（P1）：createDownlinkQueuingStrategy 零 JS size() 回调 + UDP/53 DoH 精简路径
 *  - 方案三（P1）：冷启动惰性表（guard / route / relay-guard / coloToCountry）行为等价验证
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { DialResult } from '../src/outbound/dial'
import { createDownlinkQueuingStrategy } from '../src/protocols/xhttp-tunnel'
import { coloToCountry } from '../src/outbound/relay'
import { isCloudflareIpv4, isPublicDnsIpv4 } from '../src/outbound/route'
import { blockedTarget } from '../src/outbound/guard'
import { prefersDirectOutbound } from '../src/protocols/relay-guard'
import { config, downstream, firstPacket, responseReader, upload } from './xhttp-streaming-fixtures'

const dialMock = vi.hoisted(() => vi.fn<(...args: readonly unknown[]) => Promise<DialResult>>())
vi.mock('../src/outbound/dial', () => ({ dial: dialMock }))
const { handleXhttp, clearXhttpSessions } = await import('../src/protocols/xhttp')

beforeEach(() => {
  clearXhttpSessions()
  dialMock.mockReset()
})

afterEach(() => {
  clearXhttpSessions()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('方案一：XHTTP stream-one Phase 1 → Phase 2 双向原生 pipeTo 移交', () => {
  it('首字节确认前不移交，首字节确认后双向均移交原生 pipeTo 且多块严格保序', async () => {
    const upstream = upload('/xhttp/')
    const target = downstream()
    dialMock.mockResolvedValue(target.result)

    const dlPipeSpy = vi.spyOn(target.result.readable, 'pipeTo')
    const ulPipeSpy = vi.spyOn(upstream.request.body!, 'pipeTo')

    const reader = responseReader(await handleXhttp(upstream.request, config, []))
    // 读取 VLESS 响应头 [0, 0]
    expect((await reader.read()).value).toEqual(new Uint8Array([0, 0]))
    await vi.waitFor(() => expect(target.writes.flat()).toEqual([7]))

    // 首字节到达前不得触发原生 pipeTo（仍在 Phase 1 自愈保护窗口内）
    expect(dlPipeSpy).not.toHaveBeenCalled()
    expect(ulPipeSpy).not.toHaveBeenCalled()

    // 下行首字节 [100] 到达 → Phase 1 完成 → 立即移交下行至原生 pipeTo
    target.controller.enqueue(new Uint8Array([100]))
    expect((await reader.read()).value).toEqual(new Uint8Array([100]))
    await vi.waitFor(() => expect(dlPipeSpy).toHaveBeenCalledTimes(1))
    expect(dlPipeSpy.mock.calls[0]?.[1]).toMatchObject({ preventAbort: true })

    // 紧接着发送 1 个上行块 [11] → 写完后立即释放锁并移交上行至原生 pipeTo(preventClose: true)
    upstream.controller.enqueue(new Uint8Array([11]))
    await vi.waitFor(() => expect(ulPipeSpy).toHaveBeenCalledTimes(1))
    expect(ulPipeSpy.mock.calls[0]?.[1]).toMatchObject({ preventClose: true })

    // Phase 2 连续传输 20 个上行块与 20 个下行块，均由原生 pipeTo 完整保序转发
    for (let i = 1; i <= 20; i++) {
      upstream.controller.enqueue(new Uint8Array([20 + i]))
      target.controller.enqueue(new Uint8Array([100 + i]))
    }
    const receivedDown: number[] = []
    while (receivedDown.length < 20) {
      const { value, done } = await reader.read()
      expect(done).toBe(false)
      receivedDown.push(...value!)
    }
    expect(receivedDown).toEqual(Array.from({ length: 20 }, (_, idx) => 101 + idx))

    await vi.waitFor(() => {
      const flat = target.writes.flat()
      expect(flat).toEqual([7, 11, ...Array.from({ length: 20 }, (_, idx) => 21 + idx)])
    })

    await reader.cancel('done')
    await vi.waitFor(() => expect(upstream.cancelled).toHaveBeenCalledOnce())
    expect(target.close).toHaveBeenCalledOnce()
  })

  it('在 workerd 存在 globalThis.IdentityTransformStream 时优先使用原生 C++ 通道', async () => {
    let identityConstructed = 0
    class MockIdentityTransformStream extends TransformStream<Uint8Array, Uint8Array> {
      constructor() {
        super()
        identityConstructed += 1
      }
    }
    vi.stubGlobal('IdentityTransformStream', MockIdentityTransformStream)

    const upstream = upload('/xhttp/')
    const target = downstream()
    dialMock.mockResolvedValue(target.result)

    const reader = responseReader(await handleXhttp(upstream.request, config, []))
    expect(identityConstructed).toBe(1)
    expect((await reader.read()).value).toEqual(new Uint8Array([0, 0]))
    target.controller.enqueue(new Uint8Array([42]))
    expect((await reader.read()).value).toEqual(new Uint8Array([42]))
    await reader.cancel('done')
    await vi.waitFor(() => expect(target.close).toHaveBeenCalledOnce())
  })

  it('Phase 2 已移交后：request.signal.abort() 返回干净 EOF（done: true），取消上行并只关闭一次 socket', async () => {
    const abort = new AbortController()
    const upstream = upload('/xhttp/', firstPacket(), abort.signal)
    const target = downstream()
    dialMock.mockResolvedValue(target.result)
    const dlPipeSpy = vi.spyOn(target.result.readable, 'pipeTo')
    const ulPipeSpy = vi.spyOn(upstream.request.body!, 'pipeTo')

    const reader = responseReader(await handleXhttp(upstream.request, config, []))
    expect((await reader.read()).value).toEqual(new Uint8Array([0, 0]))
    target.controller.enqueue(new Uint8Array([1]))
    expect((await reader.read()).value).toEqual(new Uint8Array([1]))
    await vi.waitFor(() => expect(dlPipeSpy).toHaveBeenCalledTimes(1))

    upstream.controller.enqueue(new Uint8Array([2]))
    await vi.waitFor(() => expect(ulPipeSpy).toHaveBeenCalledTimes(1))

    // 在双方向均进入 Phase 2 原生 pipeTo 后触发客户端断连
    abort.abort('client disconnected')
    expect((await reader.read()).done).toBe(true)
    await vi.waitFor(() => expect(upstream.cancelled).toHaveBeenCalledOnce())
    expect(target.close).toHaveBeenCalledOnce()
  })

  it('Phase 2 已移交后：上行自然 EOF（preventClose: true）保留剩余下行流直达目标关闭', async () => {
    const upstream = upload('/xhttp/')
    const target = downstream()
    dialMock.mockResolvedValue(target.result)
    const dlPipeSpy = vi.spyOn(target.result.readable, 'pipeTo')
    const ulPipeSpy = vi.spyOn(upstream.request.body!, 'pipeTo')

    const reader = responseReader(await handleXhttp(upstream.request, config, []))
    await reader.read() // [0, 0]
    target.controller.enqueue(new Uint8Array([1]))
    expect((await reader.read()).value).toEqual(new Uint8Array([1]))
    await vi.waitFor(() => expect(dlPipeSpy).toHaveBeenCalledTimes(1))

    upstream.controller.enqueue(new Uint8Array([2]))
    await vi.waitFor(() => expect(ulPipeSpy).toHaveBeenCalledTimes(1))

    // Phase 2 关闭上行 → 不能关闭 socket，也不能中断下行
    upstream.controller.close()
    await Promise.resolve()
    target.controller.enqueue(new Uint8Array([3, 4]))
    expect((await reader.read()).value).toEqual(new Uint8Array([3, 4]))
    expect(target.close).not.toHaveBeenCalled()

    // 目标随后关闭 → 干净 EOF 且关闭 socket 一次
    target.controller.close()
    expect((await reader.read()).done).toBe(true)
    await vi.waitFor(() => expect(target.close).toHaveBeenCalledOnce())
  })

  it('Phase 2 已移交后：下行 socket 异常向响应 reader 传播错误、取消上行并关闭 socket 一次', async () => {
    const upstream = upload('/xhttp/')
    const target = downstream()
    dialMock.mockResolvedValue(target.result)
    const dlPipeSpy = vi.spyOn(target.result.readable, 'pipeTo')
    const ulPipeSpy = vi.spyOn(upstream.request.body!, 'pipeTo')

    const reader = responseReader(await handleXhttp(upstream.request, config, []))
    await reader.read() // [0, 0]
    target.controller.enqueue(new Uint8Array([1]))
    expect((await reader.read()).value).toEqual(new Uint8Array([1]))
    await vi.waitFor(() => expect(dlPipeSpy).toHaveBeenCalledTimes(1))

    upstream.controller.enqueue(new Uint8Array([2]))
    await vi.waitFor(() => expect(ulPipeSpy).toHaveBeenCalledTimes(1))

    target.controller.error(new Error('phase2 downstream reset'))
    await expect(reader.read()).rejects.toThrow('phase2 downstream reset')
    await vi.waitFor(() => expect(upstream.cancelled).toHaveBeenCalledOnce())
    expect(target.close).toHaveBeenCalledOnce()
  })

  it('Phase 2 已移交后：上行写入异常向响应 reader 传播错误、取消上行并关闭 socket 一次', async () => {
    let writeCount = 0
    const target = downstream()
    const failingWritable = new WritableStream<Uint8Array>({
      write(chunk) {
        writeCount += 1
        // 第 1 块(leftover) + 第 2 块(触发 Phase 2 移交) 成功，第 3 块（Phase 2 原生 pipeTo 内）报错
        if (writeCount >= 3) throw new Error('phase2 write reset')
        target.writes.push([...chunk])
      },
    })
    dialMock.mockResolvedValue({ ...target.result, writable: failingWritable })

    const upstream = upload('/xhttp/')
    const ulPipeSpy = vi.spyOn(upstream.request.body!, 'pipeTo')

    const reader = responseReader(await handleXhttp(upstream.request, config, []))
    await reader.read() // [0, 0]
    target.controller.enqueue(new Uint8Array([1]))
    expect((await reader.read()).value).toEqual(new Uint8Array([1]))

    upstream.controller.enqueue(new Uint8Array([2]))
    await vi.waitFor(() => expect(ulPipeSpy).toHaveBeenCalledTimes(1))

    // 触发 Phase 2 上行写入报错
    upstream.controller.enqueue(new Uint8Array([3]))
    await expect(reader.read()).rejects.toThrow('phase2 write reset')
    await vi.waitFor(() => expect(upstream.cancelled).toHaveBeenCalledOnce())
    expect(target.close).toHaveBeenCalledOnce()
  })

  it('Phase 1 零下行秒级 EOF 仍先触发反代自愈重拨，重拨收到首字节后再移交原生 pipeTo', async () => {
    const firstSock = downstream()
    const secondSock = downstream()
    dialMock
      .mockResolvedValueOnce({ ...firstSock.result, via: 'direct', endpoint: 'example.com:443' })
      .mockResolvedValueOnce({ ...secondSock.result, via: 'direct', endpoint: '198.51.100.2:443', isRelay: true })

    const secondDlPipeSpy = vi.spyOn(secondSock.result.readable, 'pipeTo')
    const upstream = upload('/xhttp/')
    const reader = responseReader(
      await handleXhttp(
        upstream.request,
        { ...config, useBuiltinRelay: false, relayPool: '198.51.100.2:443' },
        []
      )
    )
    expect((await reader.read()).value).toEqual(new Uint8Array([0, 0]))
    await vi.waitFor(() => expect(firstSock.writes.flat()).toEqual([7]))

    // 首个连接零下行直接 EOF → 触发 Phase 1 自愈重拨并重放 [7]
    firstSock.controller.close()
    await vi.waitFor(() => expect(secondSock.writes.flat()).toEqual([7]))
    expect(firstSock.close).toHaveBeenCalledOnce()

    // 新连接回传首字节 [55] → 随后移交原生 pipeTo 并继续接收 [56]
    secondSock.controller.enqueue(new Uint8Array([55]))
    expect((await reader.read()).value).toEqual(new Uint8Array([55]))
    await vi.waitFor(() => expect(secondDlPipeSpy).toHaveBeenCalledTimes(1))

    secondSock.controller.enqueue(new Uint8Array([56]))
    expect((await reader.read()).value).toEqual(new Uint8Array([56]))

    await reader.cancel('done')
    await vi.waitFor(() => expect(secondSock.close).toHaveBeenCalledOnce())
  })
})

describe('方案二与方案三：零 JS size() 策略与冷启动惰性表等价性', () => {
  it('createDownlinkQueuingStrategy 采用原生 count(HWM=1) 策略且不含每块 JS size() 回调', () => {
    const strategy = createDownlinkQueuingStrategy()
    expect(strategy.highWaterMark).toBe(1)
    expect(strategy.size).toBeUndefined()
  })

  it('冷启动惰性初始化后 coloToCountry / route / guard / relay-guard 判定完全等价', () => {
    expect(coloToCountry('HKG')).toBe('HK')
    expect(coloToCountry('sin')).toBe('SG')
    expect(coloToCountry('JP')).toBe('JP')
    expect(coloToCountry('UNKNOWN')).toBe('US')

    expect(isCloudflareIpv4('104.16.0.1')).toBe(true)
    expect(isCloudflareIpv4('1.1.1.1')).toBe(true)
    expect(isCloudflareIpv4('8.8.8.8')).toBe(false)
    expect(isPublicDnsIpv4('223.5.5.5')).toBe(true)
    expect(isPublicDnsIpv4('8.8.8.8')).toBe(false)

    expect(blockedTarget('127.0.0.1')?.kind).toBe('loopback')
    expect(blockedTarget('169.254.169.254')?.kind).toBe('link-local')
    expect(blockedTarget('203.0.113.9')).toBeNull()

    expect(prefersDirectOutbound('www.youtube.com')).toBe(true)
    expect(prefersDirectOutbound('rr3---sn-xx.googlevideo.com')).toBe(true)
    expect(prefersDirectOutbound('example.com')).toBe(false)
  })
})
