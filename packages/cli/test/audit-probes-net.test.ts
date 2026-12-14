/**
 * 审计回归测试：TLS 探针失败码、错峰吞吐提前终止、unlock 分片/chunked 解析、
 * relay 超时销毁与非法八位组防护、compare 中位数精度、isPublicAddress IPv6 校验。
 *
 * 覆盖：C-14 (probeTlsHandshake), M-41, H-48, H-49, M-44, M-45。
 */
import { EventEmitter } from 'node:events'
import { Duplex } from 'node:stream'
import { beforeEach, describe, expect, it, vi } from 'vitest'

type TlsConnectCallback = () => void
const tlsConnectMock = vi.hoisted(() => vi.fn())
vi.mock('node:tls', () => ({ connect: tlsConnectMock }))

const { probeTlsHandshake, measureThroughput } = await import('../src/scan/true-probe')
const { probeUnlock } = await import('../src/scan/unlock')
const { connectTlsOverTunnel, isValidIpv4, openTunnel } = await import('../src/scan/relay')
const { median } = await import('../src/scan/compare')
const { isPublicAddress } = await import('../src/scan/net-env')

class FakeTlsSocket extends EventEmitter {
  destroyed = false
  readableEnded = false
  alpnProtocol: string | false = 'http/1.1'
  written: string[] = []
  private timeoutTimer: ReturnType<typeof setTimeout> | null = null

  write(data: string | Buffer): boolean {
    this.written.push(typeof data === 'string' ? data : data.toString('utf8'))
    return true
  }

  setTimeout(ms: number, cb?: () => void): this {
    if (this.timeoutTimer) clearTimeout(this.timeoutTimer)
    if (cb) {
      this.timeoutTimer = setTimeout(() => {
        if (!this.destroyed) cb()
      }, ms)
    }
    return this
  }

  destroy(): this {
    if (this.timeoutTimer) {
      clearTimeout(this.timeoutTimer)
      this.timeoutTimer = null
    }
    if (!this.destroyed) {
      this.destroyed = true
      queueMicrotask(() => this.emit('close'))
    }
    return this
  }

  endStream(): void {
    this.readableEnded = true
    this.emit('end')
  }
}

beforeEach(() => {
  tlsConnectMock.mockReset()
})

describe('C-14: probeTlsHandshake 失败必须返回 tlsMs: -1', () => {
  it('超时返回 tlsMs === -1 且带 error', async () => {
    tlsConnectMock.mockImplementation(() => new FakeTlsSocket())
    const res = await probeTlsHandshake('104.16.0.1', 443, 'example.com', 40)
    expect(res.tlsMs).toBe(-1)
    expect(res.error).toContain('超时')
  })

  it('socket 报错返回 tlsMs === -1', async () => {
    tlsConnectMock.mockImplementation(() => {
      const s = new FakeTlsSocket()
      queueMicrotask(() => s.emit('error', new Error('ECONNRESET')))
      return s
    })
    const res = await probeTlsHandshake('104.16.0.1', 443, 'example.com', 500)
    expect(res.tlsMs).toBe(-1)
    expect(res.error).toContain('ECONNRESET')
  })

  it('ALPN 不匹配返回 tlsMs === -1', async () => {
    tlsConnectMock.mockImplementation((_opts: unknown, cb: TlsConnectCallback) => {
      const s = new FakeTlsSocket()
      s.alpnProtocol = 'h2'
      queueMicrotask(() => cb())
      return s
    })
    const res = await probeTlsHandshake('104.16.0.1', 443, 'example.com', 500, 'http/1.1')
    expect(res.tlsMs).toBe(-1)
    expect(res.error).toBe('ALPN=h2')
  })

  it('握手成功返回非负 tlsMs 且无 error', async () => {
    tlsConnectMock.mockImplementation((_opts: unknown, cb: TlsConnectCallback) => {
      const s = new FakeTlsSocket()
      s.alpnProtocol = 'http/1.1'
      queueMicrotask(() => cb())
      return s
    })
    const res = await probeTlsHandshake('104.16.0.1', 443, 'example.com', 500, 'http/1.1')
    expect(res.tlsMs).toBeGreaterThanOrEqual(0)
    expect(res.error).toBeUndefined()
  })
})

describe('M-41: measureThroughput 首条错峰连接提前断开不中止其余连接', () => {
  it('连接 #0 在 10ms 内断开后，连接 #1 与 #2 仍在 60ms/120ms 建立并完成测速', async () => {
    let callIdx = 0
    tlsConnectMock.mockImplementation((_opts: unknown, cb: TlsConnectCallback) => {
      const idx = callIdx++
      const s = new FakeTlsSocket()
      if (idx === 0) {
        // 第 1 条连接在 60ms 错峰窗口前直接失败关闭
        setTimeout(() => {
          s.emit('error', new Error('ECONNRESET'))
          s.destroy()
        }, 10)
      } else {
        setTimeout(() => {
          cb()
          const payload = Buffer.alloc(32 * 1024, 0x61)
          const head = Buffer.from('HTTP/1.1 200 OK\r\nContent-Length: 32768\r\n\r\n')
          s.emit('data', Buffer.concat([head, payload]))
          s.endStream()
          s.destroy()
        }, 10)
      }
      return s
    })

    const res = await measureThroughput({
      ip: '104.16.0.1',
      port: 443,
      sniHost: 'speed.example.com',
      path: '/__down',
      connections: 3,
      durationMs: 400,
      warmupMs: 50,
      windowMs: 50,
      timeoutMs: 2000,
      minBytes: 32 * 1024,
    })

    expect(callIdx).toBe(3)
    expect(res.ok).toBe(true)
    expect(res.connections).toBe(2)
    expect(res.bytes).toBe(64 * 1024)
  })
})

describe('H-49: probeUnlock 完整缓冲跨分片与 chunked HTTP 响应后再 JSON.parse', () => {
  it('响应头与 JSON 正文跨多个 TCP/TLS 分片时正常解析', async () => {
    const json = JSON.stringify({
      colo: 'SIN',
      region: 'SG',
      targets: [{ id: 'openai', verdict: 'ok', status: 200, ms: 50 }],
    })
    const head = `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(json)}\r\n\r\n`
    tlsConnectMock.mockImplementation((_opts: unknown, cb: TlsConnectCallback) => {
      const s = new FakeTlsSocket()
      queueMicrotask(() => {
        cb()
        // 分片 1：仅响应头（带 \r\n\r\n，旧实现会直接 JSON.parse('') 失败）
        s.emit('data', Buffer.from(head))
        setTimeout(() => s.emit('data', Buffer.from(json.slice(0, 20))), 10)
        setTimeout(() => {
          s.emit('data', Buffer.from(json.slice(20)))
          s.endStream()
        }, 20)
      })
      return s
    })

    const res = await probeUnlock({ ip: '104.16.0.1', port: 443, host: 'data.example.com', token: 'tok', timeoutMs: 1000 })
    expect(res.ok).toBe(true)
    expect(res.colo).toBe('SIN')
    expect(res.targets).toHaveLength(1)
    expect(res.targets[0]!.id).toBe('openai')
  })

  it('支持 Transfer-Encoding: chunked 分块响应', async () => {
    const part1 = '{"colo":"NRT","region":"JP",'
    const part2 = '"targets":[{"id":"youtube","verdict":"ok","status":200,"ms":30}]}'
    const chunked =
      'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n' +
      `${Buffer.byteLength(part1).toString(16)}\r\n${part1}\r\n` +
      `${Buffer.byteLength(part2).toString(16)}\r\n${part2}\r\n` +
      '0\r\n\r\n'
    tlsConnectMock.mockImplementation((_opts: unknown, cb: TlsConnectCallback) => {
      const s = new FakeTlsSocket()
      queueMicrotask(() => {
        cb()
        // 故意从任意字节切开分片
        s.emit('data', Buffer.from(chunked.slice(0, 52)))
        setTimeout(() => s.emit('data', Buffer.from(chunked.slice(52, 95))), 10)
        setTimeout(() => s.emit('data', Buffer.from(chunked.slice(95))), 20)
      })
      return s
    })

    const res = await probeUnlock({ ip: '104.16.0.1', port: 443, host: 'data.example.com', token: 'tok', timeoutMs: 1000 })
    expect(res.ok).toBe(true)
    expect(res.colo).toBe('NRT')
    expect(res.targets[0]?.id).toBe('youtube')
  })

  it('无 Content-Length 的 Connection: close 响应读至 EOF 再解析', async () => {
    const json = JSON.stringify({ colo: 'LAX', region: 'US', targets: [] })
    tlsConnectMock.mockImplementation((_opts: unknown, cb: TlsConnectCallback) => {
      const s = new FakeTlsSocket()
      queueMicrotask(() => {
        cb()
        s.emit('data', Buffer.from('HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n' + json.slice(0, 10)))
        setTimeout(() => {
          s.emit('data', Buffer.from(json.slice(10)))
          s.endStream()
        }, 15)
      })
      return s
    })

    const res = await probeUnlock({ ip: '104.16.0.1', port: 443, host: 'data.example.com', token: 'tok', timeoutMs: 1000 })
    expect(res.ok).toBe(true)
    expect(res.colo).toBe('LAX')
  })
})

describe('H-48: relay.ts TLS 超时/销毁与非法八位组防护', () => {
  it('isValidIpv4 拒绝超界八位组（如 999.1.1.1）', () => {
    expect(isValidIpv4('104.16.0.1')).toBe(true)
    expect(isValidIpv4('0.0.0.0')).toBe(true)
    expect(isValidIpv4('255.255.255.255')).toBe(true)
    expect(isValidIpv4('999.1.1.1')).toBe(false)
    expect(isValidIpv4('1.2.3.256')).toBe(false)
    expect(isValidIpv4('2606:4700::1')).toBe(false)
  })

  it('openTunnel 对非法 IPv4 返回 rejected Promise，不在 open 回调里同步抛异常', async () => {
    await expect(
      openTunnel('wss://example.com/ws', '11111111-2222-3333-4444-555555555555', '999.1.1.1', 443, 500)
    ).rejects.toThrow(/不是合法的 IPv4/)
  })

  it('connectTlsOverTunnel 超时后立刻 reject 并销毁在途 TLSSocket 与底层 duplex', async () => {
    const fakeSock = new FakeTlsSocket()
    tlsConnectMock.mockImplementation(() => fakeSock)
    const duplex = new Duplex({ read() {}, write(_c, _e, cb) { cb() } })
    duplex.on('error', () => {})

    await expect(connectTlsOverTunnel(duplex, 'api.x.com', 30)).rejects.toThrow(/TLS 握手超时/)
    expect(fakeSock.destroyed).toBe(true)
    expect(duplex.destroyed).toBe(true)
  })
})

describe('M-44: compare.ts median 偶数项保留浮点精度', () => {
  it('不把浮点吞吐 Math.round 归零', () => {
    expect(median([0.35, 0.45])).toBeCloseTo(0.4, 6)
    expect(median([0.1, 0.2, 0.3, 0.4])).toBeCloseTo(0.25, 6)
    expect(median([1.2, 3.4, 5.6])).toBe(3.4)
    expect(median([])).toBe(0)
  })
})

describe('M-45: isPublicAddress 拒绝短首组 IPv6 保留地址', () => {
  it('拒绝 2::1、3ff::1、2001:0db8::1 与截断 IPv6，放行合法 2000::/3 全局单播', () => {
    for (const bad of ['2::1', '3ff::1', '2001:db8::1', '2001:0db8::1', '2606:4700', '::1', 'fe80::1', 'fc00::1', 'ff02::1']) {
      expect(isPublicAddress(bad), bad).toBe(false)
    }
    for (const good of ['2606:4700::1', '2000::1', '3fff:ffff::1', '2a06:98c1:3100::1', '104.16.0.1']) {
      expect(isPublicAddress(good), good).toBe(true)
    }
  })
})
