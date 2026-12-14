/**
 * SOCKS5 客户端握手（出站落地代理）
 */
import { ByteStream } from '../protocols/stream'
import { isIpv4, isIpv6, parseIpv6 } from '../protocols/address'
import { TargetRejectedError } from './proxy-health'

export interface Socks5Options {
  username?: string
  password?: string
  /** 握手超时（ms），默认 6000 */
  handshakeTimeoutMs?: number
}

/** 默认握手超时（ms） */
const DEFAULT_HANDSHAKE_TIMEOUT_MS = 6000

/**
 * 带超时的精确读取。
 *
 * ⚠️ **必须有超时**：代理连上但不回应协议（真机实测：把不支持 SOCKS5 的
 * 服务器配成 SOCKS5 代理），无超时的读会**永远挂起** ——
 * 客户端拿到协议响应头后一直收不到数据、也不报错（静默挂起 60s+）。
 */
async function readWithTimeout(
  stream: ByteStream,
  n: number,
  deadline: number,
  totalTimeoutMs: number,
  label: string
): Promise<Uint8Array> {
  const remaining = deadline - Date.now()
  if (remaining <= 0) {
    throw new Error(`${label}超时（${totalTimeoutMs}ms 无响应）`)
  }
  let timer: ReturnType<typeof setTimeout> | null = null
  try {
    const result = await Promise.race([
      stream.readExactly(n),
      new Promise<'timeout'>((r) => {
        timer = setTimeout(() => r('timeout'), remaining)
      }),
    ])
    if (result === 'timeout') {
      throw new Error(`${label}超时（${totalTimeoutMs}ms 无响应）`)
    }
    if (result === null) {
      throw new Error(`${label}失败：连接提前关闭`)
    }
    return result
  } finally {
    if (timer) clearTimeout(timer)
  }
}

/**
 * 在已建立的 TCP 连接上完成 SOCKS5 认证与 CONNECT。
 * 成功返回剩余可读流（可能包含握手响应之后的残留数据）。
 */
export async function socks5Connect(
  readable: ReadableStream<Uint8Array>,
  writable: WritableStream<Uint8Array>,
  hostname: string,
  port: number,
  options: Socks5Options = {}
): Promise<ReadableStream<Uint8Array>> {
  const stream = new ByteStream(readable)
  const writer = writable.getWriter()
  const timeoutMs = options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS
  // 全程共享单一截止时间，避免 6 次分步读叠加消耗 6 × timeoutMs（M-8）
  const deadline = Date.now() + timeoutMs

  const send = async (bytes: Uint8Array): Promise<void> => {
    await writer.write(bytes)
  }

  try {
    const methods: number[] = [0x00]
    if (options.username || options.password) methods.push(0x02)
    const greeting = new Uint8Array(2 + methods.length)
    greeting[0] = 0x05
    greeting[1] = methods.length
    greeting.set(methods, 2)
    await send(greeting)

    const methodReply = await readWithTimeout(stream, 2, deadline, timeoutMs, 'SOCKS5 握手')
    if (methodReply[0] !== 0x05) throw new Error('SOCKS5 握手失败：非法响应')
    const method = methodReply[1]!

    if (method === 0x02) {
      const user = new TextEncoder().encode(options.username ?? '')
      const pass = new TextEncoder().encode(options.password ?? '')
      if (user.length > 255 || pass.length > 255) {
        throw new Error('SOCKS5 认证凭据超出 255 字节上限')
      }
      const auth = new Uint8Array(3 + user.length + pass.length)
      auth[0] = 0x01
      auth[1] = user.length
      auth.set(user, 2)
      auth[2 + user.length] = pass.length
      auth.set(pass, 3 + user.length)
      await send(auth)
      const authReply = await readWithTimeout(stream, 2, deadline, timeoutMs, 'SOCKS5 认证')
      // RFC 1929 §2：VER 必须为 0x01 且 STATUS 为 0x00（M-8）
      if (authReply[0] !== 0x01 || authReply[1] !== 0x00) {
        throw new Error('SOCKS5 用户名/密码认证失败')
      }
    } else if (method !== 0x00) {
      throw new Error(`SOCKS5 不支持的认证方式：0x${method.toString(16)}`)
    }

    const address = encodeSocks5Address(hostname, port)
    const request = new Uint8Array(3 + address.length)
    request[0] = 0x05
    request[1] = 0x01 // CONNECT
    request[2] = 0x00
    request.set(address, 3)
    await send(request)

    const reply = await readWithTimeout(stream, 4, deadline, timeoutMs, 'SOCKS5 CONNECT')
    if (reply[0] !== 0x05) throw new Error('SOCKS5 CONNECT 响应非法')
    if (reply[1] !== 0x00) {
      const rep = reply[1]!
      // RFC 1928 §6：0x01(代理通用故障) / 0x07(命令不支持) / 0x08(地址类型不支持) 属于代理侧问题，应冷却（M-8）；
      // 0x02~0x06 属于目标侧拒绝，标记为 TargetRejectedError 不拉黑健康代理。
      if (rep === 0x01 || rep === 0x07 || rep === 0x08) {
        throw new Error(`SOCKS5 代理故障：0x${rep.toString(16)}`)
      }
      throw new TargetRejectedError(`SOCKS5 CONNECT 失败：0x${rep.toString(16)}`)
    }

    // 读取绑定地址（长度取决于地址类型）
    const atyp = reply[3]!
    if (atyp === 0x01) await readWithTimeout(stream, 4, deadline, timeoutMs, 'SOCKS5 响应')
    else if (atyp === 0x03) {
      const lenByte = await readWithTimeout(stream, 1, deadline, timeoutMs, 'SOCKS5 响应')
      await readWithTimeout(stream, lenByte[0]!, deadline, timeoutMs, 'SOCKS5 响应')
    } else if (atyp === 0x04) {
      await readWithTimeout(stream, 16, deadline, timeoutMs, 'SOCKS5 响应')
    } else throw new Error('SOCKS5 响应地址类型非法')
    await readWithTimeout(stream, 2, deadline, timeoutMs, 'SOCKS5 响应') // 端口

    return stream.release()
  } finally {
    try {
      writer.releaseLock()
    } catch {
      /* 已释放 */
    }
  }
}

function encodeSocks5Address(hostname: string, port: number): Uint8Array {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('SOCKS5 目标端口非法')
  }
  const host = hostname.replace(/^\[|\]$/g, '')

  if (isIpv4(host)) {
    const parts = host.split('.').map((p) => Number(p))
    const out = new Uint8Array(7)
    out[0] = 0x01
    out.set(parts, 1)
    out[5] = (port >> 8) & 0xff
    out[6] = port & 0xff
    return out
  }
  if (isIpv6(host)) {
    const groups = parseIpv6(host)
    if (!groups) throw new Error('SOCKS5 目标 IPv6 地址非法')
    const out = new Uint8Array(19)
    out[0] = 0x04
    for (let i = 0; i < 8; i++) {
      const value = groups[i] ?? 0
      out[1 + i * 2] = (value >> 8) & 0xff
      out[2 + i * 2] = value & 0xff
    }
    out[17] = (port >> 8) & 0xff
    out[18] = port & 0xff
    return out
  }
  const name = new TextEncoder().encode(host)
  if (name.length === 0 || name.length > 255) {
    throw new Error('SOCKS5 目标域名长度非法（须为 1~255 字节）')
  }
  const out = new Uint8Array(2 + name.length + 2)
  out[0] = 0x03
  out[1] = name.length
  out.set(name, 2)
  out[out.length - 2] = (port >> 8) & 0xff
  out[out.length - 1] = port & 0xff
  return out
}
