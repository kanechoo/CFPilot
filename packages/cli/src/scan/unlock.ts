/**
 * 出口体检（客户端侧）
 *
 * 调数据面的 `/__unlock_probe`，拿回「这个机房出去能到哪些服务」。
 *
 * ## 为什么要按机房去重
 *
 * 体检结果由**出口**决定，而出口由机房决定 —— 同一机房下的所有优选 IP
 * 结果完全一样。50 个 IP 逐个测就是 50 次重复请求，纯浪费。
 * 因此调用方应当先按 `colo` 去重，每个机房挑一条代表 IP 去测。
 *
 * ## 与隧道校验的区别
 *
 * `verifyTunnel` 是「用真实 VLESS 隧道访问一个目标」，能验证端到端可用性；
 * 这里是「让 Worker 自己出去看一眼」，只验证出口能力。两者互补：
 * 前者回答「这条隧道通不通」，后者回答「通了之后能干什么」。
 */
import * as tls from 'node:tls'

export interface UnlockTargetResult {
  id: string
  verdict: 'ok' | 'blocked' | 'region' | 'unknown'
  status: number
  ms: number
  loc?: string
  error?: string
}

export interface UnlockResult {
  ok: boolean
  colo: string
  region: string
  targets: UnlockTargetResult[]
  error?: string
}

export interface UnlockProbeOptions {
  /** 候选 IP（连它，SNI 用 host） */
  ip: string
  /** 端口，默认 443 */
  port: number
  /** 数据面域名（TLS SNI + HTTP Host） */
  host: string
  /** 访问令牌（= 完整 UUID） */
  token: string
  /** 超时（ms） */
  timeoutMs?: number
}

const MAX_HEADER_BYTES = 16 * 1024
const MAX_BODY_BYTES = 256 * 1024

/** 解码 HTTP/1.1 chunked 传输体（校验完整性与体积上限）。 */
function decodeChunked(
  buf: Buffer,
  maxBytes: number
): { complete: boolean; data?: Buffer; error?: string } {
  const chunks: Buffer[] = []
  let total = 0
  let pos = 0
  for (;;) {
    const lineEnd = buf.indexOf('\r\n', pos)
    if (lineEnd < 0) return { complete: false }
    const sizeLine = buf.subarray(pos, lineEnd).toString('latin1').split(';', 1)[0]!.trim()
    if (!/^[0-9a-fA-F]+$/.test(sizeLine)) {
      return { complete: false, error: '分块编码异常' }
    }
    const size = Number.parseInt(sizeLine, 16)
    if (!Number.isSafeInteger(size) || size < 0) {
      return { complete: false, error: '分块编码异常' }
    }
    pos = lineEnd + 2
    if (size === 0) {
      // 0 块后可能是空 trailer（直接 \r\n），或含若干 trailer 行并以 \r\n\r\n 结尾
      if (pos + 2 <= buf.length && buf[pos] === 13 && buf[pos + 1] === 10) {
        return { complete: true, data: Buffer.concat(chunks) }
      }
      const trailerEnd = buf.indexOf('\r\n\r\n', pos)
      if (trailerEnd >= 0) {
        return { complete: true, data: Buffer.concat(chunks) }
      }
      return { complete: false }
    }
    total += size
    if (total > maxBytes) return { complete: false, error: '响应体过大' }
    if (pos + size + 2 > buf.length) return { complete: false }
    if (buf[pos + size] !== 13 || buf[pos + size + 1] !== 10) {
      return { complete: false, error: '分块编码异常' }
    }
    chunks.push(buf.subarray(pos, pos + size))
    pos += size + 2
  }
}

/**
 * 对单个机房做一次体检。
 *
 * 失败一律返回 `{ ok: false, error }`，**不抛异常** ——
 * 体检是附加信息，任何失败都不应该让整轮优选失败。
 */
export function probeUnlock(options: UnlockProbeOptions): Promise<UnlockResult> {
  const { ip, port = 443, host, token, timeoutMs = 12000 } = options
  return new Promise((resolve) => {
    let settled = false
    let headerBuf: Buffer = Buffer.alloc(0)
    let bodyBuf: Buffer = Buffer.alloc(0)
    let headerParsed = false
    let isChunked = false
    let contentLength: number | null = null

    const finish = (result: UnlockResult): void => {
      if (settled) return
      settled = true
      clearTimeout(hardTimer)
      try {
        socket.destroy()
      } catch {
        /* 已销毁 */
      }
      resolve(result)
    }

    const parseAndFinish = (payload: Buffer): void => {
      try {
        const parsed = JSON.parse(payload.toString('utf8')) as UnlockResult & { ok?: boolean }
        finish({
          ok: true,
          colo: parsed.colo ?? '',
          region: parsed.region ?? '',
          targets: Array.isArray(parsed.targets) ? parsed.targets : [],
        })
      } catch {
        finish({ ok: false, colo: '', region: '', targets: [], error: '响应不是合法 JSON' })
      }
    }

    const tryCompleteBody = (): void => {
      if (settled || !headerParsed) return
      if (isChunked) {
        const decoded = decodeChunked(bodyBuf, MAX_BODY_BYTES)
        if (decoded.error) {
          finish({ ok: false, colo: '', region: '', targets: [], error: decoded.error })
          return
        }
        if (decoded.complete && decoded.data) parseAndFinish(decoded.data)
        return
      }
      if (contentLength !== null && bodyBuf.length >= contentLength) {
        parseAndFinish(bodyBuf.subarray(0, contentLength))
      }
    }

    const socket = tls.connect(
      {
        host: ip,
        port,
        servername: host,
        // 证书是给域名签的，我们连的是 IP；这里只验证「能不能通」，不校验证书链
        rejectUnauthorized: false,
        ALPNProtocols: ['http/1.1'],
      },
      () => {
        socket.write(
          [
            'GET /__unlock_probe HTTP/1.1',
            `Host: ${host}`,
            `x-cfpilot-token: ${token}`,
            'Accept: application/json',
            'Connection: close',
            '',
            '',
          ].join('\r\n')
        )
      }
    )

    const hardTimer = setTimeout(
      () => finish({ ok: false, colo: '', region: '', targets: [], error: '超时' }),
      timeoutMs
    )
    socket.setTimeout(timeoutMs, () => finish({ ok: false, colo: '', region: '', targets: [], error: '超时' }))
    socket.on('error', (err: Error) => finish({ ok: false, colo: '', region: '', targets: [], error: err.message }))

    socket.on('data', (chunk: Buffer) => {
      if (settled) return
      if (!headerParsed) {
        headerBuf = headerBuf.length === 0 ? chunk : Buffer.concat([headerBuf, chunk])
        const idx = headerBuf.indexOf('\r\n\r\n')
        if (idx < 0) {
          if (headerBuf.length > MAX_HEADER_BYTES) {
            finish({ ok: false, colo: '', region: '', targets: [], error: '响应头异常' })
          }
          return
        }
        const head = headerBuf.subarray(0, idx).toString('latin1')
        const status = /^HTTP\/1\.[01]\s+(\d{3})/.exec(head)?.[1]
        // 端点默认关闭时数据面回 404（等价于不存在），这里给出可读提示
        if (status !== '200') {
          finish({
            ok: false,
            colo: '',
            region: '',
            targets: [],
            error:
              status === '404'
                ? '端点未开启（面板「出站与高级」里打开「出口体检」）'
                : status === '403'
                  ? '令牌无效（需传完整 UUID）'
                  : `HTTP ${status ?? '?'}`,
          })
          return
        }
        for (const line of head.split('\r\n').slice(1)) {
          const colon = line.indexOf(':')
          if (colon < 0) continue
          const name = line.slice(0, colon).trim().toLowerCase()
          const val = line.slice(colon + 1).trim()
          if (name === 'transfer-encoding' && /\bchunked\b/i.test(val)) {
            isChunked = true
          } else if (name === 'content-length' && /^\d+$/.test(val)) {
            contentLength = Number.parseInt(val, 10)
          }
        }
        // RFC 9112：Transfer-Encoding 与 Content-Length 同时存在时以 Transfer-Encoding 为准
        if (isChunked) contentLength = null
        if (contentLength !== null && contentLength > MAX_BODY_BYTES) {
          finish({ ok: false, colo: '', region: '', targets: [], error: '响应体过大' })
          return
        }
        headerParsed = true
        bodyBuf = headerBuf.subarray(idx + 4)
        headerBuf = Buffer.alloc(0)
      } else {
        bodyBuf = bodyBuf.length === 0 ? chunk : Buffer.concat([bodyBuf, chunk])
      }

      if (bodyBuf.length > MAX_BODY_BYTES) {
        finish({ ok: false, colo: '', region: '', targets: [], error: '响应体过大' })
        return
      }
      tryCompleteBody()
    })

    socket.on('end', () => {
      if (settled) return
      if (!headerParsed) {
        finish({ ok: false, colo: '', region: '', targets: [], error: '连接提前结束' })
        return
      }
      if (isChunked) {
        const decoded = decodeChunked(bodyBuf, MAX_BODY_BYTES)
        if (decoded.complete && decoded.data) {
          parseAndFinish(decoded.data)
        } else {
          finish({ ok: false, colo: '', region: '', targets: [], error: decoded.error ?? '响应未完整结束' })
        }
        return
      }
      if (contentLength !== null && bodyBuf.length < contentLength) {
        finish({ ok: false, colo: '', region: '', targets: [], error: '响应体被截断' })
        return
      }
      parseAndFinish(contentLength !== null ? bodyBuf.subarray(0, contentLength) : bodyBuf)
    })
  })
}

/** 人类可读的一行摘要（日志 / 终端输出用） */
export function describeUnlock(result: UnlockResult): string {
  if (!result.ok) return `体检失败：${result.error ?? '未知原因'}`
  const parts = result.targets.map((t) => `${t.id}:${t.verdict}`)
  return `${result.colo || 'UNK'} ${parts.join(' ')}`
}
