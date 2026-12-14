/**
 * XHTTP 流式请求（stream-one / stream-up）的零拷贝快速 VLESS 头解析。
 *
 * 优化要点（对比早期 7+ 次 await stream.readExactly 拆读）：
 *   1. 首块快路径：99%+ 客户端首块即含完整 VLESS 头 + TLS ClientHello，单次 read + parseVlessBuffer 完成；
 *   2. 17 字节快速失败：收满版本+UUID 且不匹配时立即 cancel，无需白等 2000ms 截止定时器；
 *   3. 认证前 16 KiB 硬上限：挡住慢速/大包未鉴权内存放大；
 *   4. 支持 UDP/53 → DoH（config.udpDns === 'doh'），其余 UDP 仍用 'unsupported UDP' 取消请求体。
 */
import type { UserConfig } from '../types'
import {
  parseVlessBuffer,
  validateVlessHeader,
  vlessAuthFailed,
  VLESS_COMMAND_TCP,
  VLESS_COMMAND_UDP,
  type VlessResult,
} from './vless'
import { recordXhttpDiagnostics } from './xhttp-diagnostics'

const HEADER_DEADLINE_MS = 2_000
/** 认证前允许累积的协议头最大字节（VLESS 头最大仅 ~533B，16 KiB 足以覆盖首块含 ClientHello） */
const UNAUTH_HEADER_MAX_BYTES = 16 * 1024

function wrapRemainder(
  leftover: Uint8Array,
  reader: ReadableStreamDefaultReader<Uint8Array>,
  alreadyDone: boolean
): ReadableStream<Uint8Array> {
  let emitted = false
  let done = alreadyDone
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (!emitted) {
        emitted = true
        if (leftover.byteLength > 0) {
          controller.enqueue(leftover)
          return
        }
      }
      if (done) {
        controller.close()
        return
      }
      try {
        for (;;) {
          const chunk = await reader.read()
          if (chunk.done) {
            done = true
            controller.close()
            return
          }
          if (chunk.value && chunk.value.byteLength > 0) {
            controller.enqueue(chunk.value)
            return
          }
        }
      } catch (err) {
        controller.error(err)
      }
    },
    cancel(reason) {
      done = true
      return reader.cancel(reason)
    },
  })
}

export async function readXhttpHeader(request: Request, config: UserConfig): Promise<VlessResult | null> {
  if (!request.body) {
    recordXhttpDiagnostics('', { kind: 'no-body', message: '缺少请求体', candidate: '' }, '缺少请求体')
    return null
  }
  const reader = request.body.getReader()
  let timedOut = false
  let cancelled = false
  const cancelReader = (reason: unknown): Promise<void> => {
    if (cancelled) return Promise.resolve()
    cancelled = true
    return reader.cancel(reason).catch(() => undefined)
  }
  const onAbort = (): void => {
    void cancelReader(request.signal.reason)
  }
  request.signal.addEventListener('abort', onAbort, { once: true })

  const timer = setTimeout(() => {
    timedOut = true
    void cancelReader('header timeout or invalid header')
  }, HEADER_DEADLINE_MS)

  const chunks: Uint8Array[] = []
  let total = 0

  try {
    if (request.signal.aborted) {
      await cancelReader(request.signal.reason)
      return null
    }

    for (;;) {
      const { done, value } = await reader.read()
      if (timedOut || request.signal.aborted) {
        await cancelReader(request.signal.aborted ? request.signal.reason : 'header timeout or invalid header')
        if (!request.signal.aborted) {
          recordXhttpDiagnostics('', { kind: 'header-invalid', message: '协议头解析超时', candidate: '' }, '协议头解析超时')
        }
        return null
      }
      if (done) {
        await cancelReader('header incomplete')
        recordXhttpDiagnostics('', { kind: 'header-invalid', message: '协议头解析失败或认证未通过', candidate: '' }, '协议头解析失败（含错误 UUID）')
        return null
      }
      if (!value || value.byteLength === 0) continue

      total += value.byteLength
      // 首块若直接含完整协议头 + 大首包，先按当前首块尝试解析，避免误拒合法大首包；
      // 只有「解析不通过且累计超过 16 KiB」时才按未鉴权超限熔断。
      let view: Uint8Array
      if (chunks.length === 0) {
        view = value
        chunks.push(value)
      } else {
        chunks.push(value)
        view = new Uint8Array(total)
        let offset = 0
        for (const c of chunks) {
          view.set(c, offset)
          offset += c.byteLength
        }
      }

      if (vlessAuthFailed(view, config.uuid)) {
        await cancelReader('auth failed')
        recordXhttpDiagnostics('', { kind: 'header-auth', message: '凭据不匹配', candidate: '' }, '认证失败（UUID 不匹配）')
        return null
      }

      const parsed = parseVlessBuffer(view, config.uuid)
      if (!parsed) {
        if (total > UNAUTH_HEADER_MAX_BYTES) {
          await cancelReader('unauth header too large')
          recordXhttpDiagnostics('', { kind: 'header-invalid', message: '未鉴权协议头超限', candidate: '' }, '未鉴权协议头超限')
          return null
        }
        continue
      }

      const reject = validateVlessHeader(parsed.header)
      const isTcp = parsed.header.command === VLESS_COMMAND_TCP
      const isUdpDns =
        parsed.header.command === VLESS_COMMAND_UDP &&
        config.udpDns === 'doh' &&
        parsed.header.port === 53

      if (request.signal.aborted || reject || (!isTcp && !isUdpDns)) {
        const reason = request.signal.aborted
          ? request.signal.reason
          : (reject ?? 'unsupported UDP')
        await cancelReader(reason)
        if (!request.signal.aborted) {
          recordXhttpDiagnostics(
            `${parsed.header.hostname}:${parsed.header.port}`,
            {
              kind: reject ? 'header-unsupported' : 'udp-unsupported',
              message: reject ?? 'XHTTP 暂不支持非 DNS 的 UDP',
              candidate: '',
            },
            reject ? `协议头不支持：${reject}` : 'UDP 命令不受支持'
          )
        }
        return null
      }

      const leftover = view.subarray(parsed.consumed)
      return {
        header: parsed.header,
        payload: wrapRemainder(leftover, reader, false),
      }
    }
  } catch {
    await cancelReader('header read error')
    if (!request.signal.aborted) {
      recordXhttpDiagnostics('', { kind: 'header-invalid', message: '协议头解析失败或认证未通过', candidate: '' }, '协议头解析失败（含错误 UUID）')
    }
    return null
  } finally {
    clearTimeout(timer)
    request.signal.removeEventListener('abort', onAbort)
  }
}
