import { describe, expect, it, vi, beforeEach } from 'vitest'

const dialMock = vi.hoisted(() => vi.fn())
vi.mock('../src/outbound/dial', () => ({ dial: dialMock }))

const { handleXhttp, clearXhttpSessions } = await import('../src/protocols/xhttp')
const { DEFAULT_CONFIG } = await import('../src/config')

const UUID = '11111111-2222-3333-4444-555555555555'

const baseConfig = {
  ...DEFAULT_CONFIG,
  uuid: UUID,
  xhttpPath: '/xhttp',
} as unknown as Parameters<typeof handleXhttp>[1]

function postChunk(sessionId: string, seq: number, body: Uint8Array): Request {
  return new Request(`https://example.com/xhttp/${sessionId}/${seq}`, {
    method: 'POST',
    body: body as unknown as BodyInit,
  })
}

describe('XHTTP packet-up 的 isolate 级暂存预算', () => {
  beforeEach(() => {
    clearXhttpSessions()
  })

  it('未鉴权的分包不能无限占用 isolate 内存（单包超 512KB 与总预算超 4MB 均必须被拒，H-16）', async () => {
    // seq >= 1 在 seq=0 鉴权前进入未鉴权乱序通道：
    // 单包硬上限 512 KiB（10 MiB 立即被拒），全局未鉴权总预算 4 MiB（第 9 个 512 KiB 包必须被拒）。
    const oversized = new Uint8Array(10 * 1024 * 1024)
    expect(await handleXhttp(postChunk('big', 1, oversized), baseConfig, [])).toBeNull()

    const chunk = new Uint8Array(512 * 1024)
    for (let i = 1; i <= 8; i++) {
      const res = await handleXhttp(postChunk(`s${i}`, 1, chunk), baseConfig, [])
      expect(res!.status).toBe(200)
    }
    // 第 9 个必然超 4 MiB 未鉴权全局总预算
    const over = await handleXhttp(postChunk('s9', 1, chunk), baseConfig, [])
    // 中性页：超预算也不回显 503 明文（铁律 33）
    expect(over).toBeNull()
  })

  it('会话关闭后额度归还，新会话不会被永久拒绝', async () => {
    const chunk = new Uint8Array(512 * 1024)
    for (let i = 1; i <= 8; i++) {
      await handleXhttp(postChunk(`a${i}`, 1, chunk), baseConfig, [])
    }
    // 第 9 个被拒（超 4 MiB 未鉴权总预算）
    const rejected = await handleXhttp(postChunk('a9', 1, chunk), baseConfig, [])
    expect(rejected).toBeNull()
    // 清掉会话（额度归还）后再来一次就能过
    clearXhttpSessions()
    const ok = await handleXhttp(postChunk('e', 1, chunk), baseConfig, [])
    expect(ok!.status).toBe(200)
  })

  it('Content-Length 超限的包在读 body 之前就被拒（不分配内存）', async () => {
    const req = new Request('https://example.com/xhttp/x/1', {
      method: 'POST',
      body: new Uint8Array(1024),
      headers: { 'content-length': String(50 * 1024 * 1024) },
    })
    const res = await handleXhttp(req, baseConfig, [])
    // 认证前长度闸门：中性页，且 body 根本没被读
    expect(res).toBeNull()
  })

  it('seq=0 的分包在 VLESS 头非法时被拒绝（这条路径有鉴权）', async () => {
    const res = await handleXhttp(postChunk('randomsession2', 0, new Uint8Array([1, 2, 3])), baseConfig, [])
    // 非法 VLESS 头：中性页，不回显 400 + 协议关键字
    expect(res).toBeNull()
  })
})
