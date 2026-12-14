/**
 * XHTTP 有界滑动窗口环形缓冲 + 无延迟自适应聚包（Zero-Delay Adaptive Coalescing）。
 *
 * 数学设计依据见 docs/xhttp-optimization-plan.md §2.4–§2.5：
 *   - WINDOW_SIZE = 32（2^5）：单 32-bit 位图 + 固定槽位数组，O(1) 乱序重组、零 Map 哈希与对象包装；
 *   - PACKET_MAX_BUFFERED = 30：保持与 Xray 默认及既有单测一致的缓冲包数上限；
 *   - COALESCE_TARGET_BYTES = 32 KiB（2 × 16 KiB TLS/H2 帧对齐）：仅合并此刻已同步就绪的相邻块，
 *     单块零拷贝直通（零附加延迟），突发小包自动聚合写出，大幅压低 V8↔workerd FFI CPU 消耗；
 *   - 单一所有权内存账本：session.reservedBytes 恒等于 槽位字节 + 在飞写出字节，彻底消除额度泄漏。
 */

/** 环形槽位数：必须为 2 的幂且 <= 32（单 32-bit 位图） */
export const WINDOW_SIZE = 32
const WINDOW_MASK = WINDOW_SIZE - 1

/** 单会话允许同时缓存的未泵出分包数上限（对齐 Xray 默认 30） */
export const PACKET_MAX_BUFFERED = 30

/** 最优无延迟聚包目标阈值：32 KiB（2 × 16 KiB TLS/H2 DATA 帧） */
export const COALESCE_TARGET_BYTES = 32 * 1024

/** Isolate 级 XHTTP 暂存 / 留存共享内存上限：32 MiB（与 WS 路径同口径，占 128 MiB 堆的 1/4） */
export const XHTTP_ISOLATE_MEMORY_BUDGET = 32 * 1024 * 1024

export interface GlobalMemoryLedger {
  readonly usedBytes: number
  readonly maxBytes: number
  reserve(bytes: number): boolean
  release(bytes: number): void
  reset(): void
}

export function createIsolateMemoryLedger(maxBytes: number = XHTTP_ISOLATE_MEMORY_BUDGET): GlobalMemoryLedger {
  const state = { used: 0 }
  return {
    get usedBytes(): number {
      return state.used
    },
    get maxBytes(): number {
      return maxBytes
    },
    reserve(bytes: number): boolean {
      if (bytes <= 0) return true
      if (state.used + bytes > maxBytes) return false
      state.used += bytes
      return true
    },
    release(bytes: number): void {
      if (bytes <= 0) return
      state.used = Math.max(0, state.used - bytes)
    },
    reset(): void {
      state.used = 0
    },
  }
}

export type EnqueueVerdict = 'ok' | 'duplicate' | 'out-of-window' | 'full' | 'memory-full'

export interface DrainedBatch {
  /** 合并后（或零拷贝直通）的写出负载 */
  readonly payload: Uint8Array
  /** 本次从窗口取出的原始字节数（写出后必须传给 ackReleased 归还） */
  readonly rawBytes: number
  /** 包含的原始分包数量（1 表示零拷贝直通，>=2 表示已聚包） */
  readonly chunks: number
}

export class SeqRingWindow {
  private readonly slots: Array<Uint8Array | undefined> = new Array<Uint8Array | undefined>(WINDOW_SIZE)
  private bitmap = 0
  private nextSeq = 0
  private reservedBytes = 0
  private count = 0

  constructor(
    private readonly ledger: GlobalMemoryLedger,
    private readonly maxBuffered: number = PACKET_MAX_BUFFERED
  ) {}

  get nextPumpSeq(): number {
    return this.nextSeq
  }

  get bufferedCount(): number {
    return this.count
  }

  get reserved(): number {
    return this.reservedBytes
  }

  hasReady(): boolean {
    return (this.bitmap & (1 << (this.nextSeq & WINDOW_MASK))) !== 0
  }

  hasCapacity(): boolean {
    return this.count < this.maxBuffered
  }

  /**
   * 将指定序号的分包放入滑动窗口。
   * 判满与越窗检查均在预留额度之前，绝不产生未入槽的额度泄漏；
   * 也不做多余的 chunk.slice() 拷贝（调用方传入独占/只读视图）。
   */
  put(seq: number, chunk: Uint8Array): EnqueueVerdict {
    if (seq < this.nextSeq) return 'duplicate'

    const idx = seq & WINDOW_MASK
    const bit = 1 << idx
    // 若在窗口内且该槽已有数据 → 幂等重复（优先于判满，避免重传触发误杀）
    if (seq < this.nextSeq + WINDOW_SIZE && (this.bitmap & bit) !== 0) {
      return 'duplicate'
    }

    if (this.count >= this.maxBuffered) return 'full'
    if (seq >= this.nextSeq + WINDOW_SIZE) return 'out-of-window'

    const len = chunk.byteLength
    if (len > 0 && !this.ledger.reserve(len)) return 'memory-full'

    this.slots[idx] = chunk
    this.bitmap |= bit
    this.count += 1
    this.reservedBytes += len
    return 'ok'
  }

  /**
   * 零延迟自适应聚包出队：
   * - 首块已 >= 32 KiB 或后续块未就绪 → 零拷贝直通（chunks === 1）
   * - 多块已同步连续就绪 → 单次合并至 <= 32 KiB，压低跨 FFI 写次数
   *
   * 注意：在飞字节仍保留在 reservedBytes 中，直到写出完成/失败后由 ackReleased(rawBytes) 归还。
   */
  drainContiguous(maxBytes: number = COALESCE_TARGET_BYTES): DrainedBatch | null {
    if (!this.hasReady()) return null

    const firstIdx = this.nextSeq & WINDOW_MASK
    const first = this.slots[firstIdx]!
    this.slots[firstIdx] = undefined
    this.bitmap &= ~(1 << firstIdx)
    this.nextSeq += 1
    this.count -= 1

    if (first.byteLength >= maxBytes || !this.hasReady()) {
      return { payload: first, rawBytes: first.byteLength, chunks: 1 }
    }

    const batch: Uint8Array[] = []
    if (first.byteLength > 0) batch.push(first)
    let total = first.byteLength
    let chunkCount = 1

    while (this.hasReady()) {
      const idx = this.nextSeq & WINDOW_MASK
      const next = this.slots[idx]!
      if (total > 0 && total + next.byteLength > maxBytes) break
      this.slots[idx] = undefined
      this.bitmap &= ~(1 << idx)
      this.nextSeq += 1
      this.count -= 1
      chunkCount += 1
      if (next.byteLength > 0) {
        batch.push(next)
        total += next.byteLength
      }
    }

    if (batch.length === 0) {
      return { payload: first, rawBytes: 0, chunks: chunkCount }
    }
    if (batch.length === 1) {
      return { payload: batch[0]!, rawBytes: total, chunks: chunkCount }
    }

    const merged = new Uint8Array(total)
    let offset = 0
    for (const part of batch) {
      merged.set(part, offset)
      offset += part.byteLength
    }
    return { payload: merged, rawBytes: total, chunks: chunkCount }
  }

  /** 写出完成或失败后按块精确归还在飞字节额度 */
  ackReleased(bytes: number): void {
    if (bytes <= 0) return
    const give = Math.min(bytes, this.reservedBytes)
    this.reservedBytes -= give
    this.ledger.release(give)
  }

  /** 会话关闭兜底清理：归还全部剩余配额（含槽位与在飞字节） */
  clearAll(): void {
    for (let i = 0; i < WINDOW_SIZE; i++) this.slots[i] = undefined
    this.bitmap = 0
    this.count = 0
    if (this.reservedBytes > 0) {
      this.ledger.release(this.reservedBytes)
      this.reservedBytes = 0
    }
  }
}
