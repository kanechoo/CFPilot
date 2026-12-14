/**
 * UI 审计回归测试：
 * - H-44: 扫描结果表与历史表默认按速度降序（最快置顶），且表头列与排序键 1-to-1 对齐；
 * - Low (mesh-topology.ts): 隐藏页切回不自动启动 rAF，且 destroy() 移除 matchMedia 监听。
 */
import { describe, expect, it, vi, afterEach } from 'vitest'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  HISTORY_TABLE_COLUMNS,
  SCAN_TABLE_TH_KEYS,
  defaultHistorySort,
  defaultScanSort,
  nextSortState,
  sortHistoryEntries,
  sortScanEntries,
  type SortableScanEntry,
} from '../src/scan-sort'
import { MeshTopology } from '../src/mesh-topology'

const uiSrcDir = join(dirname(fileURLToPath(import.meta.url)), '..', 'src')

describe('H-44: UI 扫描结果表与优选历史表排序及列对齐', () => {
  const sample: SortableScanEntry[] = [
    { ip: '104.16.0.2', port: 443, source: '清单B', colo: 'SJC', tlsMs: 120, tcpMs: 40, latency: 50, speed: 5.2 },
    { ip: '104.16.0.10', port: 443, source: '清单A', colo: 'AMS', tlsMs: 250, tcpMs: 20, latency: 30, speed: 42.8 },
    { ip: '104.16.0.1', port: 443, source: '清单A', colo: 'NRT', tlsMs: 80, tcpMs: 15, latency: 25, speed: 42.8 },
    { ip: '104.16.0.3', port: 443, source: '网段采样', colo: 'FRA', tlsMs: 60, tcpMs: 90, latency: 95, speed: 18.0 },
  ]

  it('扫描结果表默认按速度降序（最快置顶），同速按 TLS 升序', () => {
    const sorted = sortScanEntries(sample, defaultScanSort(false))
    expect(sorted.map((e) => e.speed)).toEqual([42.8, 42.8, 18.0, 5.2])
    // 同为 42.8 MB/s 时 TLS 80ms 排在 250ms 前
    expect(sorted[0]!.tlsMs).toBe(80)
    expect(sorted[1]!.tlsMs).toBe(250)
  })

  it('历史表默认按速度降序（最快置顶），不再双重取反成最慢置顶', () => {
    const sorted = sortHistoryEntries(sample, defaultHistorySort(false))
    expect(sorted.map((e) => e.speed)).toEqual([42.8, 42.8, 18.0, 5.2])
    expect(sorted[0]!.tlsMs).toBe(80)
  })

  it('点击同列翻转方向，切列时速度默认降序、其余列默认升序', () => {
    const def = defaultScanSort(false)
    expect(def).toEqual({ key: 'speed', dir: -1 })

    const ascSpeed = nextSortState(def, 'speed')
    expect(ascSpeed).toEqual({ key: 'speed', dir: 1 })
    expect(sortScanEntries(sample, ascSpeed).map((e) => e.speed)).toEqual([5.2, 18.0, 42.8, 42.8])

    const byTls = nextSortState(def, 'tls')
    expect(byTls).toEqual({ key: 'tls', dir: 1 })
    expect(sortScanEntries(sample, byTls).map((e) => e.tlsMs)).toEqual([60, 80, 120, 250])

    const bySource = nextSortState(def, 'source')
    expect(bySource).toEqual({ key: 'source', dir: 1 })
    const sortedBySource = sortScanEntries(sample, bySource)
    expect(sortedBySource[0]!.source).toBe(sortedBySource[1]!.source)
  })

  it('跳过测速时默认按 TLS 升序', () => {
    const sorted = sortScanEntries(sample, defaultScanSort(true))
    expect(sorted.map((e) => e.tlsMs)).toEqual([60, 80, 120, 250])
  })

  it('index.html 的 #scanTable 表头与 SCAN_TABLE_TH_KEYS 严格 1-to-1 对齐（含 source 列）', () => {
    const html = readFileSync(join(uiSrcDir, 'index.html'), 'utf8')
    const match = /<table id="scanTable"[^>]*>[\s\S]*?<thead><tr>([\s\S]*?)<\/tr><\/thead>/.exec(html)
    expect(match).not.toBeNull()
    const headers = [...match![1]!.matchAll(/<th>([\s\S]*?)<\/th>/g)].map((m) => m[1]!.trim())
    expect(headers).toEqual(['#', '地址', '来源', '机房', 'TLS握手(ms)', 'TCP(ms)', '下行(MB/s)', '质量检测'])
    expect(SCAN_TABLE_TH_KEYS).toEqual([null, 'ip', 'source', 'colo', 'tls', 'tcp', 'speed', null])
    expect(SCAN_TABLE_TH_KEYS).toHaveLength(headers.length)
  })

  it('历史表列定义与排序键对齐（共 8 列 + 左侧复选框共 9 列）', () => {
    expect(HISTORY_TABLE_COLUMNS.map((c) => c.key)).toEqual([
      null, 'ip', 'colo', 'tls', 'tcp', 'speed', null, null,
    ])
  })
})

describe('Low (mesh-topology.ts): 隐藏页切回不自启 rAF 且 destroy 移除 matchMedia 监听', () => {
  const origDocument = globalThis.document
  const origWindow = globalThis.window
  const origRaf = globalThis.requestAnimationFrame
  const origCaf = globalThis.cancelAnimationFrame
  const origPerf = globalThis.performance

  afterEach(() => {
    Object.defineProperty(globalThis, 'document', { value: origDocument, configurable: true, writable: true })
    Object.defineProperty(globalThis, 'window', { value: origWindow, configurable: true, writable: true })
    Object.defineProperty(globalThis, 'requestAnimationFrame', { value: origRaf, configurable: true, writable: true })
    Object.defineProperty(globalThis, 'cancelAnimationFrame', { value: origCaf, configurable: true, writable: true })
    Object.defineProperty(globalThis, 'performance', { value: origPerf, configurable: true, writable: true })
  })

  function setupDomMocks() {
    const docListeners = new Map<string, Set<() => void>>()
    const mediaListeners = new Set<() => void>()
    let hidden = false

    const docMock = {
      get hidden() { return hidden },
      set hidden(v: boolean) { hidden = v },
      documentElement: { getAttribute: () => 'dark' },
      addEventListener: vi.fn((ev: string, fn: () => void) => {
        const set = docListeners.get(ev) ?? new Set()
        set.add(fn)
        docListeners.set(ev, set)
      }),
      removeEventListener: vi.fn((ev: string, fn: () => void) => {
        docListeners.get(ev)?.delete(fn)
      }),
      dispatchVisibility: (nextHidden: boolean) => {
        hidden = nextHidden
        for (const fn of docListeners.get('visibilitychange') ?? []) fn()
      },
    }

    const mediaQuery = {
      matches: false,
      addEventListener: vi.fn((_ev: string, fn: () => void) => { mediaListeners.add(fn) }),
      removeEventListener: vi.fn((_ev: string, fn: () => void) => { mediaListeners.delete(fn) }),
    }

    const winMock = {
      devicePixelRatio: 1,
      matchMedia: vi.fn(() => mediaQuery),
    }

    let rafSeq = 0
    const rafMock = vi.fn(() => ++rafSeq)
    const cafMock = vi.fn()

    const canvasCtx = {
      setTransform: vi.fn(),
      clearRect: vi.fn(),
    }
    const canvas = {
      width: 0,
      height: 0,
      getContext: () => canvasCtx,
      getBoundingClientRect: () => ({ width: 0, height: 0 }),
    } as unknown as HTMLCanvasElement

    Object.defineProperty(globalThis, 'document', { value: docMock, configurable: true, writable: true })
    Object.defineProperty(globalThis, 'window', { value: winMock, configurable: true, writable: true })
    Object.defineProperty(globalThis, 'requestAnimationFrame', { value: rafMock, configurable: true, writable: true })
    Object.defineProperty(globalThis, 'cancelAnimationFrame', { value: cafMock, configurable: true, writable: true })

    return { docMock, docListeners, mediaQuery, mediaListeners, rafMock, cafMock, canvas }
  }

  it('autoStart:false 的隐藏页在窗口切走再切回后不会自启 rAF', () => {
    const { docMock, rafMock, canvas } = setupDomMocks()
    const topo = new MeshTopology(canvas)
    topo.setData([{ id: 'self', label: '本机', connType: 'self', up: true }], [], { autoStart: false })
    expect(rafMock).not.toHaveBeenCalled()

    docMock.dispatchVisibility(true)
    docMock.dispatchVisibility(false)
    expect(rafMock).not.toHaveBeenCalled()

    topo.destroy()
  })

  it('运行中的画布在窗口隐藏时暂停，切回可见时恢复；显式 stop 后不再恢复', () => {
    const { docMock, rafMock, cafMock, canvas } = setupDomMocks()
    const topo = new MeshTopology(canvas)
    topo.setData([{ id: 'self', label: '本机', connType: 'self', up: true }], [], { autoStart: true })
    expect(rafMock).toHaveBeenCalledTimes(1)

    docMock.dispatchVisibility(true)
    expect(cafMock).toHaveBeenCalledTimes(1)

    docMock.dispatchVisibility(false)
    expect(rafMock).toHaveBeenCalledTimes(2)

    // 切走后若调用方显式 stop（切到其它页签），再切回窗口也不得自启
    docMock.dispatchVisibility(true)
    topo.stop()
    docMock.dispatchVisibility(false)
    expect(rafMock).toHaveBeenCalledTimes(2)

    topo.destroy()
  })

  it('destroy() 移除 visibilitychange 与 matchMedia 的 change 监听器，无泄漏', () => {
    const { docListeners, mediaListeners, mediaQuery, canvas } = setupDomMocks()
    const topo = new MeshTopology(canvas)
    expect(docListeners.get('visibilitychange')?.size).toBe(1)
    expect(mediaListeners.size).toBe(1)

    topo.destroy()
    expect(docListeners.get('visibilitychange')?.size).toBe(0)
    expect(mediaQuery.removeEventListener).toHaveBeenCalledTimes(1)
    expect(mediaListeners.size).toBe(0)
  })
})
