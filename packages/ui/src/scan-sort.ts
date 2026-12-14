/**
 * 扫描结果表与优选历史表的排序与列键定义（纯逻辑，便于单测）。
 *
 * 约定：
 * - 所有比较器均为**升序基准**（`a < b` 返回负数）；
 * - `dir = 1` 表示升序（`▲`），`dir = -1` 表示降序（`▼`）；
 * - 不可把比较器写成降序再乘 `dir = -1`（双重取反会导致默认按最慢置顶）。
 */

export type ScanSortKey = 'ip' | 'source' | 'colo' | 'tls' | 'tcp' | 'speed'
export type HistorySortKey = 'ip' | 'colo' | 'tls' | 'tcp' | 'speed'

export interface SortState<K extends string> {
  key: K
  dir: 1 | -1
}

export interface SortableScanEntry {
  ip: string
  port: number
  source?: string
  colo?: string
  tlsMs: number
  tcpMs?: number
  latency: number
  speed: number
}

/**
 * `#scanTable` 表头列到排序键的一一映射（共 8 列，对应 index.html）：
 * `#`, `地址`, `来源`, `机房`, `TLS握手(ms)`, `TCP(ms)`, `下行(MB/s)`, `质量检测`。
 */
export const SCAN_TABLE_TH_KEYS: ReadonlyArray<ScanSortKey | null> = [
  null,
  'ip',
  'source',
  'colo',
  'tls',
  'tcp',
  'speed',
  null,
]

/**
 * 优选历史表表头定义（不含最左侧的复选框列，共 8 列，加上复选框共 9 列）。
 */
export const HISTORY_TABLE_COLUMNS: ReadonlyArray<{ label: string; key: HistorySortKey | null }> = [
  { label: '#', key: null },
  { label: '地址', key: 'ip' },
  { label: '机房', key: 'colo' },
  { label: 'TLS(ms)', key: 'tls' },
  { label: 'TCP(ms)', key: 'tcp' },
  { label: '下行(MB/s)', key: 'speed' },
  { label: '最近复测', key: null },
  { label: '质量报告', key: null },
]

export function defaultScanSort(skippedSpeed?: boolean): SortState<ScanSortKey> {
  return {
    key: skippedSpeed ? 'tls' : 'speed',
    dir: skippedSpeed ? 1 : -1,
  }
}

export function defaultHistorySort(skippedSpeed?: boolean): SortState<HistorySortKey> {
  return {
    key: skippedSpeed ? 'tls' : 'speed',
    dir: skippedSpeed ? 1 : -1,
  }
}

/** 点击某列表头后的下一个排序状态：同列翻转方向，切列时速度默认降序、其余默认升序。 */
export function nextSortState<K extends string>(
  current: SortState<K>,
  clicked: K
): SortState<K> {
  if (current.key === clicked) {
    return { key: clicked, dir: (current.dir * -1) as 1 | -1 }
  }
  return { key: clicked, dir: clicked === 'speed' ? -1 : 1 }
}

/** 单条比较（严格遵守 dir = 1 升序 / dir = -1 降序，绝不双重取反）。 */
export function compareScanEntries<T extends SortableScanEntry>(
  a: T,
  b: T,
  sort: SortState<ScanSortKey>
): number {
  let primary = 0
  switch (sort.key) {
    case 'ip':
      primary = a.ip.localeCompare(b.ip, undefined, { numeric: true }) || a.port - b.port
      return primary * sort.dir
    case 'source':
      primary = (a.source || '').localeCompare(b.source || '')
      return primary !== 0 ? primary * sort.dir : b.speed - a.speed
    case 'colo':
      primary = (a.colo || '').localeCompare(b.colo || '')
      return primary !== 0 ? primary * sort.dir : b.speed - a.speed
    case 'tls':
      return (a.tlsMs - b.tlsMs) * sort.dir
    case 'tcp':
      return ((a.tcpMs ?? a.latency) - (b.tcpMs ?? b.latency)) * sort.dir
    case 'speed':
      primary = a.speed - b.speed
      return primary !== 0 ? primary * sort.dir : a.tlsMs - b.tlsMs
  }
}

export function sortScanEntries<T extends SortableScanEntry>(
  entries: readonly T[],
  sort: SortState<ScanSortKey>
): T[] {
  return [...entries].sort((a, b) => compareScanEntries(a, b, sort))
}

export function sortHistoryEntries<T extends SortableScanEntry>(
  entries: readonly T[],
  sort: SortState<HistorySortKey>
): T[] {
  return [...entries].sort((a, b) => compareScanEntries(a, b, sort))
}
