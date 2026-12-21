/**
 * 少量跨模块共享的配置归一化。
 *
 * 放在这里而不是 config.ts：config-validate 是纯校验入口，不应该为了
 * 一个枚举把 KV / Store 整条依赖链拖进来。
 */
import { parseIpv6 } from './protocols/address'
import type { XhttpAlpn, XhttpMode, XhttpPreset } from './types'

export function isXhttpMode(value: unknown): value is XhttpMode {
  return value === 'packet-up' || value === 'stream-one' || value === 'stream-up'
}

/** 未配置或历史脏值默认使用 stream-one（单请求双工、零 JS 原生转发）。 */
export function normalizeXhttpMode(value: unknown): XhttpMode {
  return isXhttpMode(value) ? value : 'stream-one'
}

export function isXhttpPreset(value: unknown): value is XhttpPreset {
  return value === 'cf-fast' || value === 'cdn-compat' || value === 'stream-split' || value === 'custom'
}

export function normalizeXhttpPreset(value: unknown, fallback: XhttpPreset = 'cf-fast'): XhttpPreset {
  return isXhttpPreset(value) ? value : fallback
}

export function isXhttpAlpn(value: unknown): value is XhttpAlpn {
  return value === 'h2' || value === 'h3'
}

export function normalizeXhttpAlpn(value: unknown, fallback: XhttpAlpn = 'h2'): XhttpAlpn {
  if (typeof value !== 'string') return fallback
  const cleaned = value.trim().toLowerCase().replace(/\s+/g, '')
  // 历史旧值 "h3,h2" 在 Xray-core / Mihomo 中都会因 len(alpn) != 1 退回 H2，此处平滑归一化到 fallback（h2）
  return isXhttpAlpn(cleaned) ? cleaned : fallback
}

/** 校验 XMUX hKeepAlivePeriod：0 = 自动（H2 45s / H3 10s），-1 = 关闭，10~120 = 自定义秒数 */
export function isXhttpKeepAlive(value: unknown): boolean {
  const n = Number(value)
  return Number.isInteger(n) && (n === -1 || n === 0 || (n >= 10 && n <= 120))
}

export function normalizeXhttpKeepAlive(value: unknown, fallback = 0): number {
  if (value === undefined || value === null || String(value).trim() === '') return fallback
  const n = Math.round(Number(value))
  if (Number.isFinite(n) && (n === -1 || n === 0 || (n >= 10 && n <= 120))) return n
  return fallback
}

/** 校验 Xray 整数或闭区间字符串（如 "8-16" / "45"），两边界均需落在 [min, max] 且 lo <= hi。 */
export function isRangeOrInt(value: unknown, min: number, max: number): boolean {
  if (typeof value !== 'string') return false
  const text = value.trim()
  const m = /^(\d+)(?:-(\d+))?$/.exec(text)
  if (!m) return false
  const lo = Number(m[1])
  const hi = m[2] !== undefined ? Number(m[2]) : lo
  return Number.isSafeInteger(lo) && Number.isSafeInteger(hi) && lo >= min && hi <= max && lo <= hi
}

export function normalizeRangeOrInt(
  value: unknown,
  fallback: string,
  min: number,
  max: number,
  allowEmpty = false
): string {
  if (value === undefined || value === null) return fallback
  const text = String(value).trim()
  if (text === '') return allowEmpty ? '' : fallback
  return isRangeOrInt(text, min, max) ? text : fallback
}

/** XHTTP 场景预设默认参数表（供面板与控制面共享） */
export const XHTTP_PRESETS = {
  'cf-fast': {
    xhttpMode: 'stream-one' as XhttpMode,
    xhttpAlpn: 'h2' as XhttpAlpn,
    xhttpXmux: true,
    xhttpMaxConcurrency: '8-16',
    xhttpMaxConnections: '',
    xhttpHMaxRequestTimes: '600-850',
    xhttpHMaxReusableSecs: '1800-3000',
    xhttpKeepAlive: 0,
    xhttpMaxPostBytes: '262144-524288',
    xhttpMinPostIntervalMs: '30-50',
    xhttpPaddingBytes: '100-1000',
  },
  'cdn-compat': {
    xhttpMode: 'packet-up' as XhttpMode,
    xhttpAlpn: 'h2' as XhttpAlpn,
    xhttpXmux: true,
    xhttpMaxConcurrency: '16-32',
    xhttpMaxConnections: '',
    xhttpHMaxRequestTimes: '600-850',
    xhttpHMaxReusableSecs: '1800-3000',
    xhttpKeepAlive: 0,
    xhttpMaxPostBytes: '262144-524288',
    xhttpMinPostIntervalMs: '30-50',
    xhttpPaddingBytes: '100-1000',
  },
  'stream-split': {
    xhttpMode: 'stream-up' as XhttpMode,
    xhttpAlpn: 'h2' as XhttpAlpn,
    xhttpXmux: true,
    xhttpMaxConcurrency: '8-16',
    xhttpMaxConnections: '',
    xhttpHMaxRequestTimes: '600-850',
    xhttpHMaxReusableSecs: '1800-3000',
    xhttpKeepAlive: 0,
    xhttpMaxPostBytes: '262144-524288',
    xhttpMinPostIntervalMs: '30-50',
    xhttpPaddingBytes: '100-1000',
  },
} as const

/**
 * 客户端 TLS 指纹：mihomo `client-fingerprint` 与 sing-box
 * `tls.utls.fingerprint` 的**交集**。
 *
 * sing-box 还认 `randomized`，但 mihomo 不支持；这个字段同时下发给两种
 * 客户端，放进来会让其中一侧整份配置失败，所以只保留两边都认的值。
 */
export const CLIENT_FINGERPRINTS = [
  'chrome',
  'firefox',
  'safari',
  'ios',
  'android',
  'edge',
  '360',
  'qq',
  'random',
] as const

const CLIENT_FINGERPRINT_SET = new Set<string>(CLIENT_FINGERPRINTS)

/**
 * 归一化指纹名。
 *
 * - `undefined` / `null` → fallback
 * - 空串 → 空串（显式「不伪装」）
 * - 枚举外的值 → fallback（防御 KV / 环境变量里的历史脏值）
 */
export function normalizeClientFingerprint(value: unknown, fallback = ''): string {
  if (value === undefined || value === null) return fallback
  const text = String(value).trim().toLowerCase()
  if (text === '') return ''
  return CLIENT_FINGERPRINT_SET.has(text) ? text : fallback
}

/**
 * NAT64 前缀归一化。
 *
 * `nat64Address()` 的写法是 `<prefix>::<high>:<low>`，因此前缀必须
 * **以 `::` 结尾**；`/96` 后缀是用户从文档里抄来的常见写法，这里剥掉。
 * 其它形态（IPv4、完整 IPv6、非 /96）一律视为未配置 —— 宁可回退直连，
 * 也不要把一个拼接出来必然非法的地址交给 `connect()`。
 */
export function normalizeNat64(value: unknown): string {
  const text = String(value ?? '').trim().toLowerCase()
  if (!text) return ''
  const base = text.replace(/\/96$/, '').trim()
  if (!base.endsWith('::') || base === '::') return ''
  // 严格校验为合法 /96 前缀：低 32 位（第 7、8 组）必须为 0，避免拼接出 8+ 组非法 IPv6（M-13）
  const groups = parseIpv6(base)
  if (!groups || groups[6] !== 0 || groups[7] !== 0) return ''
  return base
}
