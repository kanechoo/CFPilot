/**
 * 全新部署配置模型、随机生成器、参数校验与 JSON 导入/导出（不含 CF Token）。
 *
 * 与 worker-core/src/config.ts 的 DEFAULT_CONFIG / UserConfig 保持 1:1 字段对齐，
 * 确保用户在本地 Web 部署页填写的每一项初始化参数都能在首次部署时直接写入 KV(CONFIG) 与环境变量生效。
 */
import { randomUUID } from 'node:crypto'
import { normalizeDataHost, normalizePanelHost } from './domain'
import { normalizePanelPath } from './pages-deploy'
import { randomAlnum, randomPassword, randomWorkerName, randomWsPath } from './utils'
import type { DataPlaneMode } from './workers-deploy'
import type { ScriptBinding } from './cf-api'
import { XHTTP_DO_BINDING, XHTTP_DO_CLASS } from './workers-deploy'

export const DEPLOY_CONFIG_SCHEMA = 'cfpilot-deploy-config/v1'

export type XhttpMode = 'stream-one' | 'packet-up' | 'stream-up'
export type XhttpPreset = 'cf-fast' | 'cdn-compat' | 'stream-split' | 'custom'
export type XhttpAlpn = 'h2' | 'h3'
export type ProxyMode = 'only' | 'global' | 'fallback' | 'smart'
export type SubProtocol = 'vless' | 'trojan' | 'both'
export type SubTransport = 'xhttp' | 'ws' | 'both'
export type SubTokenMode = 'legacy' | 'signed'
export type UdpDnsMode = 'off' | 'doh'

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

export const XHTTP_PRESET_MAP = {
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
 * 完整可导出部署参数（严禁包含 cfToken）。
 */
export interface FreshDeployConfig {
  // 1. 部署拓扑与资源名
  accountId: string
  dataPlaneMode: DataPlaneMode
  controlProject: string
  dataProject: string
  kvTitle: string
  dataHost: string
  panelHost: string
  xhttpDo: boolean

  // 2. 控制面与核心凭据
  panelPath: string
  panelPassword: string
  scannerToken: string
  uuid: string
  trojanPassword: string
  wsPath: string
  trojanPath: string
  xhttpPath: string

  // 3. 入站协议与 XHTTP 调优
  enableXhttp: boolean
  enableWs: boolean
  enableTrojan: boolean
  wsIdleTimeoutMs: number
  xhttpPreset: XhttpPreset
  xhttpMode: XhttpMode
  xhttpAlpn: XhttpAlpn
  xhttpXmux: boolean
  xhttpMaxConcurrency: string
  xhttpMaxConnections: string
  xhttpHMaxRequestTimes: string
  xhttpHMaxReusableSecs: string
  xhttpKeepAlive: number
  xhttpMaxPostBytes: string
  xhttpMinPostIntervalMs: string
  xhttpPaddingBytes: string

  // 4. 订阅下发与 TLS / ECH
  subName: string
  subDomain: string
  subVariants: string
  subProtocol: SubProtocol
  subTransport: SubTransport
  subPorts: string
  clientFingerprint: string
  subUdp: boolean
  ech: boolean
  echHost: string
  echDns: string
  tlsFragment: boolean
  tlsFragmentSize: string
  tlsFragmentDelay: string
  subToken: SubTokenMode
  subTokenTtlDays: number

  // 5. 优选节点来源池
  poolOfficial: boolean
  officialCount: number
  poolDomain: boolean
  domainCount: number
  poolManual: boolean
  add: string
  addApi: string
  addCsv: string
  poolCountries: string
  dls: number
  maxLatency: number
  maxNodes: number

  // 6. 出站策略、反代池与落地代理
  useBuiltinRelay: boolean
  relayPool: string
  pinnedHosts: string
  proxyMode: ProxyMode
  proxyIp: string
  socks5: string
  httpProxy: string
  nat64: string
  resolvePreferred: boolean
  concurrentDial: boolean
  aggressiveRedial: boolean

  // 7. 性能预算、时序与扩展能力
  dataBudgetMB: number
  dialConnectMs: number
  dialBudgetMs: number
  dohBudgetMs: number
  dialStallMs: number
  relayRedialMax: number
  udpDns: UdpDnsMode
  udpDnsEndpoint: string
  unlockProbe: boolean
}

export interface FreshDeployRequest extends FreshDeployConfig {
  cfToken: string
}

export interface ExportedDeployConfigFile {
  schema: typeof DEPLOY_CONFIG_SCHEMA
  exportedAt: string
  config: FreshDeployConfig
}

/** 所有合法配置键集合（不含 cfToken，用于严格白名单导入/导出） */
const BASE_TEMPLATE: FreshDeployConfig = {
  accountId: '',
  dataPlaneMode: 'pages',
  controlProject: '',
  dataProject: '',
  kvTitle: '',
  dataHost: '',
  panelHost: '',
  xhttpDo: false,

  panelPath: '/',
  panelPassword: '',
  scannerToken: '',
  uuid: '',
  trojanPassword: '',
  wsPath: '/vless',
  trojanPath: '/trojan',
  xhttpPath: '/xhttp',

  enableXhttp: true,
  enableWs: false,
  enableTrojan: false,
  wsIdleTimeoutMs: 120_000,
  xhttpPreset: 'cf-fast',
  xhttpMode: 'stream-one',
  xhttpAlpn: 'h2',
  xhttpXmux: true,
  xhttpMaxConcurrency: '8-16',
  xhttpMaxConnections: '',
  xhttpHMaxRequestTimes: '600-850',
  xhttpHMaxReusableSecs: '1800-3000',
  xhttpKeepAlive: 0,
  xhttpMaxPostBytes: '262144-524288',
  xhttpMinPostIntervalMs: '30-50',
  xhttpPaddingBytes: '100-1000',

  subName: 'CFPilot',
  subDomain: '',
  subVariants: 'vless-xhttp',
  subProtocol: 'vless',
  subTransport: 'xhttp',
  subPorts: '443',
  clientFingerprint: 'chrome',
  subUdp: false,
  ech: false,
  echHost: 'cloudflare-ech.com',
  echDns: '',
  tlsFragment: false,
  tlsFragmentSize: '10-20',
  tlsFragmentDelay: '10-20',
  subToken: 'legacy',
  subTokenTtlDays: 0,

  poolOfficial: true,
  officialCount: 20,
  poolDomain: true,
  domainCount: 10,
  poolManual: true,
  add: '',
  addApi: '',
  addCsv: '',
  poolCountries: '',
  dls: 0,
  maxLatency: 0,
  maxNodes: 0,

  useBuiltinRelay: true,
  relayPool: '',
  pinnedHosts: '',
  proxyMode: 'only',
  proxyIp: '',
  socks5: '',
  httpProxy: '',
  nat64: '',
  resolvePreferred: true,
  concurrentDial: true,
  aggressiveRedial: false,

  dataBudgetMB: 64,
  dialConnectMs: 5000,
  dialBudgetMs: 15_000,
  dohBudgetMs: 1200,
  dialStallMs: 2500,
  relayRedialMax: 2,
  udpDns: 'off',
  udpDnsEndpoint: 'https://dns.google/dns-query',
  unlockProbe: false,
}

export const FRESH_CONFIG_KEYS = Object.keys(BASE_TEMPLATE) as Array<keyof FreshDeployConfig>
const FRESH_CONFIG_KEY_SET = new Set<string>(FRESH_CONFIG_KEYS)

const TOKEN_FORBIDDEN_KEYS = new Set([
  'cftoken',
  'cf_token',
  'token',
  'apitoken',
  'api_token',
  'cloudflare_api_token',
])

/** 生成一份带随机默认凭据与项目名的全新部署初始配置 */
export function createDefaultFreshConfig(): FreshDeployConfig {
  const controlProject = randomWorkerName()
  let dataProject = randomWorkerName()
  while (dataProject === controlProject) dataProject = randomWorkerName()
  return {
    ...BASE_TEMPLATE,
    controlProject,
    dataProject,
    kvTitle: `cfpilot-kv-${Date.now().toString(36)}-${randomAlnum(4)}`,
    panelPath: '/',
    panelPassword: randomPassword(),
    uuid: randomUUID(),
    trojanPassword: randomPassword(),
    wsPath: randomWsPath(),
    trojanPath: '/trojan',
    xhttpPath: '/xhttp',
  }
}

function asBool(value: unknown, fallback: boolean): boolean {
  if (typeof value === 'boolean') return value
  if (typeof value === 'string') {
    const low = value.trim().toLowerCase()
    if (['true', '1', 'yes', 'on'].includes(low)) return true
    if (['false', '0', 'no', 'off'].includes(low)) return false
  }
  if (typeof value === 'number') return value !== 0
  return fallback
}

function asNum(value: unknown, fallback: number): number {
  if (value === undefined || value === null || value === '') return fallback
  const n = Number(value)
  return Number.isFinite(n) ? n : fallback
}

function asStr(value: unknown, fallback: string): string {
  if (value === undefined || value === null) return fallback
  return String(value)
}

/** 将任意输入归一化为合法 FreshDeployConfig（严格过滤 cfToken 等敏感键） */
export function normalizeFreshConfig(
  input: Record<string, unknown>,
  base: FreshDeployConfig = BASE_TEMPLATE
): FreshDeployConfig {
  const out: FreshDeployConfig = { ...base }
  const rec = out as unknown as Record<string, unknown>

  for (const key of FRESH_CONFIG_KEYS) {
    if (!(key in input) || input[key] === undefined || input[key] === null) continue
    const tpl = BASE_TEMPLATE[key]
    if (typeof tpl === 'boolean') {
      rec[key] = asBool(input[key], tpl)
    } else if (typeof tpl === 'number') {
      rec[key] = asNum(input[key], tpl)
    } else {
      rec[key] = asStr(input[key], tpl)
    }
  }

  // 枚举收敛
  out.dataPlaneMode = out.dataPlaneMode === 'workers' ? 'workers' : 'pages'
  if (!['stream-one', 'packet-up', 'stream-up'].includes(out.xhttpMode)) {
    out.xhttpMode = 'stream-one'
  }
  if (!['cf-fast', 'cdn-compat', 'stream-split', 'custom'].includes(out.xhttpPreset)) {
    out.xhttpPreset = 'cf-fast'
  }
  out.xhttpAlpn = out.xhttpAlpn === 'h3' ? 'h3' : 'h2'
  if (!['only', 'global', 'fallback', 'smart'].includes(out.proxyMode)) {
    out.proxyMode = 'only'
  }
  if (!['vless', 'trojan', 'both'].includes(out.subProtocol)) {
    out.subProtocol = 'vless'
  }
  if (!['xhttp', 'ws', 'both'].includes(out.subTransport)) {
    out.subTransport = 'xhttp'
  }
  out.subToken = out.subToken === 'signed' ? 'signed' : 'legacy'
  out.udpDns = out.udpDns === 'doh' ? 'doh' : 'off'

  // 字符串常规修剪（保留多行文本内部换行）
  out.accountId = out.accountId.trim()
  out.controlProject = out.controlProject.trim().toLowerCase()
  out.dataProject = out.dataProject.trim().toLowerCase()
  out.kvTitle = out.kvTitle.trim()
  out.dataHost = out.dataHost.trim().toLowerCase()
  out.panelHost = out.panelHost.trim().toLowerCase()
  out.panelPath = normalizePanelPath(out.panelPath) || '/'
  out.panelPassword = out.panelPassword.trim()
  out.scannerToken = out.scannerToken.trim()
  out.uuid = out.uuid.trim().toLowerCase()
  out.trojanPassword = out.trojanPassword.trim()
  out.wsPath = out.wsPath.trim()
  out.trojanPath = out.trojanPath.trim()
  out.xhttpPath = out.xhttpPath.trim()
  out.subName = out.subName.trim() || 'CFPilot'
  out.subDomain = out.subDomain.trim().toLowerCase()
  out.subPorts = out.subPorts.trim() || '443'
  out.clientFingerprint = out.clientFingerprint.trim().toLowerCase()
  out.echHost = out.echHost.trim() || 'cloudflare-ech.com'
  out.echDns = out.echDns.trim()
  out.udpDnsEndpoint = out.udpDnsEndpoint.trim() || 'https://dns.google/dns-query'

  return out
}

/** 构造导出用 JSON 文件对象（保证绝对不包含 cfToken） */
export function buildExportConfigFile(input: Record<string, unknown>): ExportedDeployConfigFile {
  const cleaned: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(input)) {
    if (TOKEN_FORBIDDEN_KEYS.has(key.toLowerCase())) continue
    if (!FRESH_CONFIG_KEY_SET.has(key)) continue
    cleaned[key] = value
  }
  return {
    schema: DEPLOY_CONFIG_SCHEMA,
    exportedAt: new Date().toISOString(),
    config: normalizeFreshConfig(cleaned),
  }
}

export interface ImportedConfigResult {
  config: Partial<FreshDeployConfig>
  appliedKeys: string[]
  ignoredKeys: string[]
}

/** 解析用户导入的配置 JSON（支持导出包装格式或平铺对象，自动忽略 token 字段） */
export function parseImportedConfig(raw: unknown): ImportedConfigResult {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('导入失败：JSON 顶层必须是对象')
  }
  const obj = raw as Record<string, unknown>
  const source =
    obj.config && typeof obj.config === 'object' && !Array.isArray(obj.config)
      ? (obj.config as Record<string, unknown>)
      : obj

  const appliedKeys: string[] = []
  const ignoredKeys: string[] = []
  const filtered: Record<string, unknown> = {}

  for (const [key, value] of Object.entries(source)) {
    if (TOKEN_FORBIDDEN_KEYS.has(key.toLowerCase())) {
      ignoredKeys.push(key)
      continue
    }
    if (!FRESH_CONFIG_KEY_SET.has(key)) {
      ignoredKeys.push(key)
      continue
    }
    if (value === undefined || value === null) continue
    filtered[key] = value
    appliedKeys.push(key)
  }

  const normalized = normalizeFreshConfig(filtered)
  const partial: Partial<FreshDeployConfig> = {}
  const pRec = partial as unknown as Record<string, unknown>
  const nRec = normalized as unknown as Record<string, unknown>
  for (const key of appliedKeys) {
    pRec[key] = nRec[key]
  }
  return { config: partial, appliedKeys, ignoredKeys }
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const PROJECT_RE = /^[a-z0-9][a-z0-9-]{0,57}$/
const PATH_RE = /^\/[a-zA-Z0-9._~/-]{1,64}$/

/** 校验全新部署请求参数，返回错误列表（为空表示通过） */
export function validateFreshDeployRequest(req: FreshDeployRequest): string[] {
  const errors: string[] = []
  if (!req.cfToken || !req.cfToken.trim()) {
    errors.push('请填写 Cloudflare API Token')
  }
  if (!req.controlProject || !PROJECT_RE.test(req.controlProject)) {
    errors.push('控制面项目名不合法（仅允许小写字母、数字和连字符，1~58 位，且以字母或数字开头）')
  }
  if (!req.dataProject || !PROJECT_RE.test(req.dataProject)) {
    errors.push('数据面名称不合法（仅允许小写字母、数字和连字符，1~58 位，且以字母或数字开头）')
  }
  if (req.controlProject && req.dataProject && req.controlProject === req.dataProject) {
    errors.push('控制面项目名与数据面名称不能相同（必须双面拆分部署）')
  }
  if (!req.kvTitle || req.kvTitle.length > 64) {
    errors.push('KV 命名空间标题不能为空且不超过 64 字符')
  }
  if (!req.panelPassword || req.panelPassword.length < 4) {
    errors.push('面板登录密码至少 4 位')
  }
  if (req.panelPath !== '/' && !/^\/[a-z0-9][a-z0-9-]{0,63}$/.test(req.panelPath)) {
    errors.push('面板路径需为 / 或单段小写路径（例如 /my-panel）')
  }
  if (!UUID_RE.test(req.uuid)) {
    errors.push('UUID 必须是标准 36 位格式（例如 xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx）')
  }
  if (!req.trojanPassword || /[:\s]/.test(req.trojanPassword)) {
    errors.push('Trojan 密码不能为空且不能包含空格或冒号')
  }
  for (const [label, p] of [
    ['WS 路径', req.wsPath],
    ['Trojan 路径', req.trojanPath],
    ['XHTTP 路径', req.xhttpPath],
  ] as const) {
    if (!p || !PATH_RE.test(p)) {
      errors.push(`${label} 必须以 / 开头且仅包含合法 URL 路径字符（收到：${JSON.stringify(p)}）`)
    }
  }
  if (!req.enableXhttp && !req.enableWs && !req.enableTrojan) {
    errors.push('至少需要启用一个入站协议（XHTTP / WS / Trojan）')
  }

  let normDataHost = ''
  try {
    normDataHost = normalizeDataHost(req.dataHost)
    if (req.dataPlaneMode === 'workers' && !normDataHost) {
      errors.push('Workers 数据面模式必须填写数据面自定义域名（workers.dev 无法直接作为节点域名）')
    }
  } catch (err) {
    errors.push(err instanceof Error ? err.message : String(err))
  }

  let normPanelHost = ''
  try {
    normPanelHost = normalizePanelHost(req.panelHost)
  } catch (err) {
    errors.push(err instanceof Error ? err.message : String(err))
  }

  if (normDataHost && normPanelHost && normDataHost === normPanelHost) {
    errors.push('控制面自定义域名与数据面自定义域名不能相同')
  }

  return errors
}

/**
 * 构造写入 KV `CONFIG` 键的完整初始化 UserConfig 对象。
 *
 * 注意：relayPool 若留空则不写入该键，让 worker-core 保留出厂默认反代池；
 * 若用户显式填写了自定义反代入口，则写入 KV（在内核中严格优先于内置表）。
 */
export function buildInitialKvConfig(cfg: FreshDeployConfig): Record<string, unknown> {
  const out: Record<string, unknown> = {
    uuid: cfg.uuid,
    trojanPassword: cfg.trojanPassword,
    wsPath: cfg.wsPath,
    trojanPath: cfg.trojanPath,
    xhttpPath: cfg.xhttpPath,
    xhttpMode: cfg.xhttpMode,
    xhttpPreset: cfg.xhttpPreset,
    xhttpAlpn: cfg.xhttpAlpn,
    xhttpXmux: cfg.xhttpXmux,
    xhttpMaxConcurrency: cfg.xhttpMaxConcurrency,
    xhttpMaxConnections: cfg.xhttpMaxConnections,
    xhttpHMaxRequestTimes: cfg.xhttpHMaxRequestTimes,
    xhttpHMaxReusableSecs: cfg.xhttpHMaxReusableSecs,
    xhttpKeepAlive: cfg.xhttpKeepAlive,
    xhttpMaxPostBytes: cfg.xhttpMaxPostBytes,
    xhttpMinPostIntervalMs: cfg.xhttpMinPostIntervalMs,
    xhttpPaddingBytes: cfg.xhttpPaddingBytes,
    add: cfg.add,
    addApi: cfg.addApi,
    addCsv: cfg.addCsv,
    poolOfficial: cfg.poolOfficial,
    officialCount: cfg.officialCount,
    poolDomain: cfg.poolDomain,
    domainCount: cfg.domainCount,
    poolManual: cfg.poolManual,
    poolCountries: cfg.poolCountries,
    dls: cfg.dls,
    maxLatency: cfg.maxLatency,
    maxNodes: cfg.maxNodes,
    proxyIp: cfg.proxyIp,
    socks5: cfg.socks5,
    httpProxy: cfg.httpProxy,
    proxyMode: cfg.proxyMode,
    nat64: cfg.nat64,
    concurrentDial: cfg.concurrentDial,
    dataBudgetMB: cfg.dataBudgetMB,
    dialConnectMs: cfg.dialConnectMs,
    dialBudgetMs: cfg.dialBudgetMs,
    dohBudgetMs: cfg.dohBudgetMs,
    dialStallMs: cfg.dialStallMs,
    relayRedialMax: cfg.relayRedialMax,
    resolvePreferred: cfg.resolvePreferred,
    aggressiveRedial: cfg.aggressiveRedial,
    pinnedHosts: cfg.pinnedHosts,
    useBuiltinRelay: cfg.useBuiltinRelay,
    enableWs: cfg.enableWs,
    wsIdleTimeoutMs: cfg.wsIdleTimeoutMs,
    enableTrojan: cfg.enableTrojan,
    enableXhttp: cfg.enableXhttp,
    subDomain: cfg.subDomain,
    subProtocol: cfg.subProtocol,
    subTransport: cfg.subTransport,
    subVariants: cfg.subVariants,
    subName: cfg.subName,
    subPorts: cfg.subPorts,
    clientFingerprint: cfg.clientFingerprint,
    ech: cfg.ech,
    echHost: cfg.echHost,
    echDns: cfg.echDns,
    subUdp: cfg.subUdp,
    tlsFragment: cfg.tlsFragment,
    tlsFragmentSize: cfg.tlsFragmentSize,
    tlsFragmentDelay: cfg.tlsFragmentDelay,
    subToken: cfg.subToken,
    subTokenTtlDays: cfg.subTokenTtlDays,
    unlockProbe: cfg.unlockProbe,
    udpDns: cfg.udpDns,
    udpDnsEndpoint: cfg.udpDnsEndpoint,
  }
  if (cfg.relayPool.trim()) {
    out.relayPool = cfg.relayPool.trim()
  }
  return out
}

/** 构造控制面 Pages 环境变量 */
export function buildControlEnvVars(
  cfg: FreshDeployConfig,
  effectiveDataHost: string
): Record<string, { value: string }> {
  const vars: Record<string, { value: string }> = {
    PANEL_PATH: { value: cfg.panelPath },
    PANEL_PASSWORD: { value: cfg.panelPassword },
    DATA_HOST: { value: effectiveDataHost },
    UUID: { value: cfg.uuid },
    TROJAN_PASSWORD: { value: cfg.trojanPassword },
    WS_PATH: { value: cfg.wsPath },
    PATH: { value: cfg.wsPath },
  }
  if (cfg.scannerToken) {
    vars.SCANNER_TOKEN = { value: cfg.scannerToken }
  }
  return vars
}

/** 构造数据面 Pages 环境变量（作为 KV 之外的兜底注入） */
export function buildDataEnvVars(cfg: FreshDeployConfig): Record<string, { value: string }> {
  return {
    UUID: { value: cfg.uuid },
    TROJAN_PASSWORD: { value: cfg.trojanPassword },
    WS_PATH: { value: cfg.wsPath },
    PATH: { value: cfg.wsPath },
    ENABLE_WS: { value: String(cfg.enableWs) },
    ENABLE_TROJAN: { value: String(cfg.enableTrojan) },
    ENABLE_XHTTP: { value: String(cfg.enableXhttp) },
    RESOLVE_PREFERRED: { value: String(cfg.resolvePreferred) },
    USE_BUILTIN_RELAY: { value: String(cfg.useBuiltinRelay) },
  }
}

/** 构造数据面 Workers 脚本绑定（KV + 核心环境变量 + 可选 XHTTP DO） */
export function buildDataWorkersBindings(
  cfg: FreshDeployConfig,
  kvNamespaceId: string
): ScriptBinding[] {
  const envVars = buildDataEnvVars(cfg)
  const out: ScriptBinding[] = [
    { type: 'kv_namespace', name: 'KV', namespace_id: kvNamespaceId },
    { type: 'kv_namespace', name: 'K', namespace_id: kvNamespaceId },
  ]
  for (const [name, item] of Object.entries(envVars)) {
    out.push({ type: 'plain_text', name, text: item.value })
  }
  if (cfg.xhttpDo) {
    out.push({
      type: 'durable_object_namespace',
      name: XHTTP_DO_BINDING,
      class_name: XHTTP_DO_CLASS,
    })
  }
  return out
}
