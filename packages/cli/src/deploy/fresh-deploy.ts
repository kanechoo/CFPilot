/**
 * 全新部署引擎（仅全新部署，不支持更新；域名绑定非阻塞）。
 *
 * 设计原则：
 *   1. 每次调用都创建全新 KV、全新数据面与全新控制面，把所有初始化参数完整写入 KV(CONFIG) 与环境变量；
 *   2. 数据面 / 控制面自定义域名绑定时，先做 Zone 归属与冲突预检，再调用 Cloudflare 绑定 API + 创建 CNAME；
 *      **只要 Cloudflare API 未报错即视为成功**，不再阻塞轮询等待 180s DNS/SSL 生效；
 *   3. 实时通过 onEvent 推送结构化步骤与日志，供本地 Web 控制台流式展示。
 */
import { CloudflareClient, type CloudflareZone, type PagesDeployment } from './cf-api'
import {
  ensurePagesCnameRecord,
  ensurePagesDomainBinding,
  ensureWorkerDomainBinding,
  normalizeDataHost,
  normalizePanelHost,
  resolveDataHostZone,
} from './domain'
import {
  assertDataCodeSupportsXhttpDo,
  deployXhttpDoHostWorker,
  findControlHostClash,
  findNodeHostClash,
  preflightWorkersDataPlane,
  WORKERS_COMPAT_DATE,
  XHTTP_DO_BINDING,
  XHTTP_DO_CLASS,
  xhttpDoExports,
} from './workers-deploy'
import { extractBuildVersion, loadBuiltinBundle } from './kernel-remote'
import { MANIFEST_KEY, type DeployManifest } from './pages-deploy'
import {
  buildControlEnvVars,
  buildDataEnvVars,
  buildDataWorkersBindings,
  buildInitialKvConfig,
  normalizeFreshConfig,
  validateFreshDeployRequest,
  type FreshDeployRequest,
} from './fresh-config'
import { VERSION } from '../shared/version'

export type DeployEvent =
  | { type: 'step'; index: number; total: number; title: string }
  | { type: 'log'; message: string }
  | { type: 'warn'; message: string }
  | { type: 'done'; result: FreshDeployResult }
  | { type: 'error'; message: string }

export interface FreshDeployResult {
  success: true
  accountId: string
  accountName: string
  kvNamespaceId: string
  kvTitle: string
  dataPlaneMode: 'pages' | 'workers'
  controlProject: string
  dataProject: string
  xhttpDo: boolean
  xhttpDoWorker: string
  controlHost: string
  controlSubdomain: string
  panelPath: string
  panelUrl: string
  panelFallbackUrl: string
  panelPassword: string
  dataHost: string
  dataSubdomain: string
  subUrl: string
  subFallbackUrl: string
  uuid: string
  trojanPassword: string
  wsPath: string
  trojanPath: string
  xhttpPath: string
  build: string
  kernelVersion: string
  domainAsyncNotice: boolean
  warnings: string[]
}

export interface FreshDeployOptions {
  /** 测试可注入自定义产物，省略时自动加载本地内置 control.js / dataplane.js */
  bundles?: { control: string; data: string }
  /** Pages Direct Upload 完成等待配置（默认 60s / 1.5s，仅等上传部署状态，不等 DNS/SSL） */
  pagesWait?: { timeoutMs?: number; intervalMs?: number }
  /** 实时事件回调（Web 控制台用于 NDJSON 流式推送） */
  onEvent?: (event: DeployEvent) => void
}

async function waitPagesUploadReady(
  client: CloudflareClient,
  accountId: string,
  project: string,
  opts: { timeoutMs: number; intervalMs: number },
  log: (m: string) => void
): Promise<PagesDeployment | null> {
  const deadline = Date.now() + opts.timeoutMs
  for (;;) {
    let list: PagesDeployment[]
    try {
      list = await client.getPagesDeployments(accountId, project)
    } catch (err) {
      log(`· 查询 ${project} 上传状态失败（跳过等待）：${err instanceof Error ? err.message : String(err)}`)
      return null
    }
    const latest = list[0]
    if (!latest) return null
    const stage = latest.latest_stage
    if (stage?.status === 'success' || stage?.status === 'failure' || stage?.status === 'canceled') {
      return latest
    }
    if (Date.now() >= deadline) {
      log(`· ${project} 上传仍在收尾中，继续执行后续步骤`)
      return latest
    }
    await new Promise((r) => setTimeout(r, opts.intervalMs))
  }
}

function buildPanelUrl(host: string, panelPath: string): string {
  const p = panelPath === '/' ? '/' : panelPath
  return `https://${host}${p}`
}

/** 执行一次完整全新部署 */
export async function runFreshDeploy(
  rawRequest: FreshDeployRequest,
  options: FreshDeployOptions = {}
): Promise<FreshDeployResult> {
  const emit = options.onEvent ?? (() => {})
  const warnings: string[] = []
  const log = (message: string): void => emit({ type: 'log', message })
  const warn = (message: string): void => {
    warnings.push(message)
    emit({ type: 'warn', message })
  }
  const TOTAL_STEPS = 6
  const step = (index: number, title: string): void => {
    emit({ type: 'step', index, total: TOTAL_STEPS, title })
    log(`\n[${index}/${TOTAL_STEPS}] ${title}`)
  }

  // 归一化 + 参数校验
  const normalizedConfig = normalizeFreshConfig(rawRequest as unknown as Record<string, unknown>)
  const req: FreshDeployRequest = {
    ...normalizedConfig,
    cfToken: String(rawRequest.cfToken ?? '').trim(),
  }

  const problems = validateFreshDeployRequest(req)
  if (problems.length > 0) {
    throw new Error(`部署参数校验失败：\n- ${problems.join('\n- ')}`)
  }

  const client = new CloudflareClient({ token: req.cfToken })

  /* ==================== 步骤 1：加载内核 & 校验账号/域名 ==================== */
  step(1, '加载本地内核并预检账号与域名')

  const bundles = options.bundles
    ? { control: options.bundles.control, data: options.bundles.data, source: '自定义产物' }
    : {
        control: await loadBuiltinBundle('control.js'),
        data: await loadBuiltinBundle('dataplane.js'),
        source: '内置内核',
      }
  const build = extractBuildVersion(bundles.control) || ''
  log(`· 内核已就绪（${bundles.source}，版本 ${VERSION}，指纹 ${build || '未知'}）`)

  if (req.xhttpDo) {
    assertDataCodeSupportsXhttpDo(bundles.data)
  }

  // 解析目标账号
  const accounts = await client.listAccounts()
  if (accounts.length === 0) {
    throw new Error('该 API Token 下没有可访问的 Cloudflare 账号，请检查 Account Settings: Read 权限')
  }
  let account = req.accountId ? accounts.find((a) => a.id === req.accountId) : accounts[0]
  if (!account) {
    if (req.accountId) {
      account = { id: req.accountId, name: req.accountId }
    } else {
      account = accounts[0]!
    }
  }
  const accountId = account.id
  const accountName = account.name
  log(`· 目标账号：${accountName}（${accountId}）`)

  // 自定义域名预检（在创建任何云端资源之前完成，失败即零残留退出）
  const dataHost = normalizeDataHost(req.dataHost)
  const panelHost = normalizePanelHost(req.panelHost)

  let dataZone: CloudflareZone | null = null
  if (dataHost) {
    dataZone = (await resolveDataHostZone(client, dataHost, log)).zone
    const clash = await findNodeHostClash(client, accountId, req.controlProject, req.dataProject, dataHost)
    if (clash) throw new Error(clash)
  }

  let panelZone: CloudflareZone | null = null
  if (panelHost) {
    panelZone = (await resolveDataHostZone(client, panelHost, log)).zone
    const clash = await findControlHostClash(client, accountId, req.controlProject, req.dataProject, panelHost)
    if (clash) throw new Error(clash)
  }

  if (req.dataPlaneMode === 'workers') {
    await preflightWorkersDataPlane(client, accountId, log, warnings)
  }

  /* ==================== 步骤 2：创建全新 KV 并写入初始配置 ==================== */
  step(2, '创建独立 KV 命名空间并写入全套初始参数')

  const ns = await client.createKvNamespace(accountId, req.kvTitle)
  const kvNamespaceId = ns.id
  log(`✅ 已创建 KV 命名空间：${req.kvTitle}（${kvNamespaceId}）`)

  const initialKvConfig = buildInitialKvConfig(req)
  await client.setKvValue(accountId, kvNamespaceId, 'CONFIG', JSON.stringify(initialKvConfig))
  log(`✅ 已写入全量初始化 CONFIG（${Object.keys(initialKvConfig).length} 项参数立即生效）`)

  /* ==================== 步骤 3：部署数据面 ==================== */
  step(
    3,
    req.dataPlaneMode === 'workers'
      ? `部署数据面（Workers：${req.dataProject}）`
      : `部署数据面（Pages：${req.dataProject}）`
  )

  const pagesWait = {
    timeoutMs: options.pagesWait?.timeoutMs ?? 60_000,
    intervalMs: options.pagesWait?.intervalMs ?? 1500,
  }

  let dataSubdomain = ''
  let effectiveDataHost = ''
  let xhttpDoWorker = ''
  let domainAsyncNotice = false

  if (req.dataPlaneMode === 'workers') {
    const bindings = buildDataWorkersBindings(req, kvNamespaceId)
    log(
      `· 上传 Worker 脚本 ${req.dataProject}（compatibility_date=${WORKERS_COMPAT_DATE}` +
        `${req.xhttpDo ? `，含 XHTTP DO: ${XHTTP_DO_CLASS}` : ''}）…`
    )
    await client.uploadScript(accountId, req.dataProject, {
      mainModule: 'worker.js',
      code: bundles.data,
      compatibilityDate: WORKERS_COMPAT_DATE,
      bindings,
      ...(req.xhttpDo ? { doExports: xhttpDoExports() } : {}),
    })
    log(`✅ 数据面 Worker ${req.dataProject} 已上传`)

    // 绑定自定义域名：只要 CF API 不报错即视为成功，不做阻塞轮询！
    await ensureWorkerDomainBinding(client, accountId, {
      host: dataHost,
      service: req.dataProject,
      zoneId: dataZone!.id,
      log,
    })
    domainAsyncNotice = true
    effectiveDataHost = dataHost
    dataSubdomain = dataHost
    log(`✅ 数据面域名 ${dataHost} 已提交 Cloudflare 绑定（证书与路由将由 CF 异步生效）`)

    // 尽力关闭 workers.dev 路由，避免暴露默认子域（失败仅告警，不阻断）
    try {
      await client.putScriptSubdomain(accountId, req.dataProject, false, false)
      log('  · 已关闭默认 workers.dev 路由')
    } catch (err) {
      warn(`关闭 workers.dev 路由失败（不影响自定义域名）：${err instanceof Error ? err.message : String(err)}`)
    }
  } else {
    // Pages 数据面
    let doNamespaceId = ''
    if (req.xhttpDo) {
      const doWorkerName = `${req.dataProject}-xhttp-do`.slice(0, 58)
      const doBindings = buildDataWorkersBindings({ ...req, xhttpDo: true }, kvNamespaceId)
      const hosted = await deployXhttpDoHostWorker({
        client,
        accountId,
        workerName: doWorkerName,
        code: bundles.data,
        bindings: doBindings,
        log,
      })
      xhttpDoWorker = hosted.workerName
      doNamespaceId = hosted.namespaceId
    }

    const dataProjectInfo = await client.createPagesProject(accountId, {
      name: req.dataProject,
      productionBranch: 'main',
    })
    dataSubdomain = dataProjectInfo.subdomain || `${req.dataProject}.pages.dev`
    log(`✅ 已创建数据面 Pages 项目：${req.dataProject}（${dataSubdomain}）`)

    await client.updatePagesDeploymentConfig(accountId, req.dataProject, {
      kv_namespaces: {
        KV: { namespace_id: kvNamespaceId },
        K: { namespace_id: kvNamespaceId },
      },
      env_vars: buildDataEnvVars(req),
      ...(doNamespaceId
        ? { durable_object_namespaces: { [XHTTP_DO_BINDING]: { namespace_id: doNamespaceId } } }
        : {}),
    })
    log(`✅ 数据面已配置 KV 与环境变量${doNamespaceId ? `（含 ${XHTTP_DO_BINDING} DO 绑定）` : ''}`)

    await client.deployPagesWorker(accountId, req.dataProject, { code: bundles.data, branch: 'main' })
    const dep = await waitPagesUploadReady(client, accountId, req.dataProject, pagesWait, log)
    if (dep?.latest_stage?.status === 'failure') {
      throw new Error(`数据面 Pages（${req.dataProject}）部署失败，请检查账号状态或稍后重试`)
    }
    log(`✅ 数据面 Pages 代码已发布：https://${dataSubdomain}`)

    if (dataHost) {
      await ensurePagesDomainBinding(client, accountId, {
        host: dataHost,
        project: req.dataProject,
        log,
      })
      await ensurePagesCnameRecord(client, dataZone, dataHost, dataSubdomain, log, warnings)
      domainAsyncNotice = true
      effectiveDataHost = dataHost
      log(`✅ 数据面自定义域名 ${dataHost} 已提交 Cloudflare 绑定（证书将由 CF 异步生效）`)
    } else {
      effectiveDataHost = dataSubdomain
    }
  }

  /* ==================== 步骤 4：部署控制面（Pages） ==================== */
  step(4, `部署控制面（Pages：${req.controlProject}，DATA_HOST=${effectiveDataHost}）`)

  const controlProjectInfo = await client.createPagesProject(accountId, {
    name: req.controlProject,
    productionBranch: 'main',
  })
  const controlSubdomain = controlProjectInfo.subdomain || `${req.controlProject}.pages.dev`
  log(`✅ 已创建控制面 Pages 项目：${req.controlProject}（${controlSubdomain}）`)

  await client.updatePagesDeploymentConfig(accountId, req.controlProject, {
    kv_namespaces: {
      KV: { namespace_id: kvNamespaceId },
      K: { namespace_id: kvNamespaceId },
    },
    env_vars: buildControlEnvVars(req, effectiveDataHost),
  })
  log(`✅ 控制面已配置 KV 与环境变量（DATA_HOST=${effectiveDataHost}，PANEL_PATH=${req.panelPath}）`)

  await client.deployPagesWorker(accountId, req.controlProject, { code: bundles.control, branch: 'main' })
  const ctrlDep = await waitPagesUploadReady(client, accountId, req.controlProject, pagesWait, log)
  if (ctrlDep?.latest_stage?.status === 'failure') {
    throw new Error(`控制面 Pages（${req.controlProject}）部署失败，请检查账号状态或稍后重试`)
  }
  log(`✅ 控制面 Pages 代码已发布：https://${controlSubdomain}`)

  /* ==================== 步骤 5：绑定控制面自定义域名（可选，非阻塞） ==================== */
  step(5, panelHost ? `绑定控制面自定义域名（${panelHost}）` : '跳过控制面自定义域名（使用默认 pages.dev）')

  let effectiveControlHost = controlSubdomain
  if (panelHost) {
    await ensurePagesDomainBinding(client, accountId, {
      host: panelHost,
      project: req.controlProject,
      log,
    })
    await ensurePagesCnameRecord(client, panelZone, panelHost, controlSubdomain, log, warnings)
    domainAsyncNotice = true
    effectiveControlHost = panelHost
    log(`✅ 控制面自定义域名 ${panelHost} 已提交 Cloudflare 绑定（证书将由 CF 异步生效）`)
  }

  /* ==================== 步骤 6：写入部署清单并汇总结果 ==================== */
  step(6, '写入部署清单并汇总结果')

  const manifest: DeployManifest = {
    v: 1,
    kvNamespaceId,
    controlProject: req.controlProject,
    dataProject: req.dataProject,
    controlSubdomain,
    dataSubdomain: effectiveDataHost,
    dataCustomDomain: dataHost || '',
    phase: 'ready',
    controlCustomDomain: panelHost || '',
    dataPlaneMode: req.dataPlaneMode,
    xhttpDo: req.xhttpDo,
    xhttpDoWorker,
    build,
    kernelVersion: VERSION,
    at: new Date().toISOString(),
    credentials: {
      panelPath: req.panelPath,
      panelPassword: req.panelPassword,
      uuid: req.uuid,
      trojanPassword: req.trojanPassword,
      wsPath: req.wsPath,
    },
  }
  try {
    await client.setKvValue(accountId, kvNamespaceId, MANIFEST_KEY, JSON.stringify(manifest))
    log('✅ 已写入 CFP_DEPLOY_MANIFEST（支持 cfpilot status 查看实例状态）')
  } catch (err) {
    warn(`写入部署清单失败（不影响服务运行）：${err instanceof Error ? err.message : String(err)}`)
  }

  const result: FreshDeployResult = {
    success: true,
    accountId,
    accountName,
    kvNamespaceId,
    kvTitle: req.kvTitle,
    dataPlaneMode: req.dataPlaneMode,
    controlProject: req.controlProject,
    dataProject: req.dataProject,
    xhttpDo: req.xhttpDo,
    xhttpDoWorker,
    controlHost: effectiveControlHost,
    controlSubdomain,
    panelPath: req.panelPath,
    panelUrl: buildPanelUrl(effectiveControlHost, req.panelPath),
    panelFallbackUrl: buildPanelUrl(controlSubdomain, req.panelPath),
    panelPassword: req.panelPassword,
    dataHost: effectiveDataHost,
    dataSubdomain,
    subUrl: `https://${effectiveControlHost}/sub/${req.uuid}`,
    subFallbackUrl: `https://${controlSubdomain}/sub/${req.uuid}`,
    uuid: req.uuid,
    trojanPassword: req.trojanPassword,
    wsPath: req.wsPath,
    trojanPath: req.trojanPath,
    xhttpPath: req.xhttpPath,
    build,
    kernelVersion: VERSION,
    domainAsyncNotice,
    warnings,
  }

  log('\n🎉 全新部署全部完成！')
  emit({ type: 'done', result })
  return result
}
