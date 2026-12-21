/**
 * cfpilot deploy —— 启动本地 Web 全新部署控制台
 *
 * 仅支持全新部署（每次新建独立 KV + 数据面 + 控制面）；
 * 同时保留 listKvInstances / resolveDeployAccount 供 `cfpilot status` 与账号查询复用。
 */

import { flagBool, flagNumber, flagString, type ParsedArgs } from '../shared/args'
import { CloudflareClient } from './cf-api'
import { checkKvInAccount, findAccountByKv } from './account-resolve'
import { listCfPilotNamespaces } from './pages-deploy'
import { pickActivePagesDomain } from './domain'
import { extractBuildVersion, loadBuiltinBundle } from './kernel-remote'
import { DEPLOY_HELP } from './help'
import { openBrowserUrl, startDeployWebServer } from './web-server'
import { VERSION } from '../shared/version'

async function readLocalBuild(): Promise<string> {
  try {
    return extractBuildVersion(await loadBuiltinBundle('control.js'))
  } catch {
    return ''
  }
}

export async function listKvInstances(client: CloudflareClient, accountId: string): Promise<void> {
  const namespaces = await client.listKvNamespaces(accountId)
  process.stdout.write(`账号下共 ${namespaces.length} 个 KV 命名空间：\n`)
  const allInstances = await listCfPilotNamespaces(client, accountId, { includeOrphaned: true })
  const instances = allInstances.filter((i) => !i.orphaned)
  const orphaned = allInstances.filter((i) => i.orphaned)

  const localBuild = await readLocalBuild()

  for (const ns of namespaces) {
    const instance = allInstances.find((i) => i.id === ns.id)
    if (instance && !instance.orphaned) {
      let controlHost = instance.manifest.controlSubdomain
      let controlPending = ''
      try {
        const records = await client.listPagesDomainRecords(accountId, instance.manifest.controlProject)
        const picked = pickActivePagesDomain(records)
        if (picked.status === 'active' && picked.host) {
          controlHost = picked.host
        } else if (picked.host) {
          controlPending = `（自定义域名 ${picked.host} ${picked.status || '待生效'}）`
        }
      } catch {
        /* 读不到就显示清单里的生产域名，不影响其它信息 */
      }
      const online = instance.manifest.kernelVersion?.trim() || '未知'
      const onlineBuild = instance.manifest.build?.trim() || ''
      const updatable = Boolean(localBuild && onlineBuild !== localBuild)
      const verdict = updatable ? '本地内核较新' : '与本地构建一致'
      const doTag = instance.manifest.xhttpDo ? ' ｜ XHTTP DO：已启用' : ''
      process.stdout.write(
        `  ● ${ns.id}  ${ns.title}\n` +
          `      实例：控制面 ${instance.manifest.controlProject} / 数据面 ${instance.manifest.dataProject}${doTag}\n` +
          `      域名：${controlHost}${controlPending} / ${instance.manifest.dataSubdomain}\n` +
          `      部署于 ${instance.manifest.at}，版本 ${onlineBuild || '未知'}\n` +
          `      内核：线上 ${online}（${onlineBuild || '未知'}）｜ 本地构建 ${VERSION}（${localBuild || '未知'}）${verdict}\n`
      )
    } else if (instance && instance.orphaned) {
      process.stdout.write(
        `  ◌ ${ns.id}  ${ns.title}  （残留 KV：控制面 ${instance.manifest.controlProject} / 数据面 ${instance.manifest.dataProject} 已在 Cloudflare 删除）\n`
      )
    } else {
      process.stdout.write(`  ○ ${ns.id}  ${ns.title}  （不含 CFPilot 实例）\n`)
    }
  }

  const orphanHint =
    orphaned.length > 0
      ? `（另有 ${orphaned.length} 个已删除项目的残留 KV，可在 Cloudflare 控制台 → 存储和数据库 → KV 中手动清理）`
      : ''
  process.stdout.write(
    `\n共 ${instances.length} 个在线 CFPilot 实例${orphanHint}。\n` +
      '全新部署新实例：cfpilot deploy\n'
  )
}

export interface AccountResolution {
  ok: boolean
  accountId: string
  accountName: string
  source: 'flag' | 'kv-lookup' | 'first'
  message: string
}

/**
 * 确定目标账号（保持与多账户隔离回归测试兼容）。
 */
export async function resolveDeployAccount(
  client: CloudflareClient,
  options: { accountFlag?: string; kvId?: string; ignoreKv?: boolean }
): Promise<AccountResolution> {
  const accountFlag = (options.accountFlag ?? '').trim()
  const kvId = options.ignoreKv ? '' : (options.kvId ?? '').trim()

  if (accountFlag) {
    if (kvId) {
      const check = await checkKvInAccount(client, accountFlag, kvId)
      if (check === 'no') {
        return {
          ok: false,
          accountId: '',
          accountName: '',
          source: 'flag',
          message:
            `✗ 指定的 KV（${kvId}）不属于账号 ${accountFlag}\n` +
            '  → 请核对 --account 与 --kv，避免跨账号操作。\n',
        }
      }
      if (check === 'unknown') {
        return {
          ok: true,
          accountId: accountFlag,
          accountName: accountFlag,
          source: 'flag',
          message: `· 未能确认 KV ${kvId} 是否属于该账号（读取 KV 列表失败），继续\n`,
        }
      }
    }
    return {
      ok: true,
      accountId: accountFlag,
      accountName: accountFlag,
      source: 'flag',
      message: `使用账号：${accountFlag}\n`,
    }
  }

  const accounts = await client.listAccounts()
  if (accounts.length === 0) {
    return {
      ok: false,
      accountId: '',
      accountName: '',
      source: 'first',
      message: '✗ 该 Token 没有可访问的账号\n',
    }
  }

  if (kvId) {
    const { owner, unreadable } = await findAccountByKv(client, accounts, kvId)
    if (!owner) {
      const names = accounts.map((a) => a.name).join('、')
      return {
        ok: false,
        accountId: '',
        accountName: '',
        source: 'kv-lookup',
        message:
          unreadable > 0
            ? `✗ 无法确定 KV ${kvId} 属于哪个账号（${names}；其中 ${unreadable} 个账号的 KV 列表读取失败）\n` +
              '  → 请用 --account <账号ID> 与 --kv <KV ID> 一起指定\n'
            : `✗ KV ${kvId} 不属于该 Token 的任何账号（${names}）\n` +
              '  → 请用 --account <账号ID> 与 --kv <KV ID> 一起指定\n',
      }
    }
    return {
      ok: true,
      accountId: owner.id,
      accountName: owner.name,
      source: 'kv-lookup',
      message: `使用账号：${owner.name}（${owner.id}，由 --kv 反查）\n`,
    }
  }

  return {
    ok: true,
    accountId: accounts[0]!.id,
    accountName: accounts[0]!.name,
    source: 'first',
    message: `使用账号：${accounts[0]!.name}（${accounts[0]!.id}）\n`,
  }
}

export async function runDeployCommand(args: ParsedArgs): Promise<void> {
  if (flagBool(args, 'h') || flagBool(args, 'help')) {
    process.stdout.write(DEPLOY_HELP)
    return
  }

  // --list-kv：保留便捷只读查询
  if (flagBool(args, 'list-kv')) {
    const token = flagString(args, 'token') || process.env.CLOUDFLARE_API_TOKEN || ''
    if (!token) {
      process.stderr.write('缺少 --token 参数（或设置 CLOUDFLARE_API_TOKEN）\n')
      process.exitCode = 1
      return
    }
    const client = new CloudflareClient({ token })
    const res = await resolveDeployAccount(client, {
      accountFlag: flagString(args, 'account') || '',
      ignoreKv: true,
    })
    if (!res.ok) {
      process.stderr.write(res.message)
      process.exitCode = 1
      return
    }
    process.stdout.write(res.message)
    await listKvInstances(client, res.accountId)
    return
  }

  const hasPort = args.flags.port !== undefined && args.flags.port !== true && String(args.flags.port).trim() !== ''
  const port = hasPort ? flagNumber(args, 'port', 18787) : undefined
  if (port !== undefined && (!Number.isInteger(port) || port < 0 || port > 65535)) {
    process.stderr.write(`✗ --port 必须是 0~65535 的整数，收到：${String(args.flags.port)}\n`)
    process.exitCode = 1
    return
  }
  const noOpen = flagBool(args, 'no-open')

  const handle = await startDeployWebServer({ port })
  const localBuild = await readLocalBuild()

  process.stdout.write(
    `\n╔══════════════════════════════════════════════════════════╗\n` +
      `║  CFPilot v${VERSION} // 全新部署 Web 控制台               ║\n` +
      `╚══════════════════════════════════════════════════════════╝\n` +
      `  访问地址：${handle.url}\n` +
      `  内置内核：v${VERSION}（${localBuild || 'local'}）\n` +
      `  部署模式：仅全新部署（独立 KV + 双面拆分 + 非阻塞域名绑定）\n` +
      `  安全提示：仅监听 127.0.0.1；CF Token 不落盘、不写入导出 JSON\n` +
      `\n  按 Ctrl+C 停止本地部署服务。\n\n`
  )

  if (!noOpen) {
    openBrowserUrl(handle.url)
  }

  await new Promise<void>((resolve) => {
    const shutdown = (): void => {
      process.off('SIGINT', shutdown)
      process.off('SIGTERM', shutdown)
      process.stdout.write('\n正在停止 CFPilot 部署控制台…\n')
      void handle.close().finally(resolve)
    }
    process.once('SIGINT', shutdown)
    process.once('SIGTERM', shutdown)
  })
}
