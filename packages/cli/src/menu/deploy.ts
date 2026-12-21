/**
 * 部署与 Token 检查菜单（全新 Web 部署版）
 */

import { status } from './ui'
import { resolveToken } from './store'
import { checkTokenPermissions, renderTokenCheck } from '../deploy/token-check'
import { runDeployCommand } from '../deploy/command'

/** 启动本地 Web 全新部署控制台（与 `cfpilot deploy` 完全一致） */
export async function menuDeployWeb(): Promise<void> {
  await runDeployCommand({ command: 'deploy', flags: {}, positionals: [] })
}

/** 交互式 Token 权限检查 */
export async function menuTokenCheck(): Promise<void> {
  const token = resolveToken()
  if (!token) {
    status('warn', '尚未配置 API Token')
    status('info', '请先到「配置」菜单设置，或运行 cfpilot token --check --token <TOKEN>')
    return
  }
  status('info', '正在探测 API Token 权限…')
  const result = await checkTokenPermissions({ token })
  process.stdout.write('\n' + renderTokenCheck(result) + '\n')
}
