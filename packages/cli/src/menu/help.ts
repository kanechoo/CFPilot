/**
 * 帮助菜单（极简部署版）
 */

import { c, box, rule } from './ui'
import { NAME, VERSION } from '../shared/version'

export async function menuHelp(): Promise<void> {
  box(`${NAME} 帮助`, [`v${VERSION}`])
  process.stdout.write('\n')

  const sections: Array<[string, string[]]> = [
    [
      '常用子命令',
      [
        `${c.cyan('cfpilot')}                       进菜单`,
        `${c.cyan('cfpilot deploy')}                双面部署（控制面 Pages + 数据面 Pages/Workers）`,
        `${c.cyan('cfpilot status')}                查看实例状态`,
        `${c.cyan('cfpilot token --check')}         检查 Token 权限`,
        `${c.cyan('cfpilot config')}                查看/修改配置`,
      ],
    ],
    [
      '部署常用参数',
      [
        `${c.gray('--token')} <TOKEN>               API Token`,
        `${c.gray('--data-plane')} <pages|workers>  数据面形态（控制面固定 Pages）`,
        `${c.gray('--data-host')} <域名>            数据面自定义域名（workers 必填）`,
        `${c.gray('--panel-host')} <域名>           控制面自定义域名（可选，绑定 Pages）`,
        `${c.gray('--panel-path')} <路径>           面板路径（默认 /）`,
        `${c.gray('--xhttp-do')}                    开启 XHTTP Durable Object 跨 Isolate 会话托管`,
        `${c.gray('--new-kv')}                      强制新建 KV（第 2+ 个实例）`,
        `${c.gray('--kv')} <id>                     指定 KV`,
        `${c.gray('--panel-password')} <密码>       设置面板密码`,
        `${c.gray('--yes')}                         非交互模式`,
      ],
    ],
    [
      '配置文件',
      [`${c.gray('~/.cfpilot/config.json')}        保存 Token / 账号 / KV`],
    ],
  ]

  for (const [title, lines] of sections) {
    process.stdout.write(c.bold(title) + '\n')
    for (const line of lines) process.stdout.write(`  ${line}\n`)
    process.stdout.write('\n')
  }

  rule()
  process.stdout.write(`${c.gray('文档')} https://github.com/xmwengxing/CFPilot\n`)
}
