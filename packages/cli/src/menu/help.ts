/**
 * 帮助菜单（本地 Web 全新部署版）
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
        `${c.cyan('cfpilot deploy')}                启动本地 Web 全新部署控制台`,
        `${c.cyan('cfpilot deploy --port 19000')}   指定端口启动部署控制台`,
        `${c.cyan('cfpilot deploy --no-open')}      不自动打开浏览器（适合 SSH 转发）`,
        `${c.cyan('cfpilot status')}                查看账号下在线实例与残留 KV`,
        `${c.cyan('cfpilot token --check')}         检查 Token 权限`,
        `${c.cyan('cfpilot config')}                查看/修改本地配置`,
      ],
    ],
    [
      'Web 部署控制台特性',
      [
        `${c.gray('仅全新部署')}                    每次创建独立 KV + 数据面 + 控制面`,
        `${c.gray('全量初始化')}                    全部入站 / XHTTP / 订阅 / ECH / 反代池参数一次配置`,
        `${c.gray('非阻塞域名')}                    提交 CF 无报错即视为成功，不阻塞等待 DNS/SSL`,
        `${c.gray('JSON 导入导出')}                 导出自动剔除 CF Token，支持复用和团队分享`,
      ],
    ],
    [
      '配置文件',
      [`${c.gray('~/.cfpilot/config.json')}        保存 status / token 检查用的本地配置`],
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
