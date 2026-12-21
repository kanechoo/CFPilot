/**
 * cfpilot deploy 帮助文本（本地 Web 全新部署控制台）
 */

import { NAME, VERSION } from '../shared/version'

export const DEPLOY_HELP = `
${NAME} deploy v${VERSION} —— 启动本地 Web 全新部署控制台

说明:
  运行后会在本机 127.0.0.1 启动部署面板并自动打开浏览器。
  仅支持全新部署（每次新建独立 KV、数据面与控制面），不支持旧实例原地更新。

  页面特性:
    · 支持全部内核初始化参数自定义（入站 / XHTTP / 订阅 / ECH / 优选池 / 反代池 / 落地代理 / 预算）
    · 打开页面自动生成随机项目名、KV 名、面板密码、UUID 与路径，支持单项一键重新随机
    · 数据面 / 控制面自定义域名提交 Cloudflare 无报错即视为成功，不阻塞漫长等待
    · 支持配置 JSON 一键导出与导入（自动剥离 Cloudflare API Token，安全可分享复用）

用法:
  ${NAME} deploy [选项]

选项:
  --port <端口>    指定监听端口（默认优先 18787，被占用时自动随机分配空闲端口）
  --no-open        只打印地址，不自动打开系统浏览器
  --list-kv        列出账号下当前在线 CFPilot 实例与残留 KV（需配合 --token 或 CLOUDFLARE_API_TOKEN）
  -h, --help       显示本帮助

示例:
  ${NAME} deploy                 # 启动本地 Web 部署面板并自动打开浏览器
  ${NAME} deploy --port 19000    # 指定本地监听端口
  ${NAME} deploy --no-open       # 远程终端 / SSH 端口转发场景下启动
`
