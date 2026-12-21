# cfpilot

> Cloudflare Pages / Workers 代理极简部署工具 —— 交互式中文菜单 + 零依赖单文件 CLI。

```bash
npm run build
node packages/cli/dist/cli.js
# 或全局链接后使用：
npm link -w cfpilot
cfpilot
```

---

## 功能一览

| 功能 | 说明 |
|---|---|
| **双面部署** | 控制面固定部署到 Cloudflare Pages，数据面可选 Pages 或 Workers，自动创建 KV、生成凭据、沿用旧配置 |
| **自定义域名** | 支持 `--data-host`（数据面域名）与 `--panel-host`（控制面 Pages 自定义域名 + 自动 CNAME） |
| **状态检查** | 列出账号下全部 KV 实例与控制面/数据面信息 |
| **Token 预检** | 逐项探测 Cloudflare API Token 权限并给出缺失说明 |

## 交互菜单

```
┌──────────────────────────────────────────────────┐
│ cfpilot                                          │
├──────────────────────────────────────────────────┤
│ Cloudflare 代理部署工具（Pages / Workers）       │
└──────────────────────────────────────────────────┘

  当前状态
  账号  example@example.com's Account
  实例  0123456789ab…
  控制面 panel.example.com
  凭据  已配置

  ❯ 部署新实例
    更新现有实例
    查看实例状态
    修改面板密码
    检查 Token 权限
    配置（Token / 账号 / KV）
    帮助
    退出
```

## 子命令

```bash
cfpilot deploy                                                        # 部署 Pages 双项目
cfpilot deploy --data-plane workers --data-host w.example.com \
               --panel-host panel.example.com                         # 控制面 Pages + 数据面 Workers + 自定义域名
cfpilot deploy --panel-path /my-panel                                 # 自定义面板路径（默认 /）
cfpilot deploy --xhttp-do                                             # 开启 XHTTP Durable Object 托管
cfpilot status                                                        # 查看实例与内核版本
cfpilot token --check --token <TOKEN>                                 # 检查 API Token 权限
cfpilot config --token <TOKEN>                                        # 配置管理
```

完整参数见 `cfpilot deploy --help`。
