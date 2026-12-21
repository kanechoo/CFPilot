# cfpilot

> Cloudflare Pages / Workers 代理本地 Web 全新部署控制台 —— 赛博朋克零框架单页 UI + 零依赖单文件 CLI。

```bash
npm i -g cfpilot
cfpilot deploy
```

运行 `cfpilot deploy` 会在 `http://127.0.0.1:18787`（端口冲突自动分配空闲端口）启动本地全新部署控制台并自动打开浏览器。

---

## 核心特性

| 功能 | 说明 |
|---|---|
| **仅全新部署** | 每次创建独立 KV 命名空间 + 数据面（Pages / Workers）+ 控制面（Pages），不支持覆盖更新 |
| **全量参数初始化** | 支持自定义全部 60+ 项内核初始化参数（拓扑、凭据、入站、XHTTP/XMUX、订阅/ECH、优选池、反代池、落地代理、预算时序） |
| **随机默认值 + 单项随机** | 打开页面自动生成随机项目名、KV 名、面板密码、UUID、Trojan 密码与路径，每项右侧带 `🎲` 随机按钮 |
| **非阻塞域名绑定** | 数据面与控制面自定义域名提交 Cloudflare 无报错即视为成功，不卡住等待 DNS/SSL 生效 |
| **JSON 导入导出（不含 Token）** | 一键导出 `cfpilot-deploy-config.json`（自动剥离 Cloudflare API Token），支持导入回填表单 |

## 子命令

```bash
cfpilot deploy                         # 启动本地 Web 全新部署控制台并打开浏览器
cfpilot deploy --port 19000 --no-open  # 指定端口、不自动拉起浏览器
cfpilot status                         # 查看账号下在线实例与已删除项目的残留 KV
cfpilot token --check --token <TOKEN>  # 检查 Cloudflare API Token 权限
cfpilot config                         # 本地配置管理
cfpilot                                # 启动终端交互菜单
```
