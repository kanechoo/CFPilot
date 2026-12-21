<p align="center">
  <img src="assets/brand/cfpilot-lockup.svg" alt="CFPilot" width="360">
</p>

# CFPilot

> Cloudflare Workers / Pages 代理微内核（VLESS-WS / VLESS-XHTTP / Trojan-WS）· 中文 Web 控制面 · 极简部署 CLI  
> AGPL-3.0 License · 控制面与数据面完全自研，无第三方内核依赖

**CFPilot 是什么？**

- **双面拆分架构**：**控制面**（中文 Web 管理面板与多客户端订阅，固定跑在 Pages）和**数据面**（代理流量转发，支持 Pages 或 Workers）独立部署，兼顾静态脱敏与免费额度隔离。
- **全协议自研数据面**：原生实现 **VLESS + WebSocket**、**VLESS + XHTTP**（`stream-one` / `packet-up` / `stream-up`，可选 Durable Object 跨 Isolate 会话托管）与 **Trojan + WebSocket**。
- **智能出站与自愈**：内置 Cloudflare 网段自动走第三方反代入口池、自定义反代入口池优先调度、CF 目标统一主出口锁定、假活检测与熔断换路，并支持 SOCKS5 / HTTP(S) 落地代理。
- **开箱即用订阅**：支持 Clash / Mihomo / sing-box / v2rayN / v2rayNG / Shadowrocket，服务端按 User-Agent 自动返回对应格式。

---

## 目录

- [仓库结构](#仓库结构)
- [部署前准备](#部署前准备)
- [快速部署（2 种方式）](#快速部署2-种方式)
  - [方式一：CLI 一键部署（推荐）](#方式一cli-一键部署推荐)
  - [方式二：纯手动上传部署（不给 API Token）](#方式二纯手动上传部署不给-api-token)
- [部署完成后使用指南](#部署完成后使用指南)
- [协议与客户端兼容性](#协议与客户端兼容性)
- [常见问题](#常见问题)
- [本地构建与 Release 发布](#本地构建与-release-发布)
- [免责声明与开源协议](#免责声明与开源协议)

---

## 仓库结构

```text
CFPilot/
├── packages/
│   ├── worker-core/   # 控制面（panel + 订阅 API）与数据面（VLESS-WS / VLESS-XHTTP / Trojan-WS）
│   └── cli/           # 极简部署 CLI（deploy / status / token / config / 交互菜单）
├── scripts/           # 构建打包（CFPilot-control.zip / CFPilot-dataplane.zip / _worker.js）与校验脚本
├── data/              # 动态反代清单数据
└── .github/workflows/
    └── release.yml    # GitHub Release 自动构建并发布数据面/控制面 zip 与 _worker.js
```

---

## 部署前准备

你只需要 **1 个免费的 [Cloudflare](https://dash.cloudflare.com/) 账号**：

- **默认 Pages 双项目模式**：不需要自有域名，直接使用免费分配的 `*.pages.dev` 即可（也可按需绑定自定义域名）。
- **Workers 数据面模式**：必须绑定一个托管在当前 Cloudflare 账号下的自有域名（`*.workers.dev` 直连不可访问）。
- **不想提供 API Token？** 直接跳到 [方式二：纯手动上传部署](#方式二纯手动上传部署不给-api-token)。

### 创建 Cloudflare API Token（CLI 部署用）

1. 登录 Cloudflare，打开 **[API Tokens 页面](https://dash.cloudflare.com/profile/api-tokens)**。
2. 点击 **Create Token** → 拉到底部选择 **Create Custom Token（创建自定义令牌）**。
   > ⚠️ 不要使用「Edit Cloudflare Workers」预设模板，它缺少 `Pages` 权限。
3. 勾选权限：

**① 默认 Pages 模式（仅需 3 项必需权限）：**

| 分类 | 权限项 | 级别 | 说明 |
| --- | --- | --- | --- |
| Account | **Account Settings** | **Read** | 读取账号列表 |
| Account | **Workers KV Storage** | **Edit** | 创建与读写配置存储（KV） |
| Account | **Pages** | **Edit** | 创建项目、配置环境变量与 KV、上传部署 |

<details>
<summary><b>可选权限 & Workers / 自定义域名附加权限</b></summary>

<br>

**可选：**
- `Account / Account API Tokens / Read`：显示 Token 状态与到期时间
- `Account / Account Analytics / Read`：在面板里查看用量统计

**数据面使用 Workers 模式（`--data-plane workers`）或开启 XHTTP DO（`--xhttp-do`）时额外勾选：**
- `Account / Workers Scripts / Edit`：上传与更新 Worker 脚本
- `Account / Workers Routes / Edit`：绑定 Worker 自定义域名

**绑定自定义域名（`--data-host` / `--panel-host`）时额外勾选：**
- `Zone / Zone / Read`：确认域名所属 Zone
- `Zone / DNS / Edit`：自动创建 Pages 自定义域名的 Proxied CNAME / 迁移清理旧记录

</details>

4. **Account Resources** 选择 `Include → 你的账号`（需要自定义域名时 **Zone Resources** 选对应域名或全部 Zone）。
5. 点击 **Continue to summary → Create Token**，妥善保存生成的 Token。

<details>
<summary><b>📋 点开查看权限勾选图解</b></summary>

<br>
<img src="docs/images/cfpilot-token-permissions.png" alt="Cloudflare API Token 权限勾选指引" width="880">

</details>

---

## 快速部署（2 种方式）

### 方式一：本地 Web 全新部署控制台（推荐）

需要本地安装 Node.js `>= 20.10.0`。安装全局 CLI 后直接运行 `cfpilot deploy`，即可在 `127.0.0.1` 启动赛博朋克风格本地 Web 部署控制台并自动打开浏览器：

```bash
# 全局安装（或从仓库本地链接）
npm i -g cfpilot
cfpilot deploy
```

如果是从源码构建运行：

```bash
git clone https://github.com/xmwengxing/CFPilot.git
cd CFPilot
npm ci
npm run build
npm link -w cfpilot

cfpilot deploy
```

**本地 Web 部署控制台特性：**
- **仅全新部署**：每次均创建独立 KV、数据面与控制面，避免旧配置冲突；
- **全量初始化参数可视化配置**：打开页面自动生成随机项目名、KV 名、面板密码、UUID、Trojan 密码与 WS 路径，支持每项手动覆盖或点右侧 `🎲` 重新随机；覆盖全部入站协议、XHTTP 预设与 XMUX 参数、订阅/TLS/ECH、优选节点池、自定义反代池与落地代理、流量熔断与超时预算；
- **一键探测账号与 Zone**：填入 Cloudflare API Token 后点击「探测账号与 Zone」即可自动拉取账号下拉与可用 Zone；
- **非阻塞自定义域名绑定**：支持同时配置数据面与控制面自定义域名，提交 Cloudflare 无报错即视为绑定成功（DNS / SSL 证书由 Cloudflare 后台异步生效），不再长时间卡顿等待；
- **配置 JSON 导出 / 导入（不含 Token）**：支持将全套参数导出为 `cfpilot-deploy-config.json`（自动剥离 Cloudflare API Token）以及一键导入恢复到网页表单。

**CLI 常用选项与辅助命令：**

```bash
cfpilot deploy                         # 启动本地 Web 部署控制台（默认端口 18787）并自动打开浏览器
cfpilot deploy --port 19000 --no-open  # 指定监听端口且不自动打开浏览器（适合 SSH 转发）
cfpilot status                         # 查看账号下在线实例与已删除项目的残留 KV
cfpilot token --check --token <TOKEN>  # 逐项探测 Cloudflare API Token 权限
cfpilot config                         # 查看/修改本地配置（~/.cfpilot/config.json）
```

> 安全说明：Web 部署服务仅监听 `127.0.0.1` 并校验本机来源（`Host` / `Origin`）；Cloudflare API Token 仅在内存中使用，不落盘、不写入导出 JSON。

---

### 方式二：纯手动上传部署（不给 API Token）

从 **[GitHub Releases](../../releases)**（或本仓库根目录）下载最新产物：
- `CFPilot-dataplane.zip` — 数据面（Pages 上传用）
- `CFPilot-control.zip` — 控制面（Pages 上传用）
- `_worker.js` — 数据面单文件脚本（Workers 粘贴部署用）

#### 第 1 步：创建 KV 命名空间

Cloudflare 控制台 → **存储和数据库 → KV** → 新建一个命名空间（名称随意，如 `cfpilot-kv`）。

#### 第 2 步：部署数据面（A / B 二选一）

**方式 2A：Cloudflare Pages（无需自有域名）**
1. **Workers 和 Pages → 创建 → Pages → 上传资产**，项目名随意，上传 `CFPilot-dataplane.zip`，记下分配的 `*.pages.dev` 域名。
2. 进入 **设置 → 变量和密钥**，添加：
   - `UUID`：36 位标准 UUID
   - `WS_PATH`：自定义路径，必须以 `/` 开头（如 `/abc123`）
   - `ENABLE_TROJAN`：`true` 或 `false`（开启 Trojan-WS 时建议同时设 `TROJAN_PASSWORD`，不设则回退使用 `UUID`）
   - `ENABLE_XHTTP`：`true` 或 `false`
3. 进入 **设置 → 函数 → KV 命名空间绑定**：变量名 **`KV`** → 绑定第 1 步创建的命名空间。
4. **回到「部署」页重新上传一次 `CFPilot-dataplane.zip`**（Pages 的环境变量与 KV 绑定仅对重新部署后的版本生效）。

**方式 2B：Cloudflare Workers（必须绑定本账号自有域名）**
1. **Workers 和 Pages → 创建 → Workers → 从 Hello World 开始**，先部署一次。
2. 点击 **编辑代码**，清空原代码，粘贴 `_worker.js` 全文并部署。
3. **设置 → 变量和密钥** 添加与 2A 相同的变量；**设置 → 绑定** 添加 KV 命名空间（变量名 `KV`）。
4. **设置 → 域和路由 → 添加 → 自定义域名**，绑定自有域名（如 `data.example.com`），等待状态变为 **Active**。

#### 第 3 步：部署控制面（固定 Cloudflare Pages）

1. 再新建一个 **Pages** 项目，上传 `CFPilot-control.zip`，记下控制面域名（可按需在「自定义域」中绑定自有域名）。
2. 进入 **设置 → 变量和密钥**，添加：

| 变量名 | 说明 |
| --- | --- |
| `UUID` | 与数据面保持完全一致 |
| `WS_PATH` | 与数据面保持完全一致 |
| `DATA_HOST` | 第 2 步记下的**数据面域名**（Pages 域名或 Workers 自定义域名） |
| `PANEL_PASSWORD` | 面板登录密码（⚠️ 变量名必须是 `PANEL_PASSWORD`） |
| `PANEL_PATH` | 可选，面板访问路径，必须以 `/` 开头；**不设置默认为 `/`** |

3. 进入 **设置 → 函数 → KV 命名空间绑定**：变量名 **`KV`** → 选择**同一个**命名空间。
4. **重新上传一次 `CFPilot-control.zip`** 使变量和绑定生效。

#### 第 4 步：登录面板

浏览器打开 `https://<控制面域名><PANEL_PATH>`（未设置 `PANEL_PATH` 时直接访问 `https://<控制面域名>/`），输入 `PANEL_PASSWORD` 即可登录。

---

## 部署完成后使用指南

1. **登录控制面**：管理入站协议（VLESS-WS / Trojan-WS / VLESS-XHTTP）、出站策略、自定义反代入口池、SOCKS5 / HTTP(S) 落地代理与优选 IP 列表。
2. **复制订阅链接**：服务端根据客户端 User-Agent 自动输出对应格式，也可通过查询参数显式指定：

| 常见客户端 | 自动返回格式 | 手动指定参数 |
| --- | --- | --- |
| Clash Verge / Mihomo / Clash.Meta | Clash YAML | `?target=clash` |
| sing-box | sing-box JSON | `?target=singbox` |
| v2rayN / v2rayNG / Shadowrocket / NekoBox | Base64 分享链接 | `?target=base64` |

3. **配置自定义反代入口池（可选）**：当需要通过指定反代访问 Cloudflare 网段目标（如 `challenges.cloudflare.com` 等）时，在面板「出站与高级 → 自定义反代入口池」填入自备 IP / 域名。用户自配入口严格优先于内置列表，且所有 Cloudflare 目标会自动共享同一健康主出口以保持验证会话一致。

---

## 协议与客户端兼容性

| 客户端 / 内核 | VLESS-WS | Trojan-WS | VLESS-XHTTP | ECH |
| --- | --- | --- | --- | --- |
| **mihomo / Clash.Meta** | 支持 | 支持 | 支持（需 **1.19+**） | 支持（`ech-opts`） |
| **Xray-core**（v2rayN / v2rayNG） | 支持 | 支持 | 支持（需较新版） | 支持（需较新版） |
| **sing-box** | 支持 | 支持 | 暂不支持（自动跳过） | 暂不下发（兼容旧核） |

- **XHTTP 模式说明**：
  - `stream-one`（推荐）：单请求全双工，最省 Cloudflare 免费日请求额度，且无跨 Isolate 失配问题；
  - `packet-up` / `stream-up`：上行与下行分离，若在多实例调度下出现偶发失配，可在部署时开启 `--xhttp-do`（通过 Durable Object `XHTTP_HUB` 托管会话）。
- **ALPN `h3` 说明**：强制 `h3`（QUIC/HTTP3）仅适用于支持 UDP 转发的 Cloudflare 官方 Anycast IP；第三方 TCP 反代入口请保持 `h2`。
- **ECH 说明**：默认关闭，按需在面板开启；开启时 Mihomo 订阅会自动关闭 `client-fingerprint` 以避免 uTLS 与 ECH 冲突。

---

## 常见问题

<details>
<summary><b>Q1：面板访问路径是什么？修改 <code>PANEL_PATH</code> 环境变量怎么生效？</b></summary>

<br>

- `PANEL_PATH` 完全由控制面环境变量决定，**不写入 KV**，默认值为 **`/`**（直接打开控制面域名根路径即可访问面板）。
- 如需自定义路径（如 `/my-panel`），可在全新部署页面直接填写 `PANEL_PATH`，或在 Cloudflare 控制台修改控制面环境变量 `PANEL_PATH` 后**重新部署一次控制面**生效。
- 忘记登录密码：在 Cloudflare 控制台更新控制面环境变量 `PANEL_PASSWORD` 后重新部署即可刷新密码。

</details>

<details>
<summary><b>Q2：XHTTP 节点连不上，或改成 <code>alpn: [h3]</code> 后断开？</b></summary>

<br>

1. 确认客户端内核为 **mihomo 1.19+** 或新版 **Xray-core**；sing-box 请使用 WS 节点。
2. 确认已在控制面面板开启 XHTTP 并保存，然后在客户端重新更新订阅。
3. 使用第三方反代 IP 时请保持 `alpn: [h2]`，不要强制仅 `h3`。
4. 若 `packet-up` / `stream-up` 偶发断流，优先切换到 `stream-one`，或部署时加上 `--xhttp-do`。

</details>

<details>
<summary><b>Q3：哪些网站能直连？配置 SOCKS5 / HTTP 落地代理不生效怎么办？</b></summary>

<br>

- 普通目标直接出站；Cloudflare 网段目标自动切到反代入口池（避免 Worker 回连 CF 触发 TCP Loop）。
- 配置落地代理时请确认：代理地址具备**公网可达 IPv4**（`127.0.0.1` / 内网地址 Cloudflare 无法连接）；`https://` 代理需支持 TLS 1.3（可用 `#sni=域名` 指定 SNI）。

</details>

<details>
<summary><b>Q4：如何排查单个网站连不上的原因（<code>/__diag</code> 诊断端点）？</b></summary>

<br>

带上完整 `UUID` 请求数据面的 `/__diag` 端点，可查看最近 20 条出站诊断记录（按每分钟 10 次限速）：

```bash
curl -H "x-cfpilot-token: <你的完整 UUID>" https://<数据面域名>/__diag
```

</details>

---

## 本地构建与 Release 发布

```bash
# 安装依赖
npm ci

# 构建 worker-core、CLI，并生成根目录 CFPilot-control.zip / CFPilot-dataplane.zip / _worker.js
npm run build

# 全套校验（构建 + 脱敏检查 + 面板打包检查 + TypeScript 类型检查 + 单元测试 + 版本指纹校验）
npm run verify
```

**自动化发布（GitHub Actions）**：
- 推送 `v*` 标签（如 `git tag v0.82.0 && git push origin v0.82.0`）或在 Actions 页面手动触发 `Release` 工作流，会自动执行 `npm run verify` 并在 GitHub Releases 发布：
  - `CFPilot-control.zip`
  - `CFPilot-dataplane.zip`
  - `_worker.js`

---

## 免责声明与开源协议

- 本项目仅供网络协议学习、边缘计算研究与合法自用场景，请严格遵守所在地区与 Cloudflare 服务条款。
- 本项目基于 **[AGPL-3.0](LICENSE)** 开源协议发布。
