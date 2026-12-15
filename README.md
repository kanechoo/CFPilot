<p align="center">
  <img src="assets/brand/cfpilot-lockup.svg" alt="CFPilot" width="360">
</p>

# CFPilot

> Cloudflare 代理微内核 · 本地真连接优选 · 中文 Web 管理面板 · 盲中继与异地组网（`+mesh`）  
> AGPL-3.0 License · 控制面与数据面完全自研，无第三方内核依赖

**CFPilot 是什么？**

- **一键部署免费代理**：把代理服务部署到你的 Cloudflare 免费账号上，自带中文 Web 面板，复制订阅链接即可在 Clash / Mihomo / v2rayN / sing-box / Shadowrocket 中使用。
- **告别优选 IP 延迟 `-1`**：内置「本地真连接优选器」，直接拿你自己的域名走完整 TLS + 协议握手测速，选出来的 IP 导入就能连，支持一键回填面板。
- **双项目拆分 + 静态脱敏**：**控制面**（管理面板与订阅，固定跑在 Pages）和**数据面**（流量转发，默认跑在 Pages，也可选 Workers）分开部署，并内置反代入口池与假活自愈机制。
- **可选扩展模块**：另附独立的「盲中继 / 云监测台」与 `+mesh` 异地组网功能，只用代理可以完全忽略。

---

## 目录

- [部署前准备（2 分钟）](#部署前准备2-分钟)
- [快速部署（4 种方式，选 1 种即可）](#快速部署4-种方式选-1-种即可)
  - [方式一：桌面图形版（小白最推荐）](#方式一桌面图形版小白最推荐)
  - [方式二：命令行一键部署（npx / CLI）](#方式二命令行一键部署npx--cli)
  - [方式三：Docker 版（NAS / 软路由 / 挂机优选）](#方式三docker-版nas--软路由--挂机优选)
  - [方式四：纯手动部署（不给 API Token）](#方式四纯手动部署不给-api-token)
- [部署完成后：3 步开始使用](#部署完成后3-步开始使用)
- [盲中继 / 云监测台与异地组网（+mesh）](#盲中继--云监测台与异地组网mesh)
- [常见问题](#常见问题)
- [进阶参考（环境变量 / Scanner / 技术实现）](#进阶参考环境变量--scanner--技术实现)
- [免责声明与开源协议](#免责声明与开源协议)

---

## 部署前准备（2 分钟）

你只需要准备 **1 个免费的 [Cloudflare](https://dash.cloudflare.com/) 账号**。

- **需要买域名吗？** 默认的 **Pages 模式不需要**，直接用 Cloudflare 免费分配的 `*.pages.dev` 即可；只有选择进阶的 **Workers 模式**（或部署盲中继）时，才必须绑定一个托管在当前账号下的自有域名（因为 `*.workers.dev` 直连不可访问）。
- **不想交出 API Token？** 可以跳过下面的 Token 步骤，直接看 [方式四：纯手动部署](#方式四纯手动部署不给-api-token)。

### 创建 Cloudflare API Token（全自动部署必备）

1. 登录 Cloudflare，打开 **[API Tokens 页面](https://dash.cloudflare.com/profile/api-tokens)**。
2. 点击 **Create Token** → 拉到最底部选 **Create Custom Token（创建自定义令牌）**。
   > ⚠️ **不要选「Edit Cloudflare Workers」预设模板！** 该模板缺少 `Pages` 权限，部署时一定会报 `403`。
3. 名字随便填（如 `CFPilot`），按下方表格勾选权限：

**① 默认 Pages 模式（最简单，只需这 3 项必需权限）：**

| 分类 | 权限项 | 级别 | 说明 |
| --- | --- | --- | --- |
| Account | **Account Settings** | **Read** | 读取你的账号列表 |
| Account | **Workers KV Storage** | **Edit** | 创建和读写配置存储（KV） |
| Account | **Pages** | **Edit** | 创建项目、上传代码、绑定变量和域名 |

<details>
<summary><b>可选权限 & 进阶模式（Workers / 盲中继）附加权限</b></summary>

<br>

**可选（不勾也能正常部署）：**
- `Account / Account API Tokens / Read`：在工具里显示 Token 有效期
- `Account / Account Analytics / Read`：在面板里查看免费额度用量

**仅当数据面选 Workers 模式（或开启 XHTTP DO）时额外勾选：**
- `Account / Workers Scripts / Edit`：上传和更新 Worker 脚本
- `Account / Workers Routes / Edit`：自动绑定自定义域名
- `Zone / Zone / Read`：校验域名归属（从 Pages 迁移清理旧记录时可选加 `Zone / DNS / Edit`）

**仅当部署「盲中继 / 云监测台」时额外勾选：**
- `Account / Workers Scripts / Edit`、`Account / Durable Objects / Edit`、`Account / D1 / Edit`、`Account / Pages / Edit`
- 自动绑定自定义域名再加 `Zone / Zone / Edit`、`Zone / DNS / Edit`

</details>

4. **Account Resources** 选 `Include → 你的账号`；**Zone Resources** 默认模式直接留空；其它保持默认。
5. 点 **Continue to summary → Create Token**，**立刻复制保存这串 Token**（页面关闭后无法再看）。

<details>
<summary><b>📋 点开查看权限勾选图解（照着勾即可）</b></summary>

<br>
<img src="docs/images/cfpilot-token-permissions.png" alt="Cloudflare API Token 权限勾选指引" width="880">

</details>

---

## 快速部署（4 种方式，选 1 种即可）

| 方式 | 适合谁 | 是否需要命令行 | 是否需要 Token |
| --- | --- | --- | --- |
| **方式一：桌面图形版（推荐）** | **绝大多数用户 / 小白**，支持 Win / macOS / Linux / Android | 不需要 | 需要 |
| **方式二：命令行一键部署** | 电脑已有 Node.js 18+，想敲一行命令 2 分钟搞定 | 需要 | 需要 |
| **方式三：Docker 版** | NAS / 软路由 / 长期挂机跑定时优选 | 需要 | 需要 |
| **方式四：纯手动部署** | 不想创建 API Token，直接在 Cloudflare 网页上传压缩包 | 不需要 | **不需要** |

> 💡 **部署铁律（4 种方式通用）**：
> 1. **立刻保存面板地址与登录密码**（自动部署完成时会打印出来，云端环境变量加密后无法再读）。
> 2. **一个 KV 命名空间只放一个 CFPilot 实例**，不要和其它项目共用 KV，否则配置会互相覆盖。
> 3. **日后更新版本**：直接用同一个 KV 重新部署即可，工具会自动沿用你原来的 UUID、路径和订阅地址，客户端无需重新导入。

---

### 方式一：桌面图形版（小白最推荐）

单文件免配置，自带图形化部署向导与本地优选器，不需要装 Node.js。

**第 1 步：下载对应平台版本**

前往 **[Releases 页面](https://github.com/xmwengxing/CFPilot/releases)** 下载（只用代理选「普通版」，需要异地组网选「`+mesh` 版」）：

| 平台 | 普通版（代理部署 / 优选 / 盲中继） | `+mesh` 组网版 |
| --- | --- | --- |
| **Windows x64** | `cfpilot-<版本>-windows-amd64+loader.zip`（**推荐，解压即用**）<br>或 `cfpilot-<版本>-windows-amd64.exe`（单文件） | `cfpilot-<版本>+mesh-windows-amd64-setup.exe` |
| **macOS（通用）** | `cfpilot-<版本>-macos-universal.dmg`（需 macOS 12+） | — |
| **Linux x64 / arm64** | `cfpilot-<版本>-linux-amd64` / `arm64` | `cfpilot-<版本>+mesh-linux-amd64.deb` / `arm64.deb` |
| **Android** | `cfpilot-<版本>-android.apk`（完整管理面板） | `cfpilot-<版本>+mesh-android.apk`（独立组网客户端） |

> Windows 首次打开若弹出「Windows 已保护你的电脑」，点击 **更多信息 → 仍要运行** 即可（无商业签名，下载页提供 `SHA256SUMS` 供校验）。

**第 2 步：填入 API Token**

运行程序后会自动打开管理界面，切到 **「凭据」** 页，粘贴刚刚创建的 Cloudflare API Token 并保存，工具会自动识别你的账号。

<img src="docs/images/go-credentials.png" alt="CFPilot 桌面版凭据页" width="720">

**第 3 步：一键部署**

1. 切到 **「部署」** 页（保持默认 **Pages 模式** 即可，无需域名）。
2. 点击 **「开始部署」**，等待约 1~3 分钟，工具会自动完成：创建 KV → 部署数据面 → 部署控制面 → 绑定环境变量。
3. 部署完成后，页面会给出 **面板访问地址** 和 **登录密码**，请复制保存。

> 桌面版服务只监听本机 `127.0.0.1`，凭据加密/限权保存在本机 `~/.cfpilot-gui/secrets.json`。关闭窗口后会最小化到系统托盘，右键托盘可随时打开界面、检查内核更新或一键优选 IP。

<details>
<summary><b>Linux 版启动说明与常用启动参数</b></summary>

<br>

Linux 下载后默认没有执行权限，首次建议在终端运行：

```bash
mkdir -p ~/Applications
mv ~/Downloads/cfpilot-<版本>-linux-amd64 ~/Applications/cfpilot
chmod +x ~/Applications/cfpilot
~/Applications/cfpilot
```

启动后会自动打开 `http://127.0.0.1:19726/?t=<一次性令牌>`。若桌面环境（如原生 GNOME）不显示托盘图标，或通过 SSH 运行，改用前台模式即可：

```bash
~/Applications/cfpilot --no-tray                       # 前台运行，Ctrl+C 退出
~/Applications/cfpilot --no-tray --no-browser --console # 无界面/SSH 模式，日志输出到终端
~/Applications/cfpilot --browser                       # 强制用系统浏览器打开面板
~/Applications/cfpilot --check                         # 自检配置目录与端口占用
```

- 配置与日志位置：`~/.cfpilot-gui/`（卸载只需删掉二进制和该目录）。
- 应用内更新仅下载到 `~/.cfpilot-gui/updates/`，退出后 `chmod +x` 覆盖原文件即可。

</details>

---

### 方式二：命令行一键部署（npx / CLI）

电脑已安装 **Node.js 18+** 时，一行命令即可启动中文交互式部署向导（无需全局安装）：

```bash
npx -y cfpilot@latest deploy
```

按终端提示粘贴 API Token，回车等待 1~3 分钟，向导会自动创建 KV、部署数据面和控制面，并在最后打印 **面板地址** 和 **登录密码**。

如果想反复管理、更新或定时优选，也可以全局安装：

```bash
npm i -g cfpilot
cfpilot                 # 打开中文交互菜单
```

<details>
<summary><b>常用 CLI 子命令与 Workers 模式参数</b></summary>

<br>

```bash
cfpilot deploy                                      # 部署或自动更新现有实例
cfpilot deploy --new-kv                             # 在同账号部署第二个独立实例
cfpilot deploy --data-plane workers --data-host w1.example.com  # Workers 数据面（必填自有域名）
cfpilot scan                                        # 本地真连接优选 IP
cfpilot status                                      # 查看已部署实例状态
cfpilot token --check                               # 只读校验 Token 权限
cfpilot config                                      # 本地配置管理
```

- 本地配置保存在 `~/.cfpilot/config.json`（权限 `0600`）。
- 为避免 Token 留在 Shell 历史记录中，建议在交互菜单里填写，或通过环境变量 `CLOUDFLARE_API_TOKEN` 传入。
- 完整部署参数见 `npx -y cfpilot@latest deploy --help`。

</details>

---

### 方式三：Docker 版（NAS / 软路由 / 挂机优选）

<details>
<summary><b>展开查看 Docker 一键运行、Compose 编排与安全说明</b></summary>

<br>

镜像公开托管在 GitHub Container Registry，同时支持 `amd64` 与 `arm64`，运行的是与桌面版完全相同的 Web 界面。

```bash
# 1. 拉取并启动（推荐只绑定本机 127.0.0.1，数据持久化在 cfpilot-data 卷）
docker run -d --name cfpilot \
  -p 127.0.0.1:19726:19726 \
  -v cfpilot-data:/data \
  -e TZ=Asia/Shanghai \
  ghcr.io/xmwengxing/cfpilot:latest

# 2. 获取面板地址（每次重启会生成新的 ?t= 一次性令牌）
docker logs cfpilot | grep 管理界面
```

**升级容器**（删除容器不会丢失 `/data` 卷里的 Token 和历史记录）：

```bash
docker pull ghcr.io/xmwengxing/cfpilot:latest
docker rm -f cfpilot
# 然后重新执行上面的 docker run，再从 docker logs 拿新令牌
```

**常用环境变量**：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `CFPILOT_DATA_DIR` | `/data` | 配置、凭据、内核缓存目录（务必挂载卷） |
| `CFPILOT_PORT` | `19726` | 容器内监听端口 |
| `CFPILOT_LISTEN_ADDR` | `0.0.0.0` | 容器内必须保持 `0.0.0.0` |
| `CFPILOT_ALLOW_LAN` | `0` | 设为 `1` 放行局域网访问（同时需把端口映射改为 `-p 19726:19726`） |
| `CFPILOT_BOOT_TOKEN` | 随机 | 固定一次性启动令牌（重启后地址不变，但它**不是密码**） |
| `TZ` | — | 时区（定时优选任务按此时区执行） |

> ⚠️ **安全警告**：面板持有你的 Cloudflare API Token，**切勿直接暴露到公网**！只在可信局域网内按需开启 `CFPILOT_ALLOW_LAN=1`。

**常见问题**：
- 容器内报 `bad address 'api.cloudflare.com'`：给 `docker run` 加上 `--dns 223.5.5.5 --dns 1.1.1.1`。
- Docker Desktop 拉不动镜像：在 `Settings → Resources → Proxies` 同时填 HTTP 与 HTTPS 代理（地址写宿主机局域网 IP，不要写 `127.0.0.1`）。
- 源码自行构建与 Compose 示例见 [`docker/docker-compose.yml`](docker/docker-compose.yml)。

</details>

---

### 方式四：纯手动部署（不给 API Token）

<details>
<summary><b>展开查看 Cloudflare 控制台 4 步手动上传教程</b></summary>

<br>

先从本仓库根目录下载所需文件（随每次构建自动同步）：
- [`CFPilot-dataplane.zip`](CFPilot-dataplane.zip)：数据面（Pages 上传用）
- [`CFPilot-control.zip`](CFPilot-control.zip)：控制面（Pages 上传用）
- [`_worker.js`](_worker.js)：数据面代码文件（仅 Workers 方式粘贴用）

#### 第 1 步：创建 KV 命名空间
Cloudflare 控制台 → **存储和数据库 → KV** → 创建一个命名空间（名字随意，如 `cfpilot-kv`）。

#### 第 2 步：部署数据面（A / B 二选一）

**方式 2A：Pages 形态（推荐，不需要自有域名）**
1. **Workers 和 Pages → 创建 → Pages → 上传资产**，项目名随意（建议普通名称，如 `my-assets-sync`）。
2. 上传 `CFPilot-dataplane.zip`，记下生成的域名（如 `xxx.pages.dev`）。
3. 进入项目 **设置 → 变量和密钥**，添加：
   - `UUID`：你的 36 位标准 UUID（可在线生成一个）
   - `WS_PATH`：自定义路径，**必须以 `/` 开头**（如 `/abc123`）
   - `ENABLE_TROJAN`：`true` 或 `false`
   - `ENABLE_XHTTP`：`true` 或 `false`
4. 进入 **设置 → 函数 → KV 命名空间绑定**：变量名填 **`KV`**，选择第 1 步创建的命名空间。
5. **⚠️ 回到「部署」页重新上传一次 `CFPilot-dataplane.zip`**（Pages 的变量和 KV 绑定只对重新部署后的版本生效）。

**方式 2B：Workers 形态（必须绑定本账号下的自有域名）**
1. **Workers 和 Pages → 创建 → Workers → 从 Hello World 开始**，脚本名随意，点部署。
2. 点 **编辑代码**，清空原代码，把 [`_worker.js`](_worker.js) 全文粘贴进去并部署。
3. **设置 → 变量和密钥** 添加与 2A 相同的 4 个变量；**设置 → 绑定** 添加 KV 命名空间（变量名 `KV`）。
4. **设置 → 域和路由 → 添加 → 自定义域名**，绑定如 `w1.example.com`，等状态变为 **Active**，记下这个自定义域名。

#### 第 3 步：部署控制面（固定 Pages）
1. 再新建一个 **Pages** 项目，上传 `CFPilot-control.zip`，记下控制面域名。
2. **设置 → 变量和密钥**，添加：

| 变量名 | 值 |
| --- | --- |
| `UUID` | 与第 2 步数据面完全一致 |
| `WS_PATH` | 与第 2 步数据面完全一致 |
| `DATA_HOST` | 第 2 步记下的**数据面域名**（Pages 的 `*.pages.dev` 或 Workers 的自定义域名） |
| `PANEL_PATH` | 面板路径，以 `/` 开头（如 `/mypanel`） |
| `PANEL_PASSWORD` | 面板登录密码（⚠️ 变量名必须是 `PANEL_PASSWORD`，**不是** `ADMIN_PASSWORD`） |

3. **设置 → 函数 → KV 命名空间绑定**：变量名 **`KV`** → 选择**同一个**命名空间。
4. **⚠️ 重新上传一次 `CFPilot-control.zip`** 让变量和绑定生效。

#### 第 4 步：访问面板
打开 `https://<控制面域名><PANEL_PATH>`，输入 `PANEL_PASSWORD` 即可登录。  
日后更新版本时，只需分别重新上传新版 zip（或覆盖 `_worker.js`）即可。

</details>

---

## 部署完成后：3 步开始使用

### 第 1 步：登录 Web 管理面板

用浏览器打开部署完成时给出的 **面板地址**（形如 `https://<控制面域名>/<面板路径>`），输入 **面板密码** 登录。  
此时已经内置了默认官方优选 IP 与优选域名，**直接复制订阅也能用**；为了速度和稳定性，强烈建议做下面第 2 步。

### 第 2 步：本地真连接优选 IP（推荐，避免延迟 `-1`）

> ⚠️ **开始优选前，请先关闭本机所有代理软件**（包括系统代理与 TUN 模式），否则测出来的速度全部失真。

- **桌面版用户**：切到 **「优选」** 页 → 点 **「自动识别」** → 点 **「开始优选」** → 跑完后点 **「回填面板」**。
- **命令行用户**：
  ```bash
  npx -y cfpilot@latest scan
  ```
  按提示选择实例，扫描完成后输入 `y` 自动回填到面板的「手动优选 IP」中。

### 第 3 步：复制订阅导入客户端

在 Web 面板首页复制订阅链接，直接导入客户端即可——**服务端会根据客户端 User-Agent 自动返回对应格式**：

| 常见客户端 | 自动返回格式 | 手动指定参数 |
| --- | --- | --- |
| Clash Verge / Mihomo / Clash.Meta | Clash YAML | `?target=clash` |
| sing-box | sing-box JSON | `?target=singbox` |
| v2rayN / v2rayNG / Shadowrocket / NekoBox | Base64 分享链接 | `?target=base64` |

#### 协议与客户端兼容性

面板「入站配置」默认开启 **VLESS + WS**（最稳、全客户端通用），可按需勾选 **Trojan + WS** 或 **VLESS + XHTTP**：

| 客户端 / 内核 | VLESS-WS | Trojan-WS | VLESS-XHTTP | ECH |
| --- | --- | --- | --- | --- |
| **mihomo / Clash.Meta** | 支持 | 支持 | 支持（需 **1.19+**） | 支持（`ech-opts`） |
| **Xray-core**（v2rayN / v2rayNG） | 支持 | 支持 | 支持（需较新版） | 支持（需较新版） |
| **sing-box** | 支持 | 支持 | 暂不支持（自动跳过） | 暂不下发（兼容旧核） |

> - **XHTTP 说明**：支持 `stream-one`（单请求全双工，最省 Cloudflare 免费日请求额度）、`packet-up`（分包上行，兼容性最好）、`stream-up` 三种模式。`alpn` 选 **`h3`（QUIC/HTTP3）** 时，仅 **Cloudflare 官方 Anycast IP** 可连通；第三方 TCP 反代 IP 请保持 `alpn: h2`。
> - **ECH 说明**：默认关闭，在面板「出站与高级」中按需开启。开启时 Mihomo 订阅会自动关闭 `client-fingerprint`（避免 uTLS 与 ECH 冲突导致握手失败）；没有自定义域名时收益有限。

---

## 盲中继 / 云监测台与异地组网（+mesh）

> 此模块与代理功能**完全独立**。如果你只需要部署代理，可以跳过本节。

CFPilot 提供基于 **Cloudflare Workers + Durable Objects** 的零知识**盲中继**、基于 **Workers + D1** 的**云监测台**，以及 `+mesh` 异地组网客户端，用于把家里电脑、办公室主机、VPS 和手机安全连进同一张虚拟局域网：
- 优先 **UDP P2P 直连打洞**，跨对称 NAT 不通时自动降级到 **盲中继（WSS）**（端到端 Noise IKpsk2 + ChaCha20-Poly1305 加密，中继无法解密流量）；
- 支持**邀请链接一键入网**，无需手动抄密钥。

<details>
<summary><b>展开查看 4 步组网教程（部署盲中继 → 创建网络 → 邀请设备 → 加入验证）</b></summary>

<br>

> 普通版仅可部署盲中继 / 云监测台；实际组建虚拟局域网，发起方和加入方都需安装 `+mesh` 版客户端。

1. **部署盲中继 / 云监测台**
   - 在桌面版「凭据」页保存带 Workers / DO / D1 / Pages / Zone 权限的 Token。
   - 打开 **「部署 → 盲中继 / 云监测台」**，填写托管在当前账号下的自定义域名（如 `relay.example.com`，`*.workers.dev` 不可用）、Worker 名和监测台密码，点击部署。
   - 部署完成后点 **「填入组网配置」**（CLI 等价命令：`cfpilot edge deploy --domain relay.example.com`）。
2. **发起方创建网络**
   - 打开 **「组网 → 创建网络」**，点击「创建并启动」（首次按系统提示允许虚拟网卡授权），确认高级设置中已填入盲中继域名。
   - 在 **「邀请设备」** 中选好有效期，点击 **「生成邀请链接」** 并复制（⚠️ 含网络密钥，仅发给信任设备）。
3. **加入方一键入网**
   - 安装对应平台的 `+mesh` 客户端（Windows 安装包 / Linux `.deb` / Android `+mesh` APK）。
   - 打开 **「组网 → 使用邀请」**，粘贴邀请链接 → 点击 **「加入并启动」**。
4. **验证连通**
   - 在已加入的设备上互 `ping` 对端虚拟 IP（如 `ping 10.97.0.2`），在「网络拓扑」页可查看当前是直连还是中继链路。

</details>

---

## 常见问题

<details>
<summary><b>Q1：优选结果全是 <code>-1</code>，或者导入客户端后全部超时？</b></summary>

<br>

按顺序排查这 5 项：
1. 跑优选前是否**彻底关闭**了系统代理和 TUN 模式？
2. Workers 模式是否绑定了**自定义域名**（`*.workers.dev` 直连不可访问）？
3. 客户端节点的 `sni` 和 `Host` 是否指向你的**数据面域名**，`server` 是否是优选 IP？
4. 端口是否是 `443`（或 `8443` 等 CF TLS 端口）？
5. 手动部署修改环境变量 / 绑定 KV 后，有没有**重新部署一次**？

</details>

<details>
<summary><b>Q2：忘记面板地址或密码，或者打开面板报 404？</b></summary>

<br>

- 面板路径是部署时随机生成的，不能直接访问根路径 `/`（根路径只会显示中性伪装页）。
- **找回路径**：在 Cloudflare 控制台打开对应 KV 命名空间，查看 `PANEL_PATH` 键的值；或命令行执行 `npx wrangler kv key get --binding KV PANEL_PATH`。
- **重置密码**：使用桌面版 / CLI「修改面板密码」；或手动部署在控制面环境变量设置 **`PANEL_PASSWORD`**（注意不是 `ADMIN_PASSWORD`）后**重新部署一次**，内核会自动刷新密码。

</details>

<details>
<summary><b>Q3：XHTTP 节点连不上，或改成 <code>alpn: [h3]</code> 后断开？</b></summary>

<br>

1. 确认客户端内核支持 XHTTP：需 **Xray-core 较新版** 或 **mihomo 1.19+**；sing-box 暂不支持，请用 WS 节点。
2. 确认控制面面板「入站配置」已开启 XHTTP 并保存，然后**在客户端重新拉取订阅**。
3. **`alpn: [h3]` 无法连接**：单值 `h3` 会强制走 **UDP / QUIC** 且不回退 TCP。如果你选的节点 `server` 是**第三方反代 IP**（通常只转发 TCP，不转发 UDP），改成 `h3` 必连不上——请改回 `alpn: [h2]`，或把 `server` 换为 **Cloudflare 官方 Anycast 优选 IP**（如 `104.x` / `172.67.x`）。
4. **频繁断流 / 跨实例失配**：`packet-up` 和 `stream-up` 在多实例调度下可能关联失败，优先在面板切换到 **`stream-one`** 模式（单请求双工、零跨实例失配、最省免费额度），或切回 WS 节点。

</details>

<details>
<summary><b>Q4：哪些网站能直连？配了 SOCKS5 / HTTP 落地代理为什么不生效？</b></summary>

<br>

**数据面出站能力边界**：
- 普通站点：直接出站；
- Cloudflare 网段目标：自动走内置第三方反代入口池（避免 CF 回连自身触发 TCP Loop）；
- Google / YouTube / GitHub 等 443：内置假活检测与自动切反代；如仍不稳定，建议在面板配置自己的 SOCKS5 / HTTP 落地代理。

**落地代理不生效排查**：
1. 代理地址必须可**公网访问**（`127.0.0.1`、`192.168.x.x` Cloudflare 连不到）；
2. 代理服务器必须有 **IPv4** 公网地址；
3. 使用 `https://` 代理时需支持 TLS 1.3（可用 `#sni=域名` 指定握手 SNI）。

</details>

<details>
<summary><b>Q5：如何查看具体某个网站为什么连不上（诊断端点）？</b></summary>

<br>

带上你的**完整 UUID**（可在面板「入站配置」查看）请求数据面 `/__diag` 端点，可查看最近 20 条完整出站诊断日志：

```bash
curl -H "x-cfpilot-token: <你的完整 UUID>" https://<数据面域名>/__diag
```

> 出于安全考虑仅认完整 UUID，并按每分钟 10 次限速防枚举。

</details>

<details>
<summary><b>Q6：<code>/__edge_probe</code> 探针端点会被别人刷爆免费流量吗？</b></summary>

<br>

该端点用于本地优选时的真连接校验与测速，内置两层保护：单次请求最多 8 MiB，且每个 isolate 每 10 分钟总计最多 6 GiB（超出直接返回 `429`）。如需更严防护，可在 Cloudflare 控制台为该路径单独添加 Rate Limiting 规则。

</details>

---

## 进阶参考（环境变量 / Scanner / 技术实现）

<details>
<summary><b>▸ 常用环境变量、KV 键与配置备份迁移</b></summary>

<br>

配置优先级：**KV(`CONFIG`) > 环境变量 > 内置默认值**。面板「出站与高级 → 配置备份与迁移」支持脱敏导出与带差异预览的导入，换账号迁移非常方便。

| 环境变量 | 说明 |
| --- | --- |
| `UUID` / `TROJAN_PASSWORD` | VLESS UUID / Trojan 密码 |
| `WS_PATH` | WebSocket 路径（**带前导 `/`**；不要用 Pages 保留名 `PATH`） |
| `ENABLE_TROJAN` / `ENABLE_XHTTP` | 协议开关（XHTTP 默认 `false`，按需在面板打开） |
| `XHTTP_MODE` | `packet-up` / `stream-one` / `stream-up`（KV `CONFIG.xhttpMode` 优先） |
| `DATA_HOST` | 控制面生成订阅时使用的数据面域名 |
| `PANEL_PATH` / `PANEL_PASSWORD` | 面板访问路径与初始登录密码（**不是 `ADMIN_PASSWORD`**） |
| `PROXYIP` / `SOCKS5` / `HTTP_PROXY` / `NAT64` | 落地代理与 NAT64 前缀 |
| `RELAY_POOL` / `USE_BUILTIN_RELAY` | 自定义反代入口池 / 内置反代池开关 |
| `RESOLVE_PREFERRED` | 出站前自动 DoH 解析优选 IP（默认开启） |
| `SUB_VARIANTS` | 下发形态，逗号分隔（默认 `vless-ws`，可选加 `vless-xhttp`、`trojan`） |
| `OFFICIAL_IP_COUNT` / `PREFERRED_DOMAIN_COUNT` | 内置官方 IP / 优选域名数量（默认 `20` / `10`） |
| `DLS` / `MAX_LATENCY` | 订阅池最低速度 / 最高延迟过滤阈值 |

**主要 KV 键**：`CONFIG`（配置 JSON）、`CFP_DEPLOY_MANIFEST`（实例归属清单）、`LOCAL_PREFERRED_IPS`（本地优选回填结果）、`SCANNER_TOKEN`（回填令牌）。

</details>

<details>
<summary><b>▸ 本地优选器（Scanner）常用参数</b></summary>

<br>

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--host` | 必填 | 数据面域名（用作 TLS SNI / Host） |
| `--path` | `/__edge_probe` | 阶段二校验路径（对接其它项目时改为其 WS 路径，如 `/vless`） |
| `--sample` / `--top` | `6556` / `8` | 采样数量 / 返回最优条数 |
| `--countries` | — | 按国家/分组/机房码筛选，如 `HK,JP,SG`、`ASIA`、`HKG` |
| `--token` | — | 面板回填令牌（不填只输出不回填） |
| `--speed-mode` | `auto` | `probe`（自有 `/__edge_probe`）/ `url`（公开测速）/ `auto` |
| `--no-verify` | — | 仅测 101 握手，跳过响应体校验（测非 CFPilot 项目时用） |
| `--cidr` / `--ip-file` | — | 自定义网段或本地 IP 文件 |
| `cfpilot test --host <域名> --ip <IP>` | — | 逐阶段诊断单个 IP（TCP → TLS → WS 101，可加 `--speed`、`--uuid`） |

完整参数：`npx -y cfpilot@latest scan --help` 与 `npx -y cfpilot@latest test --help`。

</details>

<details>
<summary><b>▸ 技术架构总览与仓库结构</b></summary>

<br>

- **边缘内核**：单份源码构建控制面 + 数据面两套静态脱敏产物；支持 VLESS/Trojan over WS 与 VLESS over XHTTP（`stream-one` / `packet-up` / `stream-up` + XMUX + 可选 DO 会话锚点）；出站支持直连、SOCKS5、HTTP/HTTPS 代理、NAT64、双通反代入口池与假活/TLS 致命告警自动熔断重拨；鉴权采用版本化 PBKDF2 + HttpOnly Cookie + 限速。
- **本地优选器（CLI & 桌面端跨端逐位一致）**：按「网段加权 TCP 初筛 → 真实域名 SNI TLS 筛选 → WS 101 + PING/PONG 真连接校验 → 8 连接去预热稳态测速 → `/16` 去集中化选优」五步执行，支持实验性自适应网段学习与历史复测。
- **仓库结构**：

```text
CFPilot/
├── CFPilot-control.zip    # 控制面 Pages 包（手动部署用）
├── CFPilot-dataplane.zip  # 数据面 Pages 包（手动部署用）
├── _worker.js             # 数据面 Workers 单文件（手动部署用）
├── data/relay-ips.txt     # 动态保活反代入口清单
└── packages/
    ├── worker-core/       # 边缘内核 + 中文 Web 面板
    ├── cli/               # cfpilot CLI（部署 + 优选）
    ├── cli-mesh/          # cfpilot-mesh CLI（含组网）
    ├── ui/                # 桌面版与 Android 共用界面源码
    ├── desktop/           # Go 桌面版 / Docker 版 / +mesh 服务
    ├── android/           # Android 完整管理面板 App
    ├── android-mesh/      # Android 独立 +mesh 组网客户端
    └── edge-relay/        # 盲中继 + 云监测台 Worker 源码
```

</details>

---

## 免责声明与开源协议

**本项目仅用于网络技术学习与交流，不鼓励、不支持任何违法行为。**
- 使用者须自行遵守所在地法律法规及 Cloudflare 服务条款（含 Free 套餐的流量与 CPU 配额），并对自身行为负全部责任；
- 因使用本项目产生的任何后果（包括账号受限、服务中断或法律责任），本项目及作者概不负责。

开源协议：**[AGPL-3.0-only](LICENSE)** — 分发、修改本项目，或将修改后的版本部署为网络服务（含 Cloudflare Pages / Workers 托管）向他人提供时，均须按 AGPL-3.0 开源并向使用者提供修改后的源代码。
