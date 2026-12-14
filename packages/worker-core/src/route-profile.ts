/**
 * 分流规则配置（route profiles）解析。
 *
 * 把 `assets/route-profiles.ini`（Clash 风格的分流规则 + 代理组定义）
 * 内联进内核，使 Clash / mihomo 订阅**自带分流规则** ——
 * 用户导入订阅后不用再自己找规则，YouTube / Netflix / OpenAI 等自动走代理。
 *
 * ## 设计取舍
 *
 * **方案 A：构建期内联**，不在运行时发外网请求。
 * 理由：
 *   - 铁律 8 要求零运行时依赖；ini 里的 `ruleset=` 指向的仍是
 *     社区公共远端 list，**分流数据永远是新的**，
 *     只有「用哪些 list + 怎么分组」的结构固定；
 *   - 运行时 fetch 会给每次订阅增加一次外网请求，失败还要回退，
 *     且 Cloudflare 对 Worker 的出站有限制（铁律 29）。
 *
 * 用户可在 KV 里写 `ROUTE_PROFILE` 覆盖内置配置（留空 = 用内置）。
 *
 * ## ini 格式（与社区通用格式一致）
 *
 * ```ini
 * [custom]
 * ruleset=🎯 全球直连,https://.../CFnat.list
 * custom_proxy_group=🚀 节点选择`select`[]♻️ 自动选择`[]DIRECT
 * ```
 *
 * - `ruleset=<策略组>,<规则URL或内联规则>`；
 * - `custom_proxy_group=<组名>\`<类型>\`[<正则>]\`<URL>\`<interval>[`成员...]`，
 *   反引号分隔，与常见的订阅转换格式相同。
 */

/** 一条分流规则 */
export interface RouteRule {
  /** 策略组名（如「🚀 节点选择」）；`[]GEOIP,CN` 形式下为目标动作 */
  group: string
  /** 规则内容：URL（`ruleset=`）或内联规则（`[]GEOIP,CN` / `MATCH`） */
  value: string
  /** 是否为内联规则（`[]` 开头） */
  inline: boolean
  /**
   * Clash YAML 规则行的**原文**（如 `GEOSITE,youtube,CFPilot`）。
   *
   * 存在时渲染时**逐字输出**，不经过 ini 的动作推导 ——
   * 内置规则里有 `REJECT` 目标与 `no-resolve` 后缀，
   * ini 格式表达不了，必须原样保留。
   */
  raw?: string
}

/**
 * Clash YAML 规则类型白名单。
 *
 * ⚠️ **不含 `RULE-SET`** —— 它需要配套的 `rule-providers:` 段，
 * 缺了 Clash 报 `rule set [X] not found` 并**让整份订阅加载失败**。
 * 远端 ruleset 一律忽略（见 `renderRouteProfile` 的说明）。
 *
 * 用「空格分隔的字符串」而不是数组字面量：规则类型集中在一行，
 * 增删只改这一处，不会漏逗号。
 */
const YAML_RULE_TYPES = new Set(
  'GEOSITE GEOIP GEOIP-CIDR DOMAIN DOMAIN-SUFFIX DOMAIN-KEYWORD IP-CIDR IP-CIDR6 SRC-IP-CIDR DST-PORT SRC-PORT PROCESS-NAME MATCH'.split(
    ' '
  )
)

/**
 * 解析一行 Clash YAML 规则（形如 `- GEOSITE,youtube,CFPilot`）。
 *
 * 动作（策略组）在**渲染时**才校验 —— 因为可用的组名取决于订阅实际生成了哪些组，
 * 解析时还不知道。
 *
 * @param body 去掉 `- ` 后的规则体
 * @returns 规则；类型不认识时返回 null（该行被跳过）
 */
function parseYamlRule(body: string): RouteRule | null {
  const tokens = body.split(',').map((t) => t.trim())
  const type = (tokens[0] ?? '').toUpperCase()
  if (!YAML_RULE_TYPES.has(type)) return null
  // MATCH 只有「类型 + 动作」两段，其余规则是「类型 + 值 + 动作[+ no-resolve]」
  const isMatch = type === 'MATCH'
  const action = tokens[isMatch ? 1 : 2] ?? ''
  if (!action) return null
  if (!isMatch && tokens.length > 4) return null
  if (!isMatch && tokens.length === 4 && !/^no-resolve$/i.test(tokens[3]!)) return null
  return {
    group: action,
    value: tokens.slice(0, isMatch ? 1 : 2).join(','),
    inline: true,
    raw: body.trim(),
  }
}

/** 一个代理组 */
export interface ProxyGroup {
  name: string
  type: string
  /** url-test / fallback / load-balance 用的探测 URL */
  url?: string
  /** 探测间隔（秒） */
  interval?: number
  /** 正则过滤（url-test 的 filter） */
  regex?: string
  /** 成员列表：组名、`DIRECT`、`REJECT` 或 `.*`（通配） */
  members: string[]
}

export interface RouteProfile {
  rules: RouteRule[]
  groups: ProxyGroup[]
}

/**
 * 解析 ini 文本。
 *
 * 容错：无法识别的行静默跳过（ini 是社区维护的，随时可能加新键），
 * 但 `[custom]` 节标记缺失时仍尝试解析 —— 有些导出工具不带节头。
 */
export function parseRouteProfile(text: string): RouteProfile {
  const rules: RouteRule[] = []
  const groups: ProxyGroup[] = []

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    // 空行 / 注释 / 节头
    if (!line || line.startsWith(';') || line.startsWith('#')) continue
    if (line.startsWith('[') && line.endsWith(']')) continue

    // Clash YAML 规则行：`- GEOSITE,youtube,CFPilot`
    //
    // ## 为什么也要认这种写法
    //
    // 面板「分流规则原文」框现在展示的是**当前生效的规则**（内置或自定义），
    // 而内置规则就是 YAML 形态（`buildBuiltinRules` 产出的就是 `- GEOSITE,...`）。
    // 用户在框里看到 YAML、编辑后保存 —— 后端必须能读回来，
    // 否则「读到的和保存的不是一回事」，改了就等于没改。
    if (line.startsWith('- ')) {
      const rule = parseYamlRule(line.slice(2).trim())
      if (rule) rules.push(rule)
      continue
    }

    if (line.startsWith('ruleset=')) {
      const body = line.slice('ruleset='.length)
      const comma = body.indexOf(',')
      if (comma < 0) continue
      const group = body.slice(0, comma).trim()
      const value = body.slice(comma + 1).trim()
      if (!group || !value) continue
      rules.push({ group, value, inline: value.startsWith('[]') })
      continue
    }

    if (line.startsWith('custom_proxy_group=')) {
      const group = parseProxyGroup(line.slice('custom_proxy_group='.length))
      if (group) groups.push(group)
      continue
    }
    // 其余键（enable_rule_generator 等）忽略
  }

  return { rules, groups }
}

/**
 * 解析 `custom_proxy_group=` 行。
 *
 * 格式（反引号分隔）：
 * ```
 * 组名`类型`[正则`]URL`interval[`成员1`成员2...]
 * ```
 * 例：
 * ```
 * ♻️ 自动选择`url-test`.*`http://www.gstatic.com/generate_204`300
 * 🚀 节点选择`select`[]♻️ 自动选择`[]DIRECT`.*
 * 🇭🇰 香港节点`load-balance`(港|HK|hk)`https://captive.apple.com/...`300
 * ```
 *
 * ⚠️ 成员名可能带 `[]` 前缀（「引用已有组」语法），
 * 解析时剥掉 —— 否则 Clash 会去找名为 `[]DIRECT` 的组而失败。
 */
function parseProxyGroup(body: string): ProxyGroup | null {
  const parts = body.split('`')
  const name = (parts[0] ?? '').trim()
  const type = (parts[1] ?? '').trim()
  if (!name || !type) return null

  /** 剥掉成员的 `[]` 前缀 */
  const cleanMember = (raw: string): string => {
    const v = raw.trim()
    return v.startsWith('[]') ? v.slice(2).trim() : v
  }

  const group: ProxyGroup = { name, type, members: [] }

  if (type === 'select') {
    // select`成员1`成员2...
    for (const m of parts.slice(2)) {
      const v = cleanMember(m)
      if (v) group.members.push(v)
    }
    return group
  }

  if (type === 'url-test' || type === 'fallback' || type === 'load-balance') {
    // 类型`[正则`]URL`interval[`成员...]
    let idx = 2
    // 第一段可能是正则（select 通配 `.*`）或 URL
    const first = (parts[idx] ?? '').trim()
    if (first && !/^https?:\/\//i.test(first)) {
      group.regex = first
      idx++
    }
    const url = (parts[idx] ?? '').trim()
    if (/^https?:\/\//i.test(url)) {
      group.url = url
      idx++
    }
    const interval = (parts[idx] ?? '').trim()
    if (/^\d+$/.test(interval)) {
      group.interval = Number(interval)
      idx++
    }
    for (const m of parts.slice(idx)) {
      const v = cleanMember(m)
      if (v) group.members.push(v)
    }
    // 没写成员时给通配
    if (group.members.length === 0) group.members.push('.*')
    return group
  }

  // 未知类型：把剩余段全当成员，尽量可用
  for (const m of parts.slice(2)) {
    const v = cleanMember(m)
    if (v) group.members.push(v)
  }
  return group
}

/**
 * 把解析出的 profile 渲染成 Clash YAML 的 `rules:` 与 `proxy-groups:` 两段。
 *
 * ## 与 CFPilot 自有订阅的衔接
 *
 * 我们的订阅已经生成了 `proxies:`（节点）和两个基础组
 * （`CFPilot` / `自动选择` / `故障转移`）。ini 里的代理组要**挂到这些节点上**：
 *
 * - ini 里的「节点选择」类组 → 指向 `CFPilot` 组
 * - ini 里的 `♻️ 自动选择`（url-test）→ 已经由我们生成，跳过避免重复
 * - ini 里的国家组（`🇭🇰 香港节点` 等）→ 用其正则过滤我们的节点名
 *
 * @param ourMainGroup 我们订阅里的主策略组名（节点都挂在它下面）
 * @param ourAutoGroup 我们订阅里的自动选择组名（url-test），ini 里有同名则跳过
 */
export function renderRouteProfile(
  profile: RouteProfile,
  options: {
    mainGroup: string
    autoGroup: string
    nodeNames: readonly string[]
    extraGroups?: readonly string[]
  }
): { rules: string[]; groups: string[] } {
  const { mainGroup, autoGroup, extraGroups = [] } = options
  const ruleLines: string[] = []
  const groupLines: string[] = []
  const emitted = new Set<string>()

  // ini 里定义、且**实际会输出**的组名（含内置故障转移及传入的附加组）。
  const knownActions = new Set<string>(['DIRECT', 'REJECT', mainGroup, autoGroup, ...extraGroups])
  // bareName（去 emoji 前缀）→ 实际输出的完整组名：避免规则写 bareName 时产出悬空目标（M-17）
  const bareToFull = new Map<string, string>()

  // ---- 代理组 ----
  for (const g of profile.groups) {
    if (emitted.has(g.name)) continue

    // 我们已经生成过的组跳过（避免重复定义导致 Clash 报错）。
    const bareName = g.name.replace(/^[^\p{L}\p{N}]+/u, '').trim()
    if (bareName === mainGroup || bareName === autoGroup) continue
    if (g.name === mainGroup || g.name === autoGroup) continue

    const isMainSelector =
      g.type === 'select' &&
      (g.members.includes('.*') || g.members.some((m) => /自动选择|auto/i.test(m)))
    if (isMainSelector) continue

    emitted.add(g.name)
    knownActions.add(g.name)
    if (bareName && bareName !== g.name && !bareToFull.has(bareName)) {
      bareToFull.set(bareName, g.name)
    }

    groupLines.push(`  - name: ${yamlStr(g.name)}`)
    groupLines.push(`    type: ${yamlStr(g.type)}`)

    if (g.type !== 'select' && g.url) {
      groupLines.push(`    url: ${yamlStr(g.url)}`)
      groupLines.push(`    interval: ${g.interval ?? 300}`)
    }

    // 成员
    if (g.type === 'select') {
      groupLines.push('    proxies:')
      const members = g.members.map((m) => resolveMember(m, mainGroup, autoGroup))
      if (members.length === 0) {
        groupLines.push(`      - ${yamlStr(mainGroup)}`)
      } else {
        for (const m of members) groupLines.push(`      - ${yamlStr(m)}`)
      }
    } else {
      groupLines.push('    proxies:')
      groupLines.push(`      - ${yamlStr(mainGroup)}`)
    }
  }

  // ---- 分流规则 ----
  for (const r of profile.rules) {
    if (r.raw !== undefined) {
      if (knownActions.has(r.group)) {
        ruleLines.push(`  - ${r.raw}`)
      } else {
        const mapped = bareToFull.get(r.group)
        if (mapped) {
          // 把裸组名重写为实际输出的带前缀组名，杜绝 Clash 找不到策略组（M-17）
          const tokens = r.raw.split(',').map((t) => t.trim())
          const idx = (tokens[0] ?? '').toUpperCase() === 'MATCH' ? 1 : 2
          if (idx < tokens.length) {
            tokens[idx] = mapped
            ruleLines.push(`  - ${tokens.join(',')}`)
          }
        }
      }
      continue
    }
    if (!r.inline) continue // 远端 ruleset 跳过 —— 见上方说明
    const inner = r.value.slice(2).trim()
    if (!inner || /[\r\n]/.test(inner)) continue
    const action = /直连|direct/i.test(r.group) ? 'DIRECT' : mainGroup
    if (/^FINAL$/i.test(inner)) {
      ruleLines.push(`  - MATCH,${action}`)
    } else {
      // 内联 ruleset= 同样走规则类型白名单校验，防止 `[]RULE-SET,...` 绕过 RULE-SET 禁令（M-17）
      const ruleType = (inner.split(',')[0] ?? '').trim().toUpperCase()
      if (!YAML_RULE_TYPES.has(ruleType) || ruleType === 'MATCH') continue
      ruleLines.push(`  - ${inner},${action}`)
    }
  }

  return { rules: ruleLines, groups: groupLines }
}

/**
 * 订阅里的主策略组名（节点都挂在它下面）。
 *
 * ⚠️ 单一来源：`sub-engine.ts` 生成 proxy-groups 时用它，
 * 面板展示内置规则时也用它 —— 两处不一致会让用户看到
 * 「框里的规则指向一个不存在的组」。
 */
export const ROUTE_MAIN_GROUP = 'CFPilot'

/** 内置分流规则（不依赖任何远端规则集）。
 *
 * ## 设计原则
 *
 * 1. **零外部依赖**：只用 `GEOSITE` / `GEOIP`，Clash 内核自带地理库，
 *    不需要 `rule-providers`、不需要下载、不会出现 `rule set not found`。
 * 2. **只用「确实存在」的分类**：下面每个 GEOSITE 分类名都经过
 *    `geosite.dat` 实际解析验证（见 §事故记录）。
 * 3. **顺序即优先级**：具体站点先匹配，再看通用代理/直连，最后 MATCH 兜底。
 *
 * ## ⚠️ 事故记录：分类名必须实测
 *
 * 上一版用了 `GEOSITE,wikipedia`，Clash Verge 报：
 *
 *     rules[18] [GEOSITE,wikipedia,CFPilot] error:
 *     load GeoSite data error, ... list wikipedia not found in geosite.dat
 *
 * **整个配置加载失败**。原因：mihomo 的 geosite.dat 里根本没有
 * `wikipedia` 分类（只有 `WIKIMEDIA` / `WIKIHOW`）。
 *
 * 另外两个容易踩的点：
 *   - geosite.dat 里的分类名是**全大写**（`YOUTUBE`），但 mihomo 查表
 *     时忽略大小写，所以写小写也能查到 —— 唯独「不存在」才报错；
 *   - **任何一个分类不存在，整份配置就加载失败**，不是跳过该条。
 *     因此宁可少写几条，也不要凭想象加。
 *
 * 当前使用的分类均已验证存在于 mihomo 官方 geosite.dat。
 *
 * @param mainGroup 主策略组名（节点都挂在它下面）
 */
export function buildBuiltinRules(mainGroup: string): string[] {
  return [
    // ---- 广告与追踪：直接拒绝 ----
    `  - GEOSITE,category-ads-all,REJECT`,

    // ---- 媒体：走代理 ----
    `  - GEOSITE,youtube,${mainGroup}`,
    `  - GEOSITE,netflix,${mainGroup}`,
    `  - GEOSITE,disney,${mainGroup}`,
    `  - GEOSITE,primevideo,${mainGroup}`,
    `  - GEOSITE,hbo,${mainGroup}`,
    `  - GEOSITE,bahamut,${mainGroup}`,
    `  - GEOSITE,spotify,${mainGroup}`,
    `  - GEOSITE,tiktok,${mainGroup}`,

    // ---- AI / 开发服务：走代理（地区敏感） ----
    `  - GEOSITE,openai,${mainGroup}`,
    `  - GEOSITE,anthropic,${mainGroup}`,
    `  - GEOSITE,google-gemini,${mainGroup}`,
    `  - GEOSITE,github,${mainGroup}`,

    // ---- 常见被墙站点：走代理 ----
    `  - GEOSITE,telegram,${mainGroup}`,
    `  - GEOSITE,google,${mainGroup}`,
    `  - GEOSITE,twitter,${mainGroup}`,
    `  - GEOSITE,facebook,${mainGroup}`,
    `  - GEOSITE,instagram,${mainGroup}`,
    // ⚠️ 不要写 `GEOSITE,wikipedia` —— 该分类在 geosite.dat 里**不存在**
    // （只有 WIKIMEDIA / WIKIHOW），写上会让整份配置加载失败。
    // 维基百科的域名落在 GEOSITE,wikimedia 里。
    `  - GEOSITE,wikimedia,${mainGroup}`,

    // ---- 国内：直连（含局域网与保留地址） ----
    `  - GEOIP,LAN,DIRECT,no-resolve`,
    `  - GEOSITE,cn,DIRECT`,
    `  - GEOIP,CN,DIRECT`,

    // ---- 兜底：其余走代理 ----
    `  - MATCH,${mainGroup}`,
  ]
}

/** 把 ini 里的成员引用翻译成我们订阅里存在的名字 */
function resolveMember(member: string, mainGroup: string, autoGroup: string): string {
  const m = member.trim()
  if (!m) return mainGroup
  if (m === 'DIRECT' || m === 'REJECT') return m
  if (m === '.*') return mainGroup
  // 指向我们已生成的组
  if (/自动选择|auto/i.test(m)) return autoGroup
  if (/节点选择|proxy|main/i.test(m)) return mainGroup
  // 其余按组名保留（可能是 ini 里定义的其他组）
  return m
}

/** YAML 字符串：含特殊字符时加双引号 */
function yamlStr(value: string): string {
  if (/^[A-Za-z0-9._-]+$/.test(value)) return value
  // 双引号 YAML 标量必须先转义反斜杠，再转义双引号；控制字符直接剔除，
  // 否则自定义组名可能生成非法 YAML 或注入后续键（审计 A10）。
  const safe = value.replace(/[\u0000-\u001f\u007f]/g, '').replace(/\\/g, '\\\\').replace(/"/g, '\\"')
  return `"${safe}"`
}

/**
 * 高层入口：解析 ini 文本并渲染成 Clash 订阅的 rules / proxy-groups 段。
 *
 * ## 用途
 *
 * 内核**默认不再内嵌**任何规则配置文件，`renderClash` 会直接用
 * `buildBuiltinRules()` 生成 GEOSITE/GEOIP 规则。
 *
 * 这个函数只服务于「用户在 KV 的 `ROUTE_PROFILE` 里写自定义 ini」的高级场景。
 * 传入空字符串时返回空，调用方自动回落到内置规则。
 *
 * ⚠️ 即使这里解析出了远端 `ruleset=`，渲染时也会**全部忽略**
 * （见 `renderRouteProfile`），因为把远端规则集翻译成 `RULE-SET`
 * 需要配套 `rule-providers:`，缺了会让 Clash 报
 * `rule set not found` 并使整个订阅加载失败。
 *
 * @param text ini 原文（KV 覆盖的；空串 = 用内置规则）
 */
export function renderRouteSections(
  text: string,
  options: { mainGroup: string; autoGroup: string; extraGroups?: readonly string[] }
): { rules: string[]; groups: string[] } {
  if (!text.trim()) return { rules: [], groups: [] }
  const profile = parseRouteProfile(text)
  return renderRouteProfile(profile, { ...options, nodeNames: [] })
}

/**
 * 内置分流规则的**可编辑文本**（YAML 规则行形态）。
 *
 * ## 为什么需要它
 *
 * 面板「分流规则原文」框要展示**当前生效的规则**。
 * 用户没写自定义规则时，生效的就是内置规则 ——
 * 框里必须能读到它们，用户才知道自己在改什么、改成什么样。
 *
 * 之前这个框只显示 KV 里的 `ROUTE_PROFILE`：
 * 没写自定义规则时是**空字符串**，用户看到的是「什么都没有」，
 * 而订阅里其实有一整套 GEOSITE/GEOIP 规则 ——
 * **读到的东西和实际生效的不是一回事**，这正是「读取不到内置内容」的根因。
 *
 * ## 形态
 *
 * 输出 `- GEOSITE,youtube,CFPilot` 这样的 YAML 规则行：
 * 与 `buildBuiltinRules()` 的产物同构，可被 `parseRouteProfile` 读回，
 * 也能被用户直接编辑后保存（`renderRouteProfile` 对 YAML 行逐字输出）。
 */
export function buildBuiltinProfileText(mainGroup: string): string {
  return buildBuiltinRules(mainGroup).join('\n')
}
