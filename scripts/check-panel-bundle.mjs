// 面板产物契约检查：解码内嵌面板，校验 script/style 占位符完整注入、核心控件与配置保存接线齐全，
// 且不含已移除的联网内核检查或明暗主题切换代码。
import { readFileSync } from 'node:fs'
import { gunzipSync } from 'node:zlib'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const generated = readFileSync(resolve(root, 'packages/worker-core/src/ui/panel.generated.ts'), 'utf8')

const match = /'([A-Za-z0-9+/=]+)'/.exec(generated)
if (!match) {
  console.error('[check-panel-bundle] 无法从 panel.generated.ts 里取出 Base64 载荷')
  process.exit(1)
}

let html = ''
try {
  html = gunzipSync(Buffer.from(match[1], 'base64')).toString('utf8')
} catch (e) {
  console.error(`[check-panel-bundle] 面板载荷解压失败：${e instanceof Error ? e.message : String(e)}`)
  process.exit(1)
}

const problems = []
const scriptCount = [...html.matchAll(/<script[^>]*>/g)].length

// 1) 占位符必须全部替换干净（漏一个 = 死 script / 丢样式）
if (/@@CFPILOT_[A-Z]+(?:_\d+)?@@/.test(html)) {
  problems.push('仍有 @@CFPILOT_*@@ 占位符残留（gen-panel 的替换没覆盖全部段落）')
}

// 2) 主应用脚本必须存在
if (scriptCount < 1) {
  problems.push(`只找到 ${scriptCount} 段 <script>，主应用脚本丢失`)
}

// 3) 已移除的联网内核检查与明暗主题切换不应残留
if (html.includes('/kernel-check') || html.includes('btnKernelCheck')) {
  problems.push('面板仍残留联网内核检查代码（kernel-check / btnKernelCheck）')
}
if (html.includes('btnTheme') || html.includes('theme-light') || html.includes('cfpilot.theme')) {
  problems.push('面板仍残留明暗主题切换代码（btnTheme / theme-light / cfpilot.theme）')
}

// 4) 运行概览页的自适应订阅地址输入框
if (!html.includes('subAdaptive')) {
  problems.push('运行概览页缺少自适应订阅地址输入框（#subAdaptive）')
}

// 5) 主应用脚本必须还在（否则整个面板是死的）
if (!html.includes('navigator.clipboard') && !html.includes('data-copy')) {
  problems.push('主应用脚本疑似丢失（找不到复制相关逻辑）')
}

// 6) 故障切换开关必须「定义 + 读取 + 保存」三处齐全
const redialHits = [...html.matchAll(/cfgAggressiveRedial/g)].length
if (redialHits < 4) {
  problems.push(`故障切换开关绑定不完整（cfgAggressiveRedial 只出现 ${redialHits} 次，应为 4 次）`)
}
if (!html.includes('aggressiveRedial:')) {
  problems.push('故障切换开关没有进入配置保存对象')
}

if (problems.length > 0) {
  console.error('[check-panel-bundle] 失败：')
  for (const p of problems) console.error(`  - ${p}`)
  process.exit(1)
}

console.log(`[check-panel-bundle] 通过：${scriptCount} 段 script 全部注入，赛博朋克控制面与自适应订阅卡片均在（${(html.length / 1024).toFixed(1)} KB）`)
