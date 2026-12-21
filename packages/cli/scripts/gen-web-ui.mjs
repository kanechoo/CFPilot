// 将 packages/cli/src/deploy/web-ui.html 内联为 TypeScript 字符串常量，
// 保证 tsc / vitest / esbuild 与 npm i -g cfpilot 全局安装后均可零文件依赖运行。
import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const srcHtml = resolve(here, '../src/deploy/web-ui.html')
const outTs = resolve(here, '../src/deploy/web-ui.generated.ts')

const html = readFileSync(srcHtml, 'utf8')
const output = `// 本文件由 packages/cli/scripts/gen-web-ui.mjs 自动生成，请勿手改。\nexport const DEPLOY_WEB_UI_HTML = ${JSON.stringify(html)}\n`
writeFileSync(outTs, output, 'utf8')
console.log(`[cfpilot] 已生成 ${outTs} (${(html.length / 1024).toFixed(1)} KB)`)
