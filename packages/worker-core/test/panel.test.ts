import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { getPanelHtml } from '../src/ui/panel'

describe('面板 gzip 往返', () => {
  it('解压后内容与源文件语义一致', async () => {
    const original = readFileSync(resolve(__dirname, '../src/ui/panel.html'), 'utf8')
    const html = await getPanelHtml()

    expect(html).toContain('<!DOCTYPE html>')
    // 冒烟断言：标题文案（与页面内可见标题一致）
    expect(html).toContain('CFPilot 管理控制台')
    expect(html).toContain('id="btnRefreshSub"')
    expect(html).toContain('id="cfgUuid"')
    // 关键 JS 逻辑仍在
    expect(html).toContain('api/v1/login')
    // 已移除废弃的「本地优选」Tab 与扫码工具引导
    expect(html).not.toContain('id="tab-optimize"')
    expect(html).not.toContain('data-tab="optimize"')
    expect(html).not.toContain('cfpilot scan')
    // 解压后体积与源文件相当（说明压缩再解压是无损的）
    expect(Buffer.byteLength(html)).toBeLessThanOrEqual(Buffer.byteLength(original))
  })
})

/**
 * 面板表单字段必须**三处齐全**：有输入框、读得到初值、提交得出去。
 *
 * 只加输入框不提交是最容易犯的错 —— 用户在面板里改了值，
 * 点保存却什么都没变（因为提交体里没这个字段）。
 */
describe('面板配置字段接线', () => {
  const html = readFileSync(resolve(__dirname, '../src/ui/panel.html'), 'utf8')

  it('单连接流量上限：有输入框、读初值、提交', () => {
    expect(html).toContain('id="cfgDataBudget"')
    // 读初值
    expect(html).toContain("$('cfgDataBudget').value")
    // 提交
    expect(html).toContain('dataBudgetMB:')
  })

  it('无响应换入口上限：有输入框、读初值、提交且夹在 1-8', () => {
    expect(html).toContain('id="cfgRelayRedial"')
    expect(html).toContain("$('cfgRelayRedial').value")
    expect(html).toContain('relayRedialMax:')
    // 面板先夹紧，后端 config-validate 再校验一次
    expect(html).toContain('Math.min(8, Math.max(1')
  })

  it('出站页保存只提交改动字段，且不碰入站开关', () => {
    const start = html.indexOf('var ADVANCED_FIELDS')
    const end = html.indexOf('function bind()', start)
    expect(start).toBeGreaterThan(0)
    expect(end).toBeGreaterThan(start)
    const block = html.slice(start, end)

    // 只提交用户改过的字段：没改过的旧值不进请求体，别的页面保存时不会被盖回去
    expect(block).toContain('advancedBaseline')
    expect(block).toContain('changedAdvancedPatch')
    // 入站字段由「入站配置」页保存，出站页不能顺手带回旧值
    expect(block).not.toContain('enableTrojan')
    expect(block).not.toContain('enableXhttp')
  })

  it('资源上限文案与当前默认值一致（默认 64，不再是「默认 0」或「默认 512」）', () => {
    expect(html).toContain('默认 64')
    expect(html).not.toContain('默认 0 = 不限制')
  })

  it('节点 UDP 支持勾选框位于 ECH 开关下方，默认关闭且读/写/脏检测齐全', () => {
    const echPos = html.indexOf('id="cfgEchOn"')
    const udpPos = html.indexOf('id="cfgSubUdp"')
    expect(echPos).toBeGreaterThan(0)
    expect(udpPos).toBeGreaterThan(echPos)
    expect(html).toContain('<input type="checkbox" id="cfgSubUdp" />')
    expect(html).toContain("$('cfgSubUdp').checked = c.subUdp === true")
    expect(html).toContain("{ key: 'subUdp', id: 'cfgSubUdp', bool: true }")
    expect(html).toContain("subUdp: $('cfgSubUdp').checked")
  })

  it('已移除联网内核检查与明暗主题切换，保持赛博朋克单主题样式，且展示 relayPool 态势', () => {
    expect(html).not.toContain('/kernel-check')
    expect(html).not.toContain('btnKernelCheck')
    expect(html).not.toContain('btnTheme')
    expect(html).not.toContain('theme-light')
    expect(html).not.toContain('cfpilot.theme')
    expect(html).toContain('#00f0ff')
    expect(html).toContain('#ff007f')
    expect(html).toContain('id="relayPoolStatus"')
    expect(html).toContain('renderRelayPoolStatus')
  })
})
