/**
 * 订阅节点 UDP 支持适配测试（Clash / Mihomo、sing-box、Xray 分享链接、Surge）。
 *
 * 各客户端内核开启/关闭 UDP 的语法差异：
 *   - Clash / Mihomo：节点布尔字段 `udp: true` / `udp: false`（省略时默认 false）；
 *   - sing-box：严格解码，无 `udp` 字段；开启时省略 `network`（允许 TCP+UDP）且仅对 VLESS 下发
 *     `packet_encoding: "xudp"`，关闭时对 VLESS / Trojan 写 `network: "tcp"`；
 *   - Xray / Base64 分享链接：Xray 出站原生支持 UDP，开启时附加 `udp=1` 兼容 Shadowrocket / Loon 等客户端；
 *   - Surge：开启时附加 `udp-relay=true`。
 */
import { describe, expect, it } from 'vitest'
import { parse as parseYaml } from 'yaml'
import { DEFAULT_CONFIG, configFromEnv, mergeConfig } from '../src/config'
import { buildConfigExport, pickImportable } from '../src/config-transfer'
import {
  renderBase64,
  renderClash,
  renderSingbox,
  renderSurge,
  trojanUri,
  vlessUri,
  type RenderContext,
} from '../src/sub-engine'
import { base64Decode } from '../src/util'
import type { UserConfig } from '../src/types'

function makeCtx(over: Partial<UserConfig> = {}): RenderContext {
  return {
    nodes: [
      { ip: '1.2.3.4', port: 443, remark: 'HKG_12_30', colo: 'HKG', latency: 12, speed: 30, source: 'local' },
      { ip: '2606:4700::1', port: 443, remark: 'SJC', colo: 'SJC', latency: 20, speed: 15, source: 'local' },
    ],
    groups: [],
    config: {
      ...DEFAULT_CONFIG,
      uuid: '11111111-2222-3333-4444-555555555555',
      trojanPassword: 'tp-password',
      enableWs: true,
      enableTrojan: true,
      enableXhttp: true,
      subVariants: 'vless-ws,vless-xhttp,trojan',
      ...over,
    },
    domain: 'cfpilot.example.com',
    port: 443,
    ports: [443],
    protocol: 'both',
    transport: 'both',
  }
}

describe('subUdp 配置默认值、环境变量、合并与导入导出', () => {
  it('出厂默认关闭，环境变量 SUB_UDP 可覆盖', () => {
    expect(DEFAULT_CONFIG.subUdp).toBe(false)
    expect(configFromEnv({}).subUdp).toBe(false)
    expect(configFromEnv({ SUB_UDP: 'false' }).subUdp).toBe(false)
    expect(configFromEnv({ SUB_UDP: '0' }).subUdp).toBe(false)
    expect(configFromEnv({ SUB_UDP: 'true' }).subUdp).toBe(true)
    expect(configFromEnv({ SUB_UDP: '1' }).subUdp).toBe(true)
  })

  it('mergeConfig 正确切换且空值/缺失回落默认关闭', () => {
    const on = mergeConfig(DEFAULT_CONFIG, { subUdp: true })
    expect(on.subUdp).toBe(true)
    const off = mergeConfig(on, { subUdp: false })
    expect(off.subUdp).toBe(false)
    const empty = mergeConfig(on, { subUdp: '' as unknown as boolean })
    expect(empty.subUdp).toBe(false)
    // 历史 KV 无 subUdp 字段时保持默认关闭
    const legacy = mergeConfig(DEFAULT_CONFIG, { subName: 'Legacy' })
    expect(legacy.subUdp).toBe(false)
  })

  it('配置备份导出与导入保留 subUdp', () => {
    const cfg = mergeConfig(DEFAULT_CONFIG, { subUdp: true })
    const exported = buildConfigExport(cfg, 0)
    expect(exported.config.subUdp).toBe(true)
    expect(pickImportable(exported.config).subUdp).toBe(true)
  })
})

describe('Clash / Mihomo 节点 UDP 支持', () => {
  it('默认关闭：vless-ws / vless-xhttp / trojan 全部显式下发 udp: false', () => {
    const yaml = renderClash(makeCtx())
    const doc = parseYaml(yaml) as { proxies: Array<Record<string, unknown>> }
    expect(doc.proxies).toHaveLength(6) // 2 节点 × 3 形态
    for (const proxy of doc.proxies) {
      expect(proxy.udp, String(proxy.name)).toBe(false)
    }
  })

  it('开启时：全部节点显式下发 udp: true', () => {
    const yaml = renderClash(makeCtx({ subUdp: true }))
    const doc = parseYaml(yaml) as { proxies: Array<Record<string, unknown>> }
    expect(doc.proxies).toHaveLength(6)
    for (const proxy of doc.proxies) {
      expect(proxy.udp, String(proxy.name)).toBe(true)
    }
  })

  it('与 ECH 同时开启时仍合法解析且保留 udp: true', () => {
    const yaml = renderClash(makeCtx({ ech: true, subUdp: true }))
    const doc = parseYaml(yaml) as { proxies: Array<Record<string, unknown>> }
    for (const proxy of doc.proxies) {
      expect(proxy.udp).toBe(true)
      expect((proxy['ech-opts'] as Record<string, unknown>)?.enable).toBe(true)
    }
  })
})

describe('Sing-box 节点 UDP 支持（严格解码跨版本兼容）', () => {
  it('开启时：不下发未知的 udp 字段；vless 省略 network 并下发 packet_encoding=xudp，trojan 省略 network 且无 packet_encoding', () => {
    const raw = renderSingbox(makeCtx({ subUdp: true }))
    const json = JSON.parse(raw) as { outbounds: Array<Record<string, unknown>> }
    const vlessNodes = json.outbounds.filter((o) => o.type === 'vless')
    const trojanNodes = json.outbounds.filter((o) => o.type === 'trojan')
    expect(vlessNodes).toHaveLength(2)
    expect(trojanNodes).toHaveLength(2)

    const allowedVless = new Set(['type', 'tag', 'server', 'server_port', 'uuid', 'packet_encoding', 'network', 'tls', 'transport'])
    const allowedTrojan = new Set(['type', 'tag', 'server', 'server_port', 'password', 'network', 'tls', 'transport'])

    for (const ob of vlessNodes) {
      expect(ob.udp).toBeUndefined()
      expect(ob.network).toBeUndefined()
      expect(ob.packet_encoding).toBe('xudp')
      for (const key of Object.keys(ob)) {
        expect(allowedVless.has(key), `vless 出现未知字段 ${key}`).toBe(true)
      }
    }
    for (const ob of trojanNodes) {
      expect(ob.udp).toBeUndefined()
      expect(ob.network).toBeUndefined()
      expect(ob.packet_encoding).toBeUndefined()
      for (const key of Object.keys(ob)) {
        expect(allowedTrojan.has(key), `trojan 出现未知字段 ${key}`).toBe(true)
      }
    }
  })

  it('默认关闭：vless 与 trojan 均写入 network="tcp"，不下发 packet_encoding 或 udp', () => {
    const json = JSON.parse(renderSingbox(makeCtx())) as {
      outbounds: Array<Record<string, unknown>>
    }
    const vlessNodes = json.outbounds.filter((o) => o.type === 'vless')
    const trojanNodes = json.outbounds.filter((o) => o.type === 'trojan')
    expect(vlessNodes).toHaveLength(2)
    expect(trojanNodes).toHaveLength(2)

    for (const ob of vlessNodes) {
      expect(ob.udp).toBeUndefined()
      expect(ob.network).toBe('tcp')
      expect(ob.packet_encoding).toBeUndefined()
    }
    for (const ob of trojanNodes) {
      expect(ob.udp).toBeUndefined()
      expect(ob.network).toBe('tcp')
      expect(ob.packet_encoding).toBeUndefined()
    }
  })
})

describe('Xray / Base64 分享链接节点 UDP 参数', () => {
  it('开启时：vless-ws / vless-xhttp / trojan 链接均携带 udp=1', () => {
    const ctx = makeCtx({ subUdp: true })
    const links = base64Decode(renderBase64(ctx)).split('\n')
    expect(links).toHaveLength(6)
    for (const link of links) {
      expect(new URL(link).searchParams.get('udp'), link).toBe('1')
    }
    expect(new URL(vlessUri(ctx.nodes[0]!, ctx, 'ws')).searchParams.get('udp')).toBe('1')
    expect(new URL(vlessUri(ctx.nodes[0]!, ctx, 'xhttp')).searchParams.get('udp')).toBe('1')
    expect(new URL(trojanUri(ctx.nodes[0]!, ctx)).searchParams.get('udp')).toBe('1')
  })

  it('默认关闭：分享链接不携带 udp 参数', () => {
    const ctx = makeCtx()
    const links = base64Decode(renderBase64(ctx)).split('\n')
    expect(links).toHaveLength(6)
    for (const link of links) {
      expect(new URL(link).searchParams.get('udp'), link).toBeNull()
    }
  })
})

describe('Surge 节点 UDP 支持', () => {
  it('开启时：vless 与 trojan 节点行均附加 udp-relay=true', () => {
    const body = renderSurge(makeCtx({ subUdp: true }))
    const proxyLines = body.split('\n').filter((l) => l.includes(' = vless,') || l.includes(' = trojan,'))
    expect(proxyLines).toHaveLength(4) // 2 节点 × (vless-ws + trojan)
    for (const line of proxyLines) {
      expect(line).toContain('udp-relay=true')
    }
  })

  it('默认关闭：不附加 udp-relay=true', () => {
    const body = renderSurge(makeCtx())
    const proxyLines = body.split('\n').filter((l) => l.includes(' = vless,') || l.includes(' = trojan,'))
    expect(proxyLines).toHaveLength(4)
    for (const line of proxyLines) {
      expect(line).not.toContain('udp-relay')
    }
  })
})
