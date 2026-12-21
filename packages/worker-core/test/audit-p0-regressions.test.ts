import { describe, expect, it, vi, beforeEach } from 'vitest'
import { transform as esbuildTransform } from 'esbuild'
import { parse as parseYaml } from 'yaml'
// @ts-expect-error obfuscate.mjs is an untyped ESM build script
import { desensitizeControlPlane, desensitizeDataPlane } from '../scripts/obfuscate.mjs'
import { vlessFlow, parseVlessBuffer, validateVlessHeader, vlessAuthFailed, uuidToBytes } from '../src/protocols/vless'
import { parseTrojanBuffer, trojanPasswordHash } from '../src/protocols/trojan'
import { parseIpv6 } from '../src/protocols/address'
import { ByteStream } from '../src/protocols/stream'
import { DnsUdpSession } from '../src/protocols/udp-dns'
import { blockedTarget } from '../src/outbound/guard'
import { clearEndpointHealth, isEndpointCooled, recordEndpointFailure } from '../src/outbound/endpoint-health'
import { clearProxyHealth, isProxyInCooldown, recordProxyFailure } from '../src/outbound/proxy-health'
import { buildRouteCandidates, isCloudflareIpv4 } from '../src/outbound/route'
import { nat64Address } from '../src/outbound/dial'
import { normalizeNat64 } from '../src/config-values'
import { DEFAULT_CONFIG, mergeConfig, readFreshConfig, stripFactoryOverlays } from '../src/config'
import { CF_IPV4_CIDRS } from '../src/data/pools'
import {
  filterByCountries,
  parseCsvText,
  renderClash,
  renderSurge,
  sampleFromCidrs,
  vlessUri,
  type RenderContext,
} from '../src/sub-engine'
import { parseRouteProfile, renderRouteProfile } from '../src/route-profile'
import { loadSubSecret, resetSubSecretState, signSubToken, verifySubToken } from '../src/sub-token'
import { KvStore, MemoryStore } from '../src/store'
import { handleApi } from '../src/api'
import { ensureBootstrap } from '../src/auth'
import { validateConfigPatch } from '../src/config-validate'

const UUID = '11111111-2222-3333-4444-555555555555'

describe('P0 审计回归：混淆器运算符优先级、嵌套脱敏与解构（C-1 / H-8 / M-18）', () => {
  it('模板字符串改写保留 ?? / - / + 运算符优先级并递归脱敏插值内的敏感字面量', async () => {
    const src = `
      export function f(g, total, cap, i, cond) {
        const a = \`    interval: \${g.interval ?? 300}\`;
        const b = \`候选节点超过上限，已截断 \${total - cap} 条\`;
        const c = \`字段 第 \${i + 1} 行：节点配置错误\`;
        const d = \`prefix \${cond ? "trojan" : "vless"} suffix\`;
        return { a, b, c, d };
      }
    `
    const out = await desensitizeControlPlane(src)
    // M-18：插值表达式内部的 "trojan" / "vless" 字面量不再以明文残留
    expect(out).not.toMatch(/"trojan"|"vless"/)

    // 实测执行脱敏产物验证运行时值完全不变（C-1）
    const fn = new Function(
      `${out.replace(/\bexport\s+/, '')}; return f;`
    )() as (g: { interval?: number }, total: number, cap: number, i: number, cond: boolean) => Record<string, string>
    const res = fn({}, 100, 20, 0, true)
    expect(res.a).toBe('    interval: 300')
    expect(res.b).toBe('候选节点超过上限，已截断 80 条')
    expect(res.c).toBe('字段 第 1 行：节点配置错误')
    expect(res.d).toBe('prefix trojan suffix')
  })

  it('full 模式保留解构默认值、rest 与数组解构语义（H-8）', async () => {
    // 1) 真实构建链路：esbuild 压缩标识符后再经 desensitizeDataPlane（含敏感属性名 trojanPath / xhttpPath）
    const src = `
      export function g(obj, arr) {
        const { trojanPath = "/default", ...rest } = obj;
        const [xhttpPath = "/x"] = arr;
        return { trojanPath, rest, xhttpPath };
      }
    `
    const minified = (await esbuildTransform(src, { loader: 'js', minify: true })).code
    const out = await desensitizeDataPlane(minified)
    const fn = new Function(
      `${out.replace(/\bexport\s+/, '')}; return g;`
    )() as (obj: Record<string, unknown>, arr: unknown[]) => {
      trojanPath: string
      rest: Record<string, unknown>
      xhttpPath: string
    }
    expect(fn({ extra: 1 }, [])).toEqual({
      trojanPath: '/default',
      rest: { extra: 1 },
      xhttpPath: '/x',
    })
    expect(fn({ trojanPath: '/custom', extra: 2 }, ['/arr'])).toEqual({
      trojanPath: '/custom',
      rest: { extra: 2 },
      xhttpPath: '/arr',
    })

    // 2) 未压缩直通：覆盖对象简写绑定 / 赋值解构默认值（ALL-CAPS 触发 isSensitiveName）
    const shorthandSrc = `
      function h(obj, obj2, arr) {
        const { MY_ENV = "d1", ...tail } = obj;
        let OTHER_ENV;
        ({ OTHER_ENV = "d2" } = obj2);
        const [ARR_ENV = "d3"] = arr;
        return { MY_ENV, OTHER_ENV, ARR_ENV, tail };
      }
    `
    const out2 = await desensitizeDataPlane(shorthandSrc)
    const fn2 = new Function(`${out2}; return h;`)() as (
      obj: Record<string, unknown>,
      obj2: Record<string, unknown>,
      arr: unknown[]
    ) => Record<string, unknown>
    expect(fn2({ k: 1 }, {}, [])).toEqual({
      MY_ENV: 'd1',
      OTHER_ENV: 'd2',
      ARR_ENV: 'd3',
      tail: { k: 1 },
    })
    expect(fn2({ MY_ENV: 'v1', k: 2 }, { OTHER_ENV: 'v2' }, ['v3'])).toEqual({
      MY_ENV: 'v1',
      OTHER_ENV: 'v2',
      ARR_ENV: 'v3',
      tail: { k: 2 },
    })
  })
})

describe('P0 审计回归：VLESS / Trojan / Address / Stream / DNS（C-2 / H-14 / H-15 / M-1 / M-3）', () => {
  it('vlessFlow 遇负 32 位 varint 长度立即返回空串而非死循环（C-2）', () => {
    const malicious = new Uint8Array([0x12, 0xfa, 0xff, 0xff, 0xff, 0x0f])
    expect(vlessFlow(malicious)).toBe('')
  })

  it('parseVlessBuffer 对 Mux(0x03) 立即解析并返回供 validateVlessHeader 拒绝（M-3）', () => {
    const uuid = uuidToBytes(UUID)!
    const muxFrame = new Uint8Array([0x00, ...uuid, 0x00, 0x03])
    const parsed = parseVlessBuffer(muxFrame, UUID)
    expect(parsed).not.toBeNull()
    expect(validateVlessHeader(parsed!.header)).toContain('Mux')
  })

  it('vlessAuthFailed 在空/非法 UUID 下 fail-closed 返回 true', () => {
    expect(vlessAuthFailed(new Uint8Array(17), '')).toBe(true)
    expect(vlessAuthFailed(new Uint8Array(17), 'invalid-uuid')).toBe(true)
  })

  it('parseTrojanBuffer 拒绝非法 command（如 0x02 BIND）', () => {
    const hash = new TextEncoder().encode(trojanPasswordHash('pw'))
    const bad = new Uint8Array([
      ...hash,
      0x0d, 0x0a,
      0x02, // 非法 command
      0x01, 1, 2, 3, 4,
      0x01, 0xbb,
      0x0d, 0x0a,
    ])
    expect(parseTrojanBuffer(bad, 'pw')).toBeNull()
  })

  it('parseIpv6 拒绝截断无 :: 字符串及 8 组带 :: 字符串（M-1）', () => {
    expect(parseIpv6('1:2')).toBeNull()
    expect(parseIpv6('1:2:3:4::5:6:7:8')).toBeNull()
    expect(parseIpv6('2001:db8::1')).toEqual([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1])
  })

  it('ByteStream.release() 遇到 0 字节分片不死锁（H-15）', async () => {
    const src = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new Uint8Array([1, 2]))
        c.enqueue(new Uint8Array(0))
        c.enqueue(new Uint8Array([3, 4]))
        c.close()
      },
    })
    const bs = new ByteStream(src)
    expect(Array.from((await bs.readExactly(2))!)).toEqual([1, 2])
    const released = bs.release().getReader()
    const next = await released.read()
    expect(next.done).toBe(false)
    expect(Array.from(next.value!)).toEqual([3, 4])
    expect((await released.read()).done).toBe(true)
  })

  it('DnsUdpSession filterAaaa 删除 AAAA 后正确解压后续 RR 的压缩指针（H-14）', async () => {
    // 构造 DNS 响应：Question(example.com) + Answer1(AAAA 指向 QNAME 0xc00c) + Answer2(A 指向 Answer1 的 CNAME/NAME 0xc00c)
    // 其中 Answer1 含独立标签名 `a.example.com`，Answer2 的 NAME 通过压缩指针指向 Answer1 的位置（将被删除！）
    const qname = [7, ...new TextEncoder().encode('example'), 3, ...new TextEncoder().encode('com'), 0]
    const header = [
      0x12, 0x34, // ID
      0x81, 0x80, // QR=1, RD=1, RA=1
      0x00, 0x01, // QDCOUNT=1
      0x00, 0x02, // ANCOUNT=2
      0x00, 0x00, // NSCOUNT=0
      0x00, 0x00, // ARCOUNT=0
    ]
    const question = [...qname, 0x00, 0x01, 0x00, 0x01] // A, IN
    const rr1Offset = header.length + question.length // offset of RR1's NAME
    // RR1 (AAAA): NAME = `1 'a' 0xc0 0x0c` (a.example.com)
    const rr1 = [
      1, 0x61, 0xc0, 0x0c,
      0x00, 28, 0x00, 0x01, // TYPE=AAAA, CLASS=IN
      0x00, 0x00, 0x00, 60, // TTL
      0x00, 16, ...new Array<number>(16).fill(0x20),
    ]
    // RR2 (A): NAME = pointer directly into RR1's NAME (which is about to be removed!)
    const rr2 = [
      0xc0, rr1Offset,
      0x00, 1, 0x00, 0x01, // TYPE=A, CLASS=IN
      0x00, 0x00, 0x00, 60,
      0x00, 4, 93, 184, 216, 34,
    ]
    const respPacket = new Uint8Array([...header, ...question, ...rr1, ...rr2])

    const sent: Uint8Array[] = []
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(respPacket, { status: 200 })
    )
    try {
      const session = new DnsUdpSession({
        endpoint: 'https://dns.google/dns-query',
        send: (frame) => sent.push(frame),
      })
      const query = new Uint8Array([0, 12, ...header])
      session.push(query)
      await vi.waitFor(() => expect(sent).toHaveLength(1))
      const filtered = sent[0]!.subarray(2)
      // ANCOUNT 应变为 1
      expect((filtered[6]! << 8) | filtered[7]!).toBe(1)
      // 保留的 A 记录 NAME 应已解压为完整 `a.example.com\0`，不再含悬空指针 0xc0 rr1Offset
      const rrStart = header.length + question.length
      expect(filtered[rrStart]).toBe(1) // 'a' label length
      expect(filtered[rrStart + 1]).toBe(0x61) // 'a'
      expect(filtered[rrStart + 2]).toBe(7) // 'example'
    } finally {
      fetchSpy.mockRestore()
    }
  })
})

describe('P0 审计回归：出站策略、健康退避、选路与 NAT64（H-1 / H-3 / M-2 / M-12 / M-13）', () => {
  beforeEach(() => {
    clearEndpointHealth()
    clearProxyHealth()
  })

  it('CF_IPV4_CIDRS 首段为 /13 且 sampleFromCidrs 正确掩码非对齐基址（H-1）', () => {
    expect(CF_IPV4_CIDRS[0]).toBe('104.16.0.0/13')
    const ips = sampleFromCidrs(['104.16.5.9/24'], 10)
    expect(ips).toHaveLength(10)
    for (const ip of ips) {
      expect(ip.startsWith('104.16.5.')).toBe(true)
    }
  })

  it('blockedTarget 拦住尾点、八进制/十六进制/短 IPv4 与 SIIT/6to4/NAT64-local/site-local IPv6（M-2）', () => {
    expect(blockedTarget('localhost.')?.kind).toBe('loopback')
    expect(blockedTarget('012.0.0.1')?.kind).toBe('private')
    expect(blockedTarget('0177.0.0.1')?.kind).toBe('loopback')
    expect(blockedTarget('127.1')?.kind).toBe('loopback')
    expect(blockedTarget('0x7f000001')?.kind).toBe('loopback')
    expect(blockedTarget('::ffff:0:127.0.0.1')?.kind).toBe('loopback')
    expect(blockedTarget('64:ff9b:1::1')?.kind).toBe('private')
    expect(blockedTarget('2002:7f00:0001::')?.kind).toBe('loopback')
    expect(blockedTarget('fec0::1')?.kind).toBe('private')
    expect(blockedTarget('203.0.113.10')).toBeNull()
  })

  it('健康冷却到期后半开失败立刻重进冷却并指数翻倍（30s -> 60s）（H-3）', () => {
    const t0 = 1_000_000
    recordEndpointFailure('relay|1.2.3.4:443', t0, false)
    recordEndpointFailure('relay|1.2.3.4:443', t0 + 10, false)
    expect(isEndpointCooled('relay|1.2.3.4:443', t0 + 20_000)).toBe(true)
    expect(isEndpointCooled('relay|1.2.3.4:443', t0 + 31_000)).toBe(false)
    // 半开试探失败 → 应直接进入 60s 冷却
    recordEndpointFailure('relay|1.2.3.4:443', t0 + 31_000, false)
    expect(isEndpointCooled('relay|1.2.3.4:443', t0 + 31_000 + 50_000)).toBe(true)
    expect(isEndpointCooled('relay|1.2.3.4:443', t0 + 31_000 + 61_000)).toBe(false)

    const p = { kind: 'socks5' as const, host: '5.6.7.8', port: 1080 }
    recordProxyFailure(p, t0)
    recordProxyFailure(p, t0 + 10)
    expect(isProxyInCooldown(p, t0 + 31_000)).toBe(false)
    recordProxyFailure(p, t0 + 31_000)
    expect(isProxyInCooldown(p, t0 + 31_000 + 50_000)).toBe(true)
  })

  it('104.28–29 归属 CF 网段，且同 host:port 混合协议代理不互相去重（M-12）', () => {
    expect(isCloudflareIpv4('104.28.0.1')).toBe(true)
    expect(isCloudflareIpv4('104.29.255.1')).toBe(true)
    const cands = buildRouteCandidates({
      targetHost: 'example.org',
      targetPort: 443,
      proxies: [
        { kind: 'socks5', host: '1.2.3.4', port: 1080 },
        { kind: 'http', host: '1.2.3.4', port: 1080 },
      ],
    })
    const proxyCands = cands.filter((c) => c.source === 'proxy')
    expect(proxyCands).toHaveLength(2)
  })

  it('NAT64 正确合成 6 组前缀并拒绝 7 组非法前缀（M-13）', () => {
    expect(normalizeNat64('2001:db8:1:2:3:4::')).toBe('2001:db8:1:2:3:4::')
    expect(normalizeNat64('2001:db8:1:2:3:4:5::')).toBe('')
    expect(nat64Address('1.2.3.4', '2001:db8:1:2:3:4::')).toBe('2001:db8:1:2:3:4:102:304')
    expect(nat64Address('1.2.3.4', '64:ff9b::')).toBe('64:ff9b::102:304')
    expect(nat64Address('1.2.3.4', '2001:db8:1:2:3:4:5::')).toBeNull()
  })
})

describe('P0 审计回归：CSV / 订阅渲染 / 路由规则 / 配置与鉴权（C-3 / H-5 / H-6 / H-7 / M-14~17）', () => {
  it('parseCsvText 无表头行不含数值列时不崩溃且支持 IPv6 端口与中文国家名（C-3 / M-16）', () => {
    const res = parseCsvText('104.16.0.1,HKG\n104.16.0.2\n2606:4700::1,8443,12.5,45,香港')
    expect(res.entries).toHaveLength(3)
    expect(res.entries[0]!.ip).toBe('104.16.0.1')
    expect(res.entries[2]!.ip).toBe('2606:4700::1')
    expect(res.entries[2]!.port).toBe(8443)
    expect(res.entries[2]!.country).toBe('香港')
    expect(filterByCountries(res.entries, ['HK'])).toHaveLength(2)
    expect(filterByCountries(res.entries, ['香港'])).toHaveLength(2)
  })

  it('空节点池输出合法 Clash YAML 且无悬空组引用（H-6）', () => {
    const ctx: RenderContext = {
      nodes: [],
      config: { ...DEFAULT_CONFIG, uuid: UUID },
      domain: 'demo.pages.dev',
      port: 443,
      ports: [443],
      protocol: 'vless',
      transport: 'ws',
    }
    const yaml = renderClash(ctx)
    const parsed = parseYaml(yaml) as { 'proxy-groups': Array<{ name: string; proxies: string[] }> }
    const main = parsed['proxy-groups'].find((g) => g.name === 'CFPilot')
    expect(main?.proxies).toEqual(['DIRECT'])
  })

  it('VLESS-XHTTP 开启 ECH 时不下发 uTLS fp，Surge 密码含逗号/井号时安全转义（M-16）', () => {
    const entry = { ip: '104.16.0.1', port: 443, remark: '', colo: '', latency: 0, speed: 0, source: 'official' as const }
    const ctx: RenderContext = {
      nodes: [entry],
      config: {
        ...DEFAULT_CONFIG,
        uuid: UUID,
        trojanPassword: 'p,w#1;2',
        ech: true,
        clientFingerprint: 'chrome',
        enableTrojan: true,
        subVariants: 'trojan',
      },
      domain: 'demo.pages.dev',
      port: 443,
      ports: [443],
      protocol: 'both',
      transport: 'both',
    }
    const uri = vlessUri(entry, ctx, 'xhttp')
    expect(new URL(uri).searchParams.get('fp')).toBeNull()
    const surge = renderSurge(ctx)
    expect(surge).toContain('password="p,w#1;2"')
  })

  it('route-profile 重写 bareName 规则目标并禁止内联 []RULE-SET（M-17）', () => {
    const profile = parseRouteProfile([
      'custom_proxy_group=🇭🇰 香港节点`select`[]CFPilot',
      'ruleset=代理,[]RULE-SET,CFnat',
      'ruleset=直连,[]GEOIP,CN',
      '- DOMAIN,a.example,香港节点',
      '- DOMAIN,b.example,故障转移',
    ].join('\n'))
    const rendered = renderRouteProfile(profile, {
      mainGroup: 'CFPilot',
      autoGroup: '自动选择',
      nodeNames: [],
      extraGroups: ['故障转移'],
    })
    expect(rendered.rules.some((r) => r.includes('RULE-SET'))).toBe(false)
    expect(rendered.rules).toContain('  - DOMAIN,a.example,🇭🇰 香港节点')
    expect(rendered.rules).toContain('  - DOMAIN,b.example,故障转移')
    expect(rendered.rules).toContain('  - GEOIP,CN,DIRECT')
  })

  it('loadSubSecret 90s 宽限期满落盘时复用 pendingSecret（H-5）', async () => {
    resetSubSecretState()
    const data = new Map<string, string>()
    const kv = {
      get: async (k: string) => data.get(k) ?? null,
      put: async (k: string, v: string) => { data.set(k, v) },
      delete: async (k: string) => { data.delete(k) },
      list: async () => ({ keys: [], list_complete: true }),
    }
    const store = new KvStore(kv as unknown as KVNamespace)
    const now = Date.now()
    const spy = vi.spyOn(Date, 'now').mockReturnValue(now)
    try {
      const s1 = await loadSubSecret(store)
      const tok = await signSubToken(s1, { now })
      spy.mockReturnValue(now + 91_000)
      const s2 = await loadSubSecret(store)
      expect(s2).toBe(s1)
      expect((await verifySubToken(s2, tok, now + 91_000)).ok).toBe(true)
    } finally {
      spy.mockRestore()
    }
  })

  it('stripFactoryOverlays 在 useBuiltinRelay=false 时不删用户手填同出厂反代 IP，且 mergeConfig 忽略未知键（M-14 / M-15）', async () => {
    const factoryIp = DEFAULT_CONFIG.relayPool.split('\n')[0]!.trim()
    const stripped = stripFactoryOverlays({
      ...DEFAULT_CONFIG,
      useBuiltinRelay: false,
      relayPool: factoryIp,
    })
    expect(stripped.relayPool).toBe(factoryIp)

    const merged = mergeConfig(DEFAULT_CONFIG, { unknownEvilKey: '123' } as unknown as Partial<typeof DEFAULT_CONFIG>)
    expect('unknownEvilKey' in merged).toBe(false)

    const store = new MemoryStore()
    await store.put('CONFIG', JSON.stringify({ subName: 'Partial' }))
    const fresh = await readFreshConfig(store, DEFAULT_CONFIG)
    expect(fresh.subName).toBe('Partial')
    expect(fresh.wsPath).toBe(DEFAULT_CONFIG.wsPath)
  })

  it('preferred-ips 回填 target=relay 剥离 #remark 且不破坏后续 PUT /config（H-7）', async () => {
    const store = new MemoryStore()
    await store.put('SCANNER_TOKEN', 'scan-tok')
    const auth = await ensureBootstrap(store, 'pw', '/panel')
    const req = new Request('https://panel.test/api/v1/preferred-ips', {
      method: 'POST',
      headers: { Authorization: 'Bearer scan-tok', 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: 'relay', ips: ['1.2.3.4:443#US 洛杉矶', '5.6.7.8#JP'] }),
    })
    const res = await handleApi(req, new URL(req.url), {
      store,
      env: {},
      config: DEFAULT_CONFIG,
      auth,
      onConfigChanged: () => {},
    })
    expect(res!.status).toBe(200)
    const fresh = await readFreshConfig(store, DEFAULT_CONFIG)
    expect(fresh.relayPool).not.toContain('#')
    expect(fresh.relayPool).toContain('1.2.3.4:443')
    expect(validateConfigPatch(stripFactoryOverlays(fresh) as unknown as Record<string, unknown>)).toEqual([])
  })
})
