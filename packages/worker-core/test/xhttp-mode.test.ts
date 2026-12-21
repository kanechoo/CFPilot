import { describe, expect, it } from 'vitest'
import { parse } from 'yaml'
import { CONFIG_KEY, DEFAULT_CONFIG, configFromEnv, loadConfig, mergeConfig } from '../src/config'
import { normalizeXhttpMode } from '../src/config-values'
import { validateConfigPatch } from '../src/config-validate'
import { buildConfigExport, pickImportable } from '../src/config-transfer'
import { renderClash, vlessUri, type RenderContext } from '../src/sub-engine'
import type { XhttpMode } from '../src/types'
import { MemoryStore } from '../src/store'

const MODES = ['packet-up', 'stream-one', 'stream-up'] as const

function context(mode: XhttpMode): RenderContext {
  return {
    config: {
      ...DEFAULT_CONFIG,
      uuid: '11111111-2222-3333-4444-555555555555',
      xhttpMode: mode,
      enableXhttp: true,
      subVariants: 'vless-xhttp',
    },
    nodes: [{ ip: '1.2.3.4', port: 443, remark: '', colo: '', latency: 0, speed: 0, source: 'official' }],
    domain: 'example.pages.dev',
    port: 443,
    ports: [443],
    protocol: 'vless',
    transport: 'xhttp',
  }
}

describe('XHTTP mode configuration', () => {
  it('uses stream-one (cf-fast) as the default for fresh installations', () => {
    expect(DEFAULT_CONFIG.xhttpMode).toBe('stream-one')
    expect(DEFAULT_CONFIG.xhttpPreset).toBe('cf-fast')
    expect(configFromEnv({}).xhttpMode).toBe('stream-one')
    expect(configFromEnv({}).xhttpPreset).toBe('cf-fast')
    expect(mergeConfig(configFromEnv({ XHTTP_MODE: 'packet-up' }), {}).xhttpMode).toBe('packet-up')
  })

  it.each(MODES)('reads %s from environment and gives KV precedence', (mode) => {
    const env = configFromEnv({ XHTTP_MODE: mode })
    expect(env.xhttpMode).toBe(mode)
    expect(mergeConfig(configFromEnv({ XHTTP_MODE: 'stream-one' }), { xhttpMode: mode }).xhttpMode).toBe(mode)
    expect(validateConfigPatch({ xhttpMode: mode })).toEqual([])
  })

  it.each([undefined, null, '', 'auto', 'STREAM-ONE', 42, {}, []])(
    'normalizes unknown mode %j to stream-one',
    (value) => {
      expect(normalizeXhttpMode(value)).toBe('stream-one')
    },
  )

  it('normalizes invalid environment modes and rejects invalid explicit API patches', () => {
    expect(configFromEnv({ XHTTP_MODE: 'invalid' }).xhttpMode).toBe('stream-one')
    expect(validateConfigPatch({ xhttpMode: 'invalid' })).toEqual([
      { field: 'xhttpMode', message: 'xhttpMode 必须是 packet-up、stream-one 或 stream-up' },
    ])
    expect(validateConfigPatch({ xhttpMode: 42 })).toHaveLength(1)
    expect(validateConfigPatch({ enableXhttp: true })).toEqual([])
  })

  it('normalizes an invalid persisted mode instead of leaking it into subscriptions', async () => {
    const store = new MemoryStore()
    await store.put(CONFIG_KEY, JSON.stringify({ ...context('packet-up').config, xhttpMode: 'invalid' }))
    expect((await loadConfig(store, { XHTTP_MODE: 'packet-up' })).xhttpMode).toBe('stream-one')
  })

  it.each(MODES)('retains %s through configuration export and import', (mode) => {
    const exported = buildConfigExport(context(mode).config, 0)
    expect(exported.config.xhttpMode).toBe(mode)
    expect(pickImportable(exported.config).xhttpMode).toBe(mode)
  })
})

describe('XHTTP subscription modes', () => {
  it.each(MODES)('uses %s consistently in URI and Clash output', (mode) => {
    const ctx = context(mode)
    const entry = ctx.nodes[0]
    if (!entry) throw new Error('Missing subscription test node')
    const uri = new URL(vlessUri(entry, ctx, 'xhttp', 'test'))
    expect(uri.searchParams.get('mode')).toBe(mode)
    expect(uri.searchParams.get('alpn')).toBe('h2')
    const extra = JSON.parse(uri.searchParams.get('extra') ?? '{}') as Record<string, unknown>
    expect(extra).toMatchObject({
      xPaddingBytes: '100-1000',
      xmux: {
        maxConcurrency: '8-16',
        cMaxReuseTimes: '64-128',
        hMaxRequestTimes: '600-850',
        hMaxReusableSecs: '1800-3000',
        hKeepAlivePeriod: 0,
      },
    })
    // stream-one/stream-up 必须保留默认 Content-Type: application/grpc，避免 CF 缓冲上行 POST 死锁
    expect(extra.noGRPCHeader).toBeUndefined()
    // server-only 字段不污染客户端 extra
    expect(extra.scMaxBufferedPosts).toBeUndefined()
    expect(extra.scStreamUpServerSecs).toBeUndefined()
    if (mode === 'packet-up') {
      expect(extra.scMaxEachPostBytes).toBe('262144-524288')
      expect(extra.scMinPostsIntervalMs).toBe('30-50')
    }

    const document = parse(renderClash(ctx)) as { proxies: Array<Record<string, unknown>> }
    expect(document).toMatchObject({
      proxies: [{
        network: 'xhttp',
        alpn: ['h2'],
        'xhttp-opts': {
          mode,
          'x-padding-bytes': '100-1000',
          ...(mode === 'packet-up'
            ? {
                'sc-max-each-post-bytes': '262144-524288',
                'sc-min-posts-interval-ms': '30-50',
              }
            : {}),
          'reuse-settings': {
            'max-concurrency': '8-16',
            'c-max-reuse-times': '64-128',
            'h-max-request-times': '600-850',
            'h-max-reusable-secs': '1800-3000',
            'h-keep-alive-period': 0,
          },
        },
      }],
    })
    expect((document.proxies[0]!['xhttp-opts'] as Record<string, unknown>)['no-grpc-header']).toBeUndefined()
  })
})
