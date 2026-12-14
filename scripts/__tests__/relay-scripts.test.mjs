// 针对审计缺陷 H-54（collect-relay-sources.mjs）与 H-55（update-relay-feed.mjs）的回归测试。
//
// 运行：node --test scripts/__tests__/relay-scripts.test.mjs

import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import * as tls from 'node:tls'

import { parseSource } from '../collect-relay-sources.mjs'
import {
  YOUTUBE_PROBE_TIMEOUT_MS,
  collectFeedCandidates,
  computeScoreMs,
  decodeChunkedPrefix,
  isXBlocked,
  isYouTubeBlocked,
  isYouTubePass,
  parseHttpResponse,
  parseIps,
  probeHttp,
  selectFinalEntries,
} from '../update-relay-feed.mjs'

// =========================================================================
// H-54: collect-relay-sources.mjs CSV 端口列解析
// =========================================================================

test('H-54: parseSource 正确识别 CSV 表头并提取非 443 端口列', () => {
  const csv = [
    '\uFEFFIP,Port,Country',
    '8.210.1.1,8443,HK',
    '8.210.2.2,2053,US',
    '8.210.3.3,443,JP',
  ].join('\n')

  assert.deepEqual(parseSource(csv), [
    { ip: '8.210.1.1', port: 8443 },
    { ip: '8.210.2.2', port: 2053 },
    { ip: '8.210.3.3', port: 443 },
  ])
})

test('H-54: parseSource 支持中文表头、非首列 IP、带引号逗号列，且不被 Airport 误匹配为端口列', () => {
  const cnCsv = [
    '地区,IP地址,端口,延迟',
    '"Los Angeles, US",8.210.10.1,8880,45',
    '"Tokyo, JP",8.210.10.2,2087,30',
  ].join('\n')
  assert.deepEqual(parseSource(cnCsv), [
    { ip: '8.210.10.1', port: 8880 },
    { ip: '8.210.10.2', port: 2087 },
  ])

  const noPortCsv = [
    'IP,Airport,Latency',
    '8.210.20.1,8443,25',
  ].join('\n')
  assert.deepEqual(parseSource(noPortCsv), [{ ip: '8.210.20.1', port: 443 }])

  // 单元格内显式 ip:port 优先，非法端口（0 / 70000）被拒。
  const mixed = [
    'IP,Port',
    '8.210.30.1:2096,8443',
    '8.210.30.2:0',
    '8.210.30.3:70000',
    '8.210.30.4:2083#remark',
  ].join('\n')
  assert.deepEqual(parseSource(mixed), [
    { ip: '8.210.30.1', port: 2096 },
    { ip: '8.210.30.4', port: 2083 },
  ])
})

// =========================================================================
// H-55 (4): update-relay-feed.mjs parseIps 不得硬编码 cells[1] 为端口
// =========================================================================

test('H-55 (4): parseIps 正确处理 IP,Latency,Country 与 IP,Port,Country CSV', () => {
  const latencyCsv = [
    'IP,Latency,Country',
    '8.210.1.1,42,HK',
    '8.210.2.2,120,JP',
    '104.16.0.1,10,US', // CF 官方网段应排除
  ].join('\n')
  assert.deepEqual(parseIps(latencyCsv), ['8.210.1.1', '8.210.2.2'])

  // 无表头 IP,Latency,Country 同样不得把 42 当成端口误杀。
  assert.deepEqual(parseIps('8.210.3.3,42,SG\n'), ['8.210.3.3'])

  // 有 Port 表头时准确按端口列过滤非 443。
  const portCsv = [
    'Country,IP,Port,Latency',
    '"Hong Kong, CN",8.210.4.1,443,35',
    '"Tokyo, JP",8.210.4.2,8443,20',
  ].join('\n')
  assert.deepEqual(parseIps(portCsv), ['8.210.4.1'])

  // 单元格内显式 ip:port。
  assert.deepEqual(
    parseIps('8.210.5.1:443,40,HK\n8.210.5.2:8443,20,JP\n8.210.5.3:443#US'),
    ['8.210.5.1', '8.210.5.3']
  )
})

// =========================================================================
// H-55 (3): slash16Count 必须在去重之后递增
// =========================================================================

test('H-55 (3): 重复 IP 与保留 IP 不得虚耗 /16 网段配额', () => {
  const { candidates, slash16Count } = collectFeedCandidates({
    retainedIps: ['8.210.0.1'],
    feedIpLists: [
      ['8.210.0.1', '8.210.0.1', '8.210.1.1', '8.210.1.1', '8.210.1.1'],
      ['8.210.1.1', '8.210.2.2', '8.210.3.3'],
    ],
    candLimit: 20,
    maxPerSlash16: 2,
  })
  // 8.210.0.1 是老条目；重复出现不得消耗新候选的 /16 配额，
  // 8.210.1.1 与 8.210.2.2 两个不同新候选应全部入选，第 3 个新候选 8.210.3.3 才被 /16=2 拦截。
  assert.deepEqual(candidates, ['8.210.0.1', '8.210.1.1', '8.210.2.2'])
  assert.equal(slash16Count.get('8.210'), 2)
})

// =========================================================================
// H-55 (2): scoreMs 不得让 YouTube 超时加 0ms 反超通过者
// =========================================================================

test('H-55 (2): YouTube 超时或失败按惩罚计入 scoreMs，不得排在通过者之前', () => {
  const ytPassedScore = computeScoreMs({
    cfMs: 120,
    apiXMs: 120,
    xMs: 120,
    checkYouTube: true,
    youtubeOk: true,
    youtubeMs: 180,
  })
  const ytTimeoutScore = computeScoreMs({
    cfMs: 100,
    apiXMs: 100,
    xMs: 100,
    checkYouTube: true,
    youtubeOk: false,
    youtubeMs: null,
  })
  const ytBlockedScore = computeScoreMs({
    cfMs: 90,
    apiXMs: 90,
    xMs: 90,
    checkYouTube: true,
    youtubeOk: false,
    youtubeMs: 60,
  })

  assert.equal(ytPassedScore, 540)
  assert.equal(ytTimeoutScore, 300 + YOUTUBE_PROBE_TIMEOUT_MS)
  assert.equal(ytBlockedScore, 270 + YOUTUBE_PROBE_TIMEOUT_MS)
  assert.ok(ytPassedScore < ytTimeoutScore, 'YouTube 通过者必须排在超时者之前')
  assert.ok(ytPassedScore < ytBlockedScore, 'YouTube 通过者必须排在 403 拦截者之前')

  // 经 selectFinalEntries 排序确认：新候选中 YouTube 通过者排第一。
  const finalList = selectFinalEntries(
    [
      { ip: '8.211.1.1', keep: false, rankMs: ytTimeoutScore, scoreMs: ytTimeoutScore },
      { ip: '8.212.1.1', keep: false, rankMs: ytPassedScore, scoreMs: ytPassedScore },
    ],
    [],
    2
  )
  assert.equal(finalList[0].ip, '8.212.1.1')

  // 跳过 YouTube 时仅计 CF + X 耗时。
  assert.equal(
    computeScoreMs({ cfMs: 50, apiXMs: 60, xMs: 70, checkYouTube: false }),
    180
  )
})

// =========================================================================
// H-55 (1): HTTP 响应体读取（Content-Length / chunked / 跨 TLS 分片）
// =========================================================================

test('H-55 (1): parseHttpResponse 与 decodeChunkedPrefix 正确等待并解析响应体', () => {
  // 只有头部（Content-Length > 0）时不得提前结束。
  const headersOnly = Buffer.from('HTTP/1.1 200 OK\r\nContent-Length: 24\r\n\r\n')
  const p1 = parseHttpResponse(headersOnly)
  assert.equal(p1.headersComplete, true)
  assert.equal(p1.complete, false, '有 Content-Length 但未读到 body 时不得判 complete')

  // 补齐 body 后完成并正确返回 body。
  const full = Buffer.concat([headersOnly, Buffer.from('<html>Just a moment...</html>')])
  const p2 = parseHttpResponse(full)
  assert.equal(p2.complete, true)
  assert.equal(p2.code, 200)
  assert.ok(p2.body.includes('Just a moment'))

  // chunked 多块 + 扩展参数解码。
  const chunkedBody = Buffer.from('5;ext=1\r\n{"key\r\n10\r\n":"value123456"}\r\n0\r\n\r\n')
  const dec = decodeChunkedPrefix(chunkedBody, 1024)
  assert.equal(dec.done, true)
  assert.equal(dec.body, '{"key":"value123456"}')

  // chunked 只有头部无 chunk 时不结束。
  const chunkedHeadersOnly = Buffer.from('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n')
  assert.equal(parseHttpResponse(chunkedHeadersOnly).complete, false)

  // 大块 chunk 在达到 maxBodyBytes 时提前结束，不必等整个响应。
  const hugeChunk = Buffer.from(`10000\r\n${'A'.repeat(200)}`)
  const capped = decodeChunkedPrefix(hugeChunk, 128)
  assert.equal(capped.done, true)
  assert.equal(capped.body.length, 128)
})

function generateSelfSignedCert() {
  const dir = mkdtempSync(join(tmpdir(), 'cfpilot-tls-test-'))
  const keyPath = join(dir, 'key.pem')
  const certPath = join(dir, 'cert.pem')
  execFileSync(
    'openssl',
    [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', keyPath, '-out', certPath,
      '-days', '1', '-subj', '/CN=localhost',
    ],
    { stdio: 'ignore' }
  )
  const key = readFileSync(keyPath, 'utf8')
  const cert = readFileSync(certPath, 'utf8')
  rmSync(dir, { recursive: true, force: true })
  return { key, cert }
}

test('H-55 (1): probeHttp 跨 TLS 分片读完响应体，正确识别 WAF 拦截与 chunked YouTube 响应', async () => {
  const { key, cert } = generateSelfSignedCert()

  const server = tls.createServer({ key, cert, ALPNProtocols: ['http/1.1'] }, (socket) => {
    socket.on('error', () => {})
    let reqBuf = ''
    socket.on('data', (chunk) => {
      reqBuf += chunk.toString('utf8')
      if (!reqBuf.includes('\r\n\r\n')) return
      const reqLine = reqBuf.split('\r\n')[0] || ''

      if (reqLine.includes('/waf')) {
        // 先发响应头，25ms 后再发 WAF HTML 响应体（旧实现会在首个 \r\n\r\n 直接截断漏判）。
        const html = '<html><title>Attention Required! | Just a moment...</title></html>'
        socket.write(`HTTP/1.1 200 OK\r\nContent-Length: ${Buffer.byteLength(html)}\r\nConnection: close\r\n\r\n`)
        setTimeout(() => {
          if (!socket.destroyed) socket.end(html)
        }, 25)
        return
      }

      if (reqLine.includes('/yt-pass')) {
        const json = '{"responseContext":{"visitorData":"ok"}}'
        const hexLen = Buffer.byteLength(json).toString(16)
        socket.write('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n')
        setTimeout(() => {
          if (!socket.destroyed) socket.end(`${hexLen}\r\n${json}\r\n0\r\n\r\n`)
        }, 25)
        return
      }

      if (reqLine.includes('/yt-block')) {
        const html = "We're sorry... automated queries from your network"
        const hexLen = Buffer.byteLength(html).toString(16)
        socket.write('HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n')
        setTimeout(() => {
          if (!socket.destroyed) socket.end(`${hexLen}\r\n${html}\r\n0\r\n\r\n`)
        }, 25)
        return
      }

      if (reqLine.includes('/huge')) {
        // 声明 100KB 响应体但只发送前 4KB：probeHttp 在 maxBodyBytes=512 处应立即截断返回。
        socket.write('HTTP/1.1 200 OK\r\nContent-Length: 102400\r\nConnection: close\r\n\r\n')
        socket.write('{"responseContext":true}' + 'x'.repeat(2048))
        return
      }

      socket.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')
    })
  })
  server.on('tlsClientError', () => {})

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address()

  try {
    const wafRes = await probeHttp('127.0.0.1', 'localhost', '/waf', {
      port,
      rejectUnauthorized: false,
      timeoutMs: 2000,
    })
    assert.equal(wafRes.ok, true)
    assert.equal(wafRes.code, 200)
    assert.equal(isXBlocked(wafRes), true, '分片到达的 WAF 页面必须被识别为拦截')

    const ytPassRes = await probeHttp('127.0.0.1', 'localhost', '/yt-pass', {
      port,
      rejectUnauthorized: false,
      timeoutMs: 2000,
    })
    assert.equal(ytPassRes.ok, true)
    assert.equal(isYouTubePass(ytPassRes), true, '分片到达的 chunked YouTube 200 JSON 必须判通过')

    const ytBlockRes = await probeHttp('127.0.0.1', 'localhost', '/yt-block', {
      port,
      rejectUnauthorized: false,
      timeoutMs: 2000,
    })
    assert.equal(ytBlockRes.ok, true)
    assert.equal(isYouTubeBlocked(ytBlockRes), true, '分片到达的 automated queries 必须判拦截')
    assert.equal(isYouTubePass(ytBlockRes), false)

    const hugeRes = await probeHttp('127.0.0.1', 'localhost', '/huge', {
      port,
      rejectUnauthorized: false,
      timeoutMs: 2000,
      maxBodyBytes: 512,
    })
    assert.equal(hugeRes.ok, true)
    assert.equal(hugeRes.body.length, 512)
    assert.equal(isYouTubePass(hugeRes), true)
  } finally {
    await new Promise((resolve) => server.close(resolve))
  }
})
