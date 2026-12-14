// 针对审计缺陷 H-17、M-20 及 edge-relay Low 项的回归测试。
//
// 运行：npm --prefix packages/edge-relay/cf-worker-relay test

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { fileURLToPath } from "node:url";

registerHooks({
  load(url, context, nextLoad) {
    if (url.endsWith(".html")) {
      const source = `export default ${JSON.stringify(readFileSync(fileURLToPath(url), "utf8"))};`;
      return { format: "module", shortCircuit: true, source };
    }
    return nextLoad(url, context);
  },
});

const {
  default: worker,
  MeshRoom,
  RATE_BUCKET_HARD_CAP,
  allowRate,
  rateBucketCount,
  resetRateLimits,
  runRetention,
} = await import("../src/index.ts");
import { HEADER_LEN, MAGIC, SlidingWindow, VERSION } from "../src/proto.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const migrationsDir = join(__dirname, "..", "migrations");

function writeHex(frame, offset, hex) {
  for (let i = 0; i < 8; i += 1) {
    frame[offset + i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
}

function dataFrame({ src, dst, payload = new Uint8Array([0x01, 0x02, 0x03]), ttl = 8 }) {
  const frame = new Uint8Array(HEADER_LEN + payload.length);
  frame[0] = MAGIC;
  frame[1] = VERSION;
  frame[2] = 0x04;
  frame[3] = 0x01;
  frame[4] = ttl;
  frame[6] = 0;
  frame[7] = payload.length;
  writeHex(frame, 8, src);
  writeHex(frame, 16, dst);
  frame.set(payload, HEADER_LEN);
  return frame;
}

function asArrayBuffer(bytes) {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
}

class FakeState {
  constructor() {
    this.sockets = [];
    this.tags = new Map();
  }

  acceptWebSocket(ws, tags = []) {
    this.sockets.push(ws);
    this.tags.set(ws, [...tags]);
  }

  getWebSockets(tag) {
    if (tag === undefined) return [...this.sockets];
    return this.sockets.filter((ws) => (this.tags.get(ws) ?? []).includes(tag));
  }

  getTags(ws) {
    return this.tags.get(ws) ?? [];
  }
}

class FakeWebSocket {
  constructor(label, { readyState = 1 } = {}) {
    this.label = label;
    this.readyState = readyState;
    this.sent = [];
    this.bufferedAmount = 0;
    this.closeInfo = null;
  }

  send(frame) {
    this.sent.push(frame);
  }

  close(code, reason) {
    this.closeInfo = { code, reason };
  }
}

function makeRoom(state, env = {}) {
  return new MeshRoom(state, {
    WINDOW_MS: "1000",
    MAX_BYTES_PER_WINDOW: "1048576",
    MAX_PACKETS_PER_WINDOW: "2000",
    MAX_PEERS_PER_ROOM: "16",
    ...env,
  });
}

async function upgradePeer(room, peerId, roomHash = "01234567") {
  let serverWs = null;
  globalThis.WebSocketPair = class {
    constructor() {
      this[0] = new FakeWebSocket(`client:${peerId}`);
      this[1] = new FakeWebSocket(`server:${peerId}`);
      serverWs = this[1];
    }
  };
  const NativeResponse = globalThis.Response;
  globalThis.Response = class extends NativeResponse {
    constructor(body, init) {
      super(body, init && init.status === 101 ? { ...init, status: 200 } : init);
    }
  };
  try {
    const resp = await room.fetch({
      method: "GET",
      url: `https://edge.example.com/mesh/${roomHash}?peer_id=${peerId}`,
      headers: { get: (name) => (name.toLowerCase() === "upgrade" ? "websocket" : null) },
    });
    assert.equal(resp.status, 200);
    return serverWs;
  } finally {
    globalThis.Response = NativeResponse;
  }
}

/** 基于 node:sqlite 的真实 D1 适配层（执行生产 migrations SQL）。 */
function createSqliteD1() {
  const sqlite = new DatabaseSync(":memory:");
  for (const name of ["0001_init.sql", "0002_auth.sql", "0003_monitor_v2.sql"]) {
    sqlite.exec(readFileSync(join(migrationsDir, name), "utf8"));
  }
  const wrapStmt = (sql, boundArgs = []) => ({
    bind(...args) {
      return wrapStmt(sql, args);
    },
    async first() {
      const row = sqlite.prepare(sql).get(...boundArgs);
      return row ?? null;
    },
    async all() {
      const results = sqlite.prepare(sql).all(...boundArgs);
      return { results, success: true, meta: { changes: 0 } };
    },
    async run() {
      const info = sqlite.prepare(sql).run(...boundArgs);
      return { success: true, results: [], meta: { changes: Number(info.changes ?? 0) } };
    },
  });
  return {
    sqlite,
    prepare(sql) {
      return wrapStmt(sql);
    },
  };
}

async function setupAndGetBearer(env, password = "correct-horse-battery") {
  const setupResp = await worker.fetch(
    new Request("https://e/auth/setup", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Setup-Token": env.MONITOR_SETUP_TOKEN },
      body: JSON.stringify({ password }),
    }),
    env,
  );
  assert.equal(setupResp.status, 200);
  const tokenResp = await worker.fetch(
    new Request("https://e/auth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.1" },
      body: JSON.stringify({ password }),
    }),
    env,
  );
  assert.equal(tokenResp.status, 200);
  const body = await tokenResp.json();
  return body.token;
}

// =========================================================================
// H-17: MeshRoom 被踢旧连接 + DO Hibernation 唤醒索引
// =========================================================================

test("H-17: 被踢旧连接发送帧不得转发、不得扣减新连接限速配额", async () => {
  const state = new FakeState();
  // 每窗口只允许 1 个包，若旧连接能扣减新连接限速，新连接会立刻失败。
  const room = makeRoom(state, { MAX_PACKETS_PER_WINDOW: "1" });
  const peerA = "aaaaaaaaaaaaaaaa";
  const peerB = "bbbbbbbbbbbbbbbb";

  const wsA1 = await upgradePeer(room, peerA);
  const wsB = await upgradePeer(room, peerB);
  const wsA2 = await upgradePeer(room, peerA);
  assert.deepEqual(wsA1.closeInfo, { code: 4001, reason: "replaced by newer connection" });

  // 旧连接 wsA1 滞后发来 3 帧：全部丢弃，且绝不消耗 wsA2 的 1-packet 配额。
  for (let i = 0; i < 3; i += 1) {
    room.webSocketMessage(wsA1, asArrayBuffer(dataFrame({ src: peerA, dst: peerB })));
  }
  assert.equal(wsB.sent.length, 0, "旧连接帧不得被转发");

  // 活跃连接 wsA2 发 1 帧：必须成功转发。
  room.webSocketMessage(wsA2, asArrayBuffer(dataFrame({ src: peerA, dst: peerB })));
  assert.equal(wsB.sent.length, 1, "新连接限速配额不得被旧连接耗尽");
});

test("H-17: 新连接关闭后，被踢旧连接的延迟帧不得重新注册复活", async () => {
  const state = new FakeState();
  const room = makeRoom(state);
  const peerA = "aaaaaaaaaaaaaaaa";
  const peerB = "bbbbbbbbbbbbbbbb";

  const wsA1 = await upgradePeer(room, peerA);
  const wsB = await upgradePeer(room, peerB);
  const wsA2 = await upgradePeer(room, peerA);

  // 新连接正常关闭。
  room.webSocketClose(wsA2, 1000, "bye", true);
  assert.equal(room.peers.has(peerA), false);

  // 被踢旧连接 wsA1 滞后发帧：绝不能趁 !sockets.has(peerA) 重新入表复活。
  room.webSocketMessage(wsA1, asArrayBuffer(dataFrame({ src: peerA, dst: peerB })));
  assert.equal(room.peers.has(peerA), false, "旧连接不得复活入 peers");
  assert.equal(room.sockets.has(peerA), false, "旧连接不得复活入 sockets");
  assert.equal(wsB.sent.length, 0, "旧连接不得转发帧");
});

test("H-17: DO Hibernation 唤醒时 ensureIndex() 必须选中新代数连接而非旧连接", async () => {
  const state = new FakeState();
  const room1 = makeRoom(state);
  const peerA = "aaaaaaaaaaaaaaaa";
  const peerB = "bbbbbbbbbbbbbbbb";

  const wsA1 = await upgradePeer(room1, peerA);
  const wsB = await upgradePeer(room1, peerB);
  const wsA2 = await upgradePeer(room1, peerA);
  // 模拟 Hibernation 期间旧 wsA1 尚未从 state.getWebSockets() 移除，且排在 wsA2 前面。
  assert.equal(state.getWebSockets()[0], wsA1);
  assert.equal(state.getWebSockets()[2], wsA2);

  // 构造新 MeshRoom 实例模拟 Hibernation 唤醒。
  const room2 = makeRoom(state);

  // 即使唤醒后的首个事件是旧连接 wsA1 发消息，也必须拒绝并保住 wsA2。
  room2.webSocketMessage(wsA1, asArrayBuffer(dataFrame({ src: peerA, dst: peerB })));
  assert.equal(wsB.sent.length, 0, "唤醒后旧连接发帧必须被拒");
  assert.equal(room2.sockets.get(peerA), wsA2, "活跃索引必须指向新连接 wsA2");

  // 对端 B 发往 A 的单播必须送达 wsA2 而非 wsA1。
  room2.webSocketMessage(wsB, asArrayBuffer(dataFrame({ src: peerB, dst: peerA })));
  assert.equal(wsA1.sent.length, 0, "不得转发给旧连接 wsA1");
  assert.equal(wsA2.sent.length, 1, "必须转发给活跃连接 wsA2");

  // 唤醒后旧连接迟到 close 不得踢掉 wsA2。
  room2.webSocketClose(wsA1, 1000, "late close after wake", true);
  assert.equal(room2.sockets.get(peerA), wsA2);

  // 唤醒后再重连 wsA3：代数必须严格递增（seq:3 > seq:2），下次唤醒仍选 wsA3。
  const wsA3 = await upgradePeer(room2, peerA);
  const room3 = makeRoom(state);
  room3.webSocketMessage(wsB, asArrayBuffer(dataFrame({ src: peerB, dst: peerA })));
  assert.equal(wsA3.sent.length, 1, "二次唤醒后必须路由到最新 wsA3");
  assert.equal(wsA2.sent.length, 1, "被替换的 wsA2 不再收到帧");
});

test("H-17: Hibernation 唤醒遇到已关闭的新连接时不得回退复活旧连接", () => {
  const state = new FakeState();
  const peerA = "aaaaaaaaaaaaaaaa";
  const peerB = "bbbbbbbbbbbbbbbb";
  const wsA1 = new FakeWebSocket("a1", { readyState: 1 });
  const wsA2 = new FakeWebSocket("a2", { readyState: 3 }); // CLOSED
  const wsB = new FakeWebSocket("b", { readyState: 1 });
  state.acceptWebSocket(wsA1, [peerA, "seq:1"]);
  state.acceptWebSocket(wsA2, [peerA, "seq:2"]);
  state.acceptWebSocket(wsB, [peerB, "seq:1"]);

  const room = makeRoom(state);
  room.webSocketMessage(wsA1, asArrayBuffer(dataFrame({ src: peerA, dst: peerB })));
  assert.equal(wsB.sent.length, 0);
  assert.equal(room.sockets.has(peerA), false);
  assert.deepEqual(wsA1.closeInfo, { code: 4001, reason: "replaced by newer connection" });
});

// =========================================================================
// M-20 (1): 无 Content-Length 无限缓冲 JSON + /auth/token 密码长度限制
// =========================================================================

test("M-20: 无 Content-Length 的流式超大 JSON 请求提前中止读取并返回 413", async () => {
  resetRateLimits();
  const db = createSqliteD1();
  const env = { DB: db, MONITOR_TOKEN: "mon-secret", MONITOR_SETUP_TOKEN: "setup-secret" };
  await setupAndGetBearer(env);

  let chunksPulled = 0;
  let cancelled = false;
  const hugeStream = new ReadableStream({
    pull(controller) {
      chunksPulled += 1;
      if (chunksPulled === 1) {
        controller.enqueue(new TextEncoder().encode('{"password":"'));
      } else if (chunksPulled <= 50) {
        // 每块 4KB，第 5 块即超过 16KB 上限；不得拉完 50 块（200KB）。
        controller.enqueue(new Uint8Array(4096).fill(0x61));
      } else {
        controller.enqueue(new TextEncoder().encode('"}'));
        controller.close();
      }
    },
    cancel() {
      cancelled = true;
    },
  });

  // 真实 Request（流式 body，无 Content-Length 头）。
  const req = new Request("https://e/auth/token", {
    method: "POST",
    headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.2" },
    body: hugeStream,
    duplex: "half",
  });
  assert.equal(req.headers.get("Content-Length"), null);

  const resp = await worker.fetch(req, env);
  assert.equal(resp.status, 413);
  assert.equal((await resp.json()).code, "payload_too_large");
  assert.equal(cancelled, true, "超过 MAX_JSON_BYTES 必须取消底层流");
  assert.ok(chunksPulled <= 8, `应在超限处尽早停止拉取，实际拉取 ${chunksPulled} 块`);

  // /heartbeat 同样受流式字节上限保护。
  const hbStream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('{"node_id":"0123456789abcdef","alias":"'));
      controller.enqueue(new Uint8Array(20 * 1024).fill(0x78));
      controller.enqueue(new TextEncoder().encode('"}'));
      controller.close();
    },
  });
  const hbResp = await worker.fetch(
    new Request("https://e/heartbeat", {
      method: "POST",
      headers: { "X-Monitor-Token": "mon-secret", "CF-Connecting-IP": "198.51.100.3" },
      body: hbStream,
      duplex: "half",
    }),
    env,
  );
  assert.equal(hbResp.status, 413);
  resetRateLimits();
});

test("M-20: /auth/token 拒绝空密码与超过 256 字符密码（不触发 PBKDF2）", async () => {
  resetRateLimits();
  const db = createSqliteD1();
  const env = { DB: db, MONITOR_SETUP_TOKEN: "setup-secret" };
  await setupAndGetBearer(env);

  for (const badPassword of ["", "a".repeat(257), "z".repeat(4000)]) {
    const resp = await worker.fetch(
      new Request("https://e/auth/token", {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.4" },
        body: JSON.stringify({ password: badPassword }),
      }),
      env,
    );
    assert.equal(resp.status, 401);
    assert.equal((await resp.json()).code, "unauthorized");
  }
  resetRateLimits();
});

// =========================================================================
// M-20 (2): allowRate 高基数不退化 O(N^2) 且有硬上限
// =========================================================================

test("M-20: allowRate 在高基数唯一 IP 突发下保持硬上限且线性耗时", () => {
  resetRateLimits();
  const now = 1_700_000_000_000;
  const started = Date.now();
  for (let i = 0; i < 12_000; i += 1) {
    assert.equal(allowRate(`ip:${i}`, 10, 60_000, now), true);
  }
  const elapsedMs = Date.now() - started;
  assert.ok(
    rateBucketCount() <= RATE_BUCKET_HARD_CAP,
    `bucket 数 ${rateBucketCount()} 不得超过硬上限 ${RATE_BUCKET_HARD_CAP}`,
  );
  assert.ok(elapsedMs < 1000, `12000 次唯一 IP 限流应在线性时间内完成，实际 ${elapsedMs}ms`);

  // 正常同 key 计数与过窗恢复仍准确。
  assert.equal(allowRate("hot-key", 2, 1000, now), true);
  assert.equal(allowRate("hot-key", 2, 1000, now + 100), true);
  assert.equal(allowRate("hot-key", 2, 1000, now + 200), false);
  assert.equal(allowRate("hot-key", 2, 1000, now + 1000), true);
  resetRateLimits();
});

// =========================================================================
// M-20 (3): runRetention 必须清理异常离线（online=1 但超时失联）设备
// =========================================================================

test("M-20: runRetention 清理超过 90 天未上报的 online=1 异常离线设备与 online=0 设备", async () => {
  const db = createSqliteD1();
  const now = 1_800_000_000_000;
  const dayMs = 24 * 60 * 60 * 1000;
  const insert = db.sqlite.prepare(
    "INSERT INTO devices (node_id, alias, online, last_seen_ms, updated_at_ms) VALUES (?1, ?2, ?3, ?4, ?4)",
  );
  insert.run("0000000000000001", "graceful-old", 0, now - 91 * dayMs);
  insert.run("0000000000000002", "crashed-old", 1, now - 91 * dayMs);
  insert.run("0000000000000003", "active-now", 1, now - 10_000);
  insert.run("0000000000000004", "recent-offline", 0, now - 10 * dayMs);

  const deleted = await runRetention({ DB: db }, now);
  assert.equal(deleted.devices, 2, "online=0 与异常失联 online=1 均应被清理");

  const remaining = db.sqlite
    .prepare("SELECT node_id FROM devices ORDER BY node_id ASC")
    .all()
    .map((r) => r.node_id);
  assert.deepEqual(remaining, ["0000000000000003", "0000000000000004"]);
});

// =========================================================================
// M-20 (4): handleOverview 7d/30d 不得将 online 放大 6x / 12x
// =========================================================================

test("M-20: handleOverview 7d/30d 降采样聚合保持真实在线节点数而非 6x/12x 放大", async () => {
  resetRateLimits();
  const db = createSqliteD1();
  const env = { DB: db, MONITOR_SETUP_TOKEN: "setup-secret" };
  const token = await setupAndGetBearer(env);

  // 取一个整小时边界（确保落在 24h/7d/30d 范围内），连续写入 12 个 5 分钟桶 × 5 台在线节点。
  const hourStart = Math.floor((Date.now() - 2 * 3_600_000) / 3_600_000) * 3_600_000;
  const insertSample = db.sqlite.prepare(
    `INSERT INTO device_samples
     (node_id, bucket_ms, online, path_tier, relay_connected, direct_peers, relay_peers, avg_rtt_ms, p95_rtt_ms, tx_bytes, rx_bytes)
     VALUES (?1, ?2, 1, 'direct', 0, 4, 0, ?3, ?4, 100, 200)`,
  );
  for (let b = 0; b < 12; b += 1) {
    const bucketMs = hourStart + b * 300_000;
    for (let n = 1; n <= 5; n += 1) {
      const nodeId = n.toString(16).padStart(16, "0");
      insertSample.run(nodeId, bucketMs, 20 + n * 2, 50 + n * 5);
    }
  }

  const fetchOverview = async (range) => {
    const resp = await worker.fetch(
      new Request(`https://e/api/v1/overview?range=${range}`, {
        method: "GET",
        headers: { Authorization: `Bearer ${token}` },
      }),
      env,
    );
    assert.equal(resp.status, 200);
    return resp.json();
  };

  const r24h = await fetchOverview("24h");
  assert.equal(r24h.series.length, 12);
  assert.ok(r24h.series.every((p) => p.online === 5 && p.samples === 5));

  const r7d = await fetchOverview("7d");
  assert.equal(r7d.series.length, 2, "1 小时按 30 分钟聚合为 2 个点");
  for (const point of r7d.series) {
    assert.equal(point.online, 5, "7d 30 分钟桶在线数必须仍为 5（不能放大 6x 成 30）");
    assert.equal(point.samples, 30);
    assert.equal(point.avgRttMs, 26);
    assert.equal(point.p95RttMs, 75);
  }

  const r30d = await fetchOverview("30d");
  assert.equal(r30d.series.length, 1, "1 小时按 60 分钟聚合为 1 个点");
  assert.equal(r30d.series[0].online, 5, "30d 60 分钟桶在线数必须仍为 5（不能放大 12x 成 60）");
  assert.equal(r30d.series[0].samples, 60);
  assert.equal(r30d.series[0].avgRttMs, 26);
  assert.equal(r30d.series[0].p95RttMs, 75);
  resetRateLimits();
});

// =========================================================================
// Low (edge-relay index.ts): 小数 limit/page 与大写 node_id
// =========================================================================

test("Low (edge-relay): 小数 limit/page/pageSize 向下取整不触发 SQLite 500，大写 node_id 正常命中", async () => {
  resetRateLimits();
  const db = createSqliteD1();
  const env = { DB: db, MONITOR_TOKEN: "mon-secret", MONITOR_SETUP_TOKEN: "setup-secret" };
  const token = await setupAndGetBearer(env);

  // 用大写 node_id 上报心跳（入库小写）。
  for (const id of ["0123456789ABCDEF", "FEDCBA9876543210", "0011223344556677"]) {
    const hb = await worker.fetch(
      new Request("https://e/heartbeat", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Monitor-Token": "mon-secret",
          "CF-Connecting-IP": "198.51.100.5",
        },
        body: JSON.stringify({ node_id: id, alias: `node-${id.slice(0, 4)}`, online: true, avg_rtt_ms: 30 }),
      }),
      env,
    );
    assert.equal(hb.status, 200);
  }

  // 小数 limit -> 不得 500，且按整数 1 / 2 生效。
  const list1 = await worker.fetch(
    new Request("https://e/devices?limit=1.9", { headers: { Authorization: `Bearer ${token}` } }),
    env,
  );
  assert.equal(list1.status, 200);
  assert.equal((await list1.json()).devices.length, 1);

  // 小数 page / pageSize -> 不得 500，返回整数分页参数。
  const paged = await worker.fetch(
    new Request("https://e/api/v1/devices?page=1.8&pageSize=2.7", {
      headers: { Authorization: `Bearer ${token}` },
    }),
    env,
  );
  assert.equal(paged.status, 200);
  const pagedBody = await paged.json();
  assert.equal(pagedBody.page, 1);
  assert.equal(pagedBody.pageSize, 2);
  assert.equal(pagedBody.devices.length, 2);
  assert.equal(pagedBody.total, 3);

  // 大写 node_id 查询详情与样本均必须命中。
  const detail = await worker.fetch(
    new Request("https://e/api/v1/devices/0123456789ABCDEF", {
      headers: { Authorization: `Bearer ${token}` },
    }),
    env,
  );
  assert.equal(detail.status, 200);
  assert.equal((await detail.json()).device.nodeId, "0123456789abcdef");

  const samples = await worker.fetch(
    new Request("https://e/api/v1/devices/0123456789ABCDEF/samples?range=1h", {
      headers: { Authorization: `Bearer ${token}` },
    }),
    env,
  );
  assert.equal(samples.status, 200);
  const samplesBody = await samples.json();
  assert.equal(samplesBody.nodeId, "0123456789abcdef");
  assert.equal(samplesBody.samples.length, 1);
  resetRateLimits();
});

// =========================================================================
// Low (edge-relay proto.ts): SlidingWindow.expire() 节流误拒与 retryAfterMs=0
// =========================================================================

test("Low (proto.ts): SlidingWindow 窗口过期后绝不误拒，且拒绝时 retryAfterMs 严格大于 0", () => {
  const win = new SlidingWindow({ windowMs: 1000, maxBytes: 1000, maxPackets: 2 });
  assert.deepEqual(win.allow(0, 100), { allowed: true });
  assert.deepEqual(win.allow(0, 100), { allowed: true });

  // 在 t=950 被拒绝（旧实现会把 nextExpireAt 推迟到 1050，导致 1000..1049 误拒且 retryAfterMs=0）。
  const rej950 = win.allow(950, 100);
  assert.equal(rej950.allowed, false);
  assert.equal(rej950.reason, "packets");
  assert.equal(rej950.retryAfterMs, 50);

  // t=999.4 仍未过窗，retryAfterMs 必须 >= 1（绝不为 0）。
  const rej999 = win.allow(999.4, 100);
  assert.equal(rej999.allowed, false);
  assert.ok(rej999.retryAfterMs >= 1, `retryAfterMs 必须 >= 1，实际 ${rej999.retryAfterMs}`);

  // 刚满窗口 t=1000：旧桶立刻过期，必须放行。
  assert.deepEqual(win.usage(1000), { bytes: 0, packets: 0 });
  assert.deepEqual(win.allow(1000, 100), { allowed: true });

  // 再次打满并在 t=1005 检查：不会出现 retryAfterMs === 0。
  assert.deepEqual(win.allow(1000, 100), { allowed: true });
  const rej1005 = win.allow(1005, 100);
  assert.equal(rej1005.allowed, false);
  assert.ok(rej1005.retryAfterMs > 0);
  assert.deepEqual(win.allow(2000, 100), { allowed: true });
});
