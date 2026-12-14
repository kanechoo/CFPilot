package mesh

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/gorilla/websocket"
	"github.com/vmihailenco/msgpack/v5"
)

func auditKeypair(t *testing.T) noise.DHKey {
	t.Helper()
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)
	kp, err := cs.GenerateKeypair(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func auditIdentity(t *testing.T, seed byte) *Identity {
	t.Helper()
	var idSeed, tunSeed [32]byte
	for i := range idSeed {
		idSeed[i] = seed + byte(i)
		tunSeed[i] = seed + 0x50 + byte(i)
	}
	ident, err := IdentityFromSeeds(idSeed, tunSeed)
	if err != nil {
		t.Fatal(err)
	}
	return ident
}

func newAuditFSM(id NodeID, netID, psk [32]byte, key noise.DHKey, send func(NodeID, []byte) error) *HandshakeFSM {
	f := NewHandshakeFSM(id, netID, psk, key)
	f.SetSendFn(send)
	return f
}

// ---- C-7: Noise Responder PeerStatic 校验 + pending 上界/TTL ----

func TestAuditC7PeerStaticVerificationAndPendingCap(t *testing.T) {
	netID := DeriveNetworkID("audit-net")
	psk := DerivePSK("audit-net", "audit-psk")
	keyAlice := auditKeypair(t)
	keyBob := auditKeypair(t)
	keyMallory := auditKeypair(t)

	aliceID := NodeID{1}
	bobID := NodeID{2}

	// 1. Handshake.PeerStatic() 在 ReadMessage(msg1) 后返回发起方静态公钥。
	initHS, err := NewInitiatorHandshake(psk, netID[:], keyAlice, keyBob)
	if err != nil {
		t.Fatal(err)
	}
	msg1, err := initHS.WriteMessage(nil)
	if err != nil {
		t.Fatal(err)
	}
	respHS, err := NewResponderHandshake(psk, netID[:], keyBob)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := respHS.ReadMessage(msg1); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(respHS.PeerStatic(), keyAlice.Public) {
		t.Fatalf("PeerStatic() 未返回发起方静态公钥: got=%x want=%x", respHS.PeerStatic(), keyAlice.Public)
	}

	// 2. Responder 绑定预期静态公钥后：
	//    (a) Mallory 持自己私钥伪造 Src=aliceID 发起 Init 必须被拒；
	//    (b) 未知 Src 在配置 lookup 时也必须被拒；
	//    (c) 合法 Alice 必须成功建立会话。
	var bobSent [][]byte
	bobFSM := newAuditFSM(bobID, netID, psk, keyBob, func(_ NodeID, f []byte) error {
		bobSent = append(bobSent, append([]byte(nil), f...))
		return nil
	})
	bobFSM.SetPeerStaticLookup(func(id NodeID) ([]byte, bool) {
		if id == aliceID {
			return keyAlice.Public, true
		}
		return nil, false
	})

	// (a) Mallory 冒充 aliceID
	var malloryInit []byte
	malloryFSM := newAuditFSM(aliceID, netID, psk, keyMallory, func(_ NodeID, f []byte) error {
		malloryInit = append([]byte(nil), f...)
		return nil
	})
	if err := malloryFSM.StartOutbound(bobID, keyBob.Public); err != nil {
		t.Fatal(err)
	}
	if _, err := bobFSM.OnFrame(malloryInit); err == nil {
		t.Fatal("Mallory 伪造 Src=aliceID 必须被 PeerStatic 校验拒绝")
	}
	if len(bobSent) != 0 {
		t.Fatalf("拒绝伪造 Init 时不应回复 Reply，实际发出 %d 帧", len(bobSent))
	}

	// (b) 未知节点 Src={9}
	var unknownInit []byte
	unknownFSM := newAuditFSM(NodeID{9}, netID, psk, keyMallory, func(_ NodeID, f []byte) error {
		unknownInit = append([]byte(nil), f...)
		return nil
	})
	if err := unknownFSM.StartOutboundForce(bobID, keyBob.Public); err != nil {
		t.Fatal(err)
	}
	if _, err := bobFSM.OnFrame(unknownInit); err == nil {
		t.Fatal("未知对端在配置了 PeerStaticLookup 时应被拒绝")
	}

	// (c) 合法 Alice 握手通过
	var aliceFSM *HandshakeFSM
	bobFSM = newAuditFSM(bobID, netID, psk, keyBob, func(_ NodeID, f []byte) error {
		_, err := aliceFSM.OnFrame(f)
		return err
	})
	bobFSM.SetPeerStaticLookup(func(id NodeID) ([]byte, bool) {
		if id == aliceID {
			return keyAlice.Public, true
		}
		return nil, false
	})
	aliceFSM = newAuditFSM(aliceID, netID, psk, keyAlice, func(_ NodeID, f []byte) error {
		_, err := bobFSM.OnFrame(f)
		return err
	})
	if err := aliceFSM.StartOutbound(bobID, keyBob.Public); err != nil {
		t.Fatalf("合法 Alice 握手失败: %v", err)
	}
	if !aliceFSM.HasSession(bobID) || !bobFSM.HasSession(aliceID) {
		t.Fatal("合法 Alice <-> Bob 应建立双向会话")
	}

	// 3. pending map 容量上界与 TTL 清理
	capFSM := newAuditFSM(bobID, netID, psk, keyBob, func(NodeID, []byte) error { return nil })
	capFSM.mu.Lock()
	for i := 0; i < maxPendingHandshakes+5; i++ {
		id := NodeID{byte(i >> 8), byte(i), 0x77}
		capFSM.pending[id] = &pending{
			state:   HSWaitKeyMaterial,
			started: time.Now(),
		}
	}
	capFSM.mu.Unlock()
	if err := capFSM.StartOutboundForce(NodeID{0xff, 1}, keyAlice.Public); err == nil {
		t.Fatal("超过 pending 容量上限后应拒绝新建 pending")
	}
	// 让一个条目超期，应被驱逐并腾出名额
	capFSM.mu.Lock()
	for _, p := range capFSM.pending {
		p.started = time.Now().Add(-pendingHandshakeTTL - time.Second)
		break
	}
	capFSM.mu.Unlock()
	if n := capFSM.RetryPending(time.Now(), time.Second); n != 0 {
		t.Fatalf("Responder 等待 KeyMaterial 不应重发 Init，实际 %d", n)
	}
	capFSM.mu.Lock()
	afterLen := len(capFSM.pending)
	capFSM.mu.Unlock()
	if afterLen != maxPendingHandshakes+4 {
		t.Fatalf("超期 HSWaitKeyMaterial 应被清理，实际剩余 %d", afterLen)
	}
}

// ---- C-8: 未知 peer 的 MsgUdpProbe Pong 不应 nil 指针 panic ----

func TestAuditC8UnknownPeerPongNoPanic(t *testing.T) {
	self := NodeID{1}
	unknown := NodeID{0x99}
	hub, err := NewUdpHub("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	tr := NewProbeTracker(hub, self)

	payload, err := EncodePing(&PingMsg{TimestampMS: MonotonicMS(), Nonce: 12345})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := (&Frame{
		Version: WireVersionV2, Type: MsgUdpProbe, Flags: 0, TTL: 1,
		Src: unknown, Dst: self, Payload: payload,
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	handled, err := tr.OnProbeFrame(context.Background(), raw)
	if err != nil || !handled {
		t.Fatalf("未知 peer Pong 应被安全吞掉，实际 handled=%v err=%v", handled, err)
	}
	if tr.StaleReplies() != 1 {
		t.Fatalf("StaleReplies 应记 1，实际 %d", tr.StaleReplies())
	}
}

// ---- C-9: UdpSocketPool.Detach / CloseExcept 保留获胜 socket ----

func TestAuditC9SocketPoolDetachAndCloseExcept(t *testing.T) {
	pool, err := bindPoolV4(4)
	if err != nil {
		t.Fatal(err)
	}
	socks := pool.Sockets()
	if len(socks) != 4 {
		t.Fatalf("期望 4 个 socket，实际 %d", len(socks))
	}
	winner := socks[1]
	loser := socks[0]

	if !pool.Detach(winner) {
		t.Fatal("Detach(winner) 应返回 true")
	}
	if pool.Len() != 3 {
		t.Fatalf("Detach 后池内应剩 3 个，实际 %d", pool.Len())
	}
	pool.CloseExcept(winner)
	defer winner.Close()

	// loser 必须已关闭
	if _, err := loser.WriteToUDP([]byte("x"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}); err == nil {
		t.Fatal("未摘除的 loser socket 应已被关闭")
	}
	// winner 必须仍可用（真实环回收发）
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if _, err := winner.WriteToUDP([]byte("alive"), peer.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("winner socket 被误关: %v", err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 32)
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "alive" {
		t.Fatalf("winner 发出的数据未到达: n=%d err=%v", n, err)
	}
}

// ---- C-10: MTU 钳位到 MaxTunnelMTU (MaxPayload - TagLen = 1384) 且超长包不消耗 counter ----

func TestAuditC10MTUClampAndDataplaneBounds(t *testing.T) {
	maxMTU, defMTU := MaxTunnelMTU, DefaultMTU
	if maxMTU != MaxPayload-TagLen {
		t.Fatalf("MaxTunnelMTU=%d 期望 %d", maxMTU, MaxPayload-TagLen)
	}
	if maxMTU != 1384 {
		t.Fatalf("MaxTunnelMTU=%d 期望 1384", maxMTU)
	}
	if defMTU <= 0 || defMTU > maxMTU {
		t.Fatalf("DefaultMTU=%d 超出 MaxTunnelMTU=%d", defMTU, maxMTU)
	}

	cfg := Config{NetworkName: "n", PSK: "p", VirtualIP: "10.97.0.1"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.MTU != DefaultMTU {
		t.Fatalf("默认 MTU=%d 期望 %d", cfg.MTU, DefaultMTU)
	}
	cfg.MTU = 1500
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.MTU != MaxTunnelMTU {
		t.Fatalf("超限 MTU 应钳到 %d，实际 %d", MaxTunnelMTU, cfg.MTU)
	}

	// 满 MaxTunnelMTU 包可正常封装解封；MaxTunnelMTU+1 包被拒绝且不消耗 SendCounter
	initSess, respSess := testSessionPair(t)
	fullPkt := make([]byte, MaxTunnelMTU)
	fullPkt[0] = 0x45
	binary.BigEndian.PutUint16(fullPkt[2:4], uint16(len(fullPkt)))
	frame, err := Encapsulate(fullPkt, NodeID{1}, NodeID{2}, initSess)
	if err != nil {
		t.Fatalf("MaxTunnelMTU=%d 包封装失败: %v", MaxTunnelMTU, err)
	}
	if len(frame) != MaxFrame {
		t.Fatalf("满 MTU 帧长应为 MaxFrame(%d)，实际 %d", MaxFrame, len(frame))
	}
	got, err := Decapsulate(frame, NodeID{2}, respSess)
	if err != nil || !bytes.Equal(got, fullPkt) {
		t.Fatalf("满 MTU 解封失败: err=%v len=%d", err, len(got))
	}

	before := initSess.SendCounter()
	overPkt := make([]byte, MaxTunnelMTU+1)
	if _, err := Encapsulate(overPkt, NodeID{1}, NodeID{2}, initSess); err == nil {
		t.Fatal("超过 MaxTunnelMTU 的包应被拒绝")
	}
	if initSess.SendCounter() != before {
		t.Fatalf("被拒绝的超长包不应消耗 SendCounter: before=%d after=%d", before, initSess.SendCounter())
	}
}

// ---- C-11: Dijkstra LossRate 清洗 + 防环 + NodeDescriptor.Verify 拒非法 LossRate ----

func TestAuditC11DijkstraInvalidLossRateNoCycle(t *testing.T) {
	// edgeCostMS 对 NaN / ±Inf / 负数 / >1 均应返回正有限值
	for _, lr := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -10.0, -1.0, 2.5} {
		c := edgeCostMS(NeighborEntry{NodeID: NodeID{2}, RTTMS: 20, LossRate: lr})
		if math.IsNaN(c) || math.IsInf(c, 0) || c <= 0 {
			t.Fatalf("edgeCostMS(loss=%v) = %v 非正有限值", lr, c)
		}
	}

	// 构造带负数与 NaN 丢包率的 LSDB（绕过 Verify 直接测 Dijkstra/pathTo 防御）
	a, b, c := NodeID{1}, NodeID{2}, NodeID{3}
	descs := map[NodeID]NodeDescriptor{
		a: {NodeID: a, Neighbors: []NeighborEntry{{NodeID: b, RTTMS: 10, LossRate: -5.0}, {NodeID: c, RTTMS: 10, LossRate: math.NaN()}}},
		b: {NodeID: b, Neighbors: []NeighborEntry{{NodeID: a, RTTMS: 10, LossRate: -5.0}, {NodeID: c, RTTMS: 10, LossRate: math.Inf(-1)}}},
		c: {NodeID: c, Neighbors: []NeighborEntry{{NodeID: b, RTTMS: 10, LossRate: -5.0}, {NodeID: a, RTTMS: 10, LossRate: math.Inf(1)}}},
	}
	rt := computeRouteTable(a, descs, 1)
	if _, ok := rt.Decision(b); !ok {
		t.Fatal("应能算出到 b 的路由")
	}
	if _, ok := rt.Decision(c); !ok {
		t.Fatal("应能算出到 c 的路由")
	}

	// pathTo 即使被喂入带环 prev 表也不能死循环
	cyclic := dijkstraResult{
		dist: map[NodeID]float64{a: 0, b: 1, c: 2},
		prev: map[NodeID]NodeID{b: c, c: b},
	}
	if p := pathTo(a, c, cyclic); p != nil {
		t.Fatalf("含环 prev 应返回 nil，实际 %v", p)
	}

	// NodeDescriptor.Verify 拒绝非法 LossRate
	ident := auditIdentity(t, 11)
	var idPub, tunPub [32]byte
	copy(idPub[:], ident.IdentityPub)
	copy(tunPub[:], ident.TunnelPub)
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -0.01, 1.01} {
		d := &NodeDescriptor{
			NodeID: ident.NodeID, IdentityPub: idPub, TunnelPub: tunPub,
			VirtualIPv4: "10.97.0.1", Seq: 1,
			Neighbors: []NeighborEntry{{NodeID: b, RTTMS: 10, LossRate: bad}},
		}
		if err := d.Sign(ident.IdentitySeed); err != nil {
			t.Fatal(err)
		}
		if err := d.Verify(); err == nil {
			t.Fatalf("Verify 应拒绝非法 LossRate=%v", bad)
		}
	}
}

// ---- C-12 + H-30: TcpLink 致命错误关闭 Done()、不毒化 deadline、半帧取消关闭连接 ----

func TestAuditC12TcpLinkClosesOnEOFAndCorruptHeader(t *testing.T) {
	// 1. 对端 FIN -> Recv 返回 ErrLinkClosed 且 Done() 立即关闭
	c1, c2 := net.Pipe()
	link, err := NewTCPLink(c1)
	if err != nil {
		t.Fatal(err)
	}
	_ = c2.Close()
	_, err = link.Recv(context.Background())
	if !errors.Is(err, ErrLinkClosed) {
		t.Fatalf("对端 EOF 后 Recv 应返回 ErrLinkClosed，实际 %v", err)
	}
	select {
	case <-link.Done():
	case <-time.After(time.Second):
		t.Fatal("对端 EOF 后 TcpLink.Done() 未关闭")
	}

	// 2. 畸形 32B 帧头（非法 magic）-> Recv 报错并关闭 Done()
	c3, c4 := net.Pipe()
	link2, err := NewTCPLink(c3)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		badHdr := make([]byte, HeaderLen)
		badHdr[0] = 0xFF // 非法 magic
		_, _ = c4.Write(badHdr)
	}()
	if _, err := link2.Recv(context.Background()); err == nil {
		t.Fatal("非法帧头应报错")
	}
	select {
	case <-link2.Done():
	case <-time.After(time.Second):
		t.Fatal("畸形帧头后 TcpLink.Done() 未关闭")
	}
	_ = c4.Close()
}

func TestAuditH30TcpLinkDeadlineResetAndMidFrameClose(t *testing.T) {
	// 1. PeekFrame 成功后立刻取消 ctx，不能把 1970 deadline 残留在下一次 Recv 上
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvCh := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			srvCh <- c
		}
	}()
	cli, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srv := <-srvCh
	defer cli.Close()
	defer srv.Close()

	srvLink, err := NewTCPLink(srv)
	if err != nil {
		t.Fatal(err)
	}
	defer srvLink.Close()
	cliLink, err := NewTCPLink(cli)
	if err != nil {
		t.Fatal(err)
	}
	defer cliLink.Close()

	f1, _ := (&Frame{Version: WireVersionV2, Type: MsgPing, TTL: 1, Src: NodeID{1}, Dst: NodeID{2}, Payload: []byte("one")}).Encode()
	f2, _ := (&Frame{Version: WireVersionV2, Type: MsgPing, TTL: 1, Src: NodeID{1}, Dst: NodeID{2}, Payload: []byte("two")}).Encode()
	if err := cliLink.Send(context.Background(), f1); err != nil {
		t.Fatal(err)
	}
	peekCtx, peekCancel := context.WithTimeout(context.Background(), time.Second)
	got1, err := srvLink.PeekFrame(peekCtx)
	peekCancel() // 立刻取消：不能毒化后续读
	if err != nil || string(got1.Payload) != "one" {
		t.Fatalf("PeekFrame 失败: err=%v got=%+v", err, got1)
	}
	// 先取出已缓存的 f1，再读新帧 f2
	if _, err := srvLink.Recv(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := cliLink.Send(context.Background(), f2); err != nil {
		t.Fatal(err)
	}
	recvCtx, recvCancel := context.WithTimeout(context.Background(), time.Second)
	defer recvCancel()
	got2, err := srvLink.Recv(recvCtx)
	if err != nil || !bytes.Equal(got2, f2) {
		t.Fatalf("PeekFrame 取消后后续 Recv 被毒化: err=%v", err)
	}

	// 2. 半帧取消（已读 32B 头但载荷未到齐时取消 ctx）必须关闭底层连接防流失步
	c1, c2 := net.Pipe()
	midLink, err := NewTCPLink(c1)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	go func() {
		full, _ := (&Frame{Version: WireVersionV2, Type: MsgPing, TTL: 1, Src: NodeID{1}, Dst: NodeID{2}, Payload: make([]byte, 40)}).Encode()
		// 只写完 32B 帧头 + 7B 部分载荷，随后卡住
		_, _ = c2.Write(full[:HeaderLen+7])
	}()
	midCtx, midCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer midCancel()
	if _, err := midLink.Recv(midCtx); err == nil {
		t.Fatal("半帧超时应报错")
	}
	select {
	case <-midLink.Done():
	case <-time.After(time.Second):
		t.Fatal("半帧取消后必须关闭 TcpLink 防止流错位")
	}
}

// ---- H-18: 大 NodeID 调用 StartOutboundForce 不再被 !IsInitiator 丢弃 Reply ----

func TestAuditH18StartOutboundForceHigherNodeID(t *testing.T) {
	netID := DeriveNetworkID("audit-h18")
	psk := DerivePSK("audit-h18", "psk")
	lowID, highID := NodeID{1}, NodeID{9}
	lowKey, highKey := auditKeypair(t), auditKeypair(t)

	// MsgPack 帧格式
	var lowFSM, highFSM *HandshakeFSM
	lowFSM = newAuditFSM(lowID, netID, psk, lowKey, func(_ NodeID, f []byte) error {
		_, err := highFSM.OnFrame(f)
		return err
	})
	highFSM = newAuditFSM(highID, netID, psk, highKey, func(_ NodeID, f []byte) error {
		_, err := lowFSM.OnFrame(f)
		return err
	})
	if err := highFSM.StartOutboundForce(lowID, lowKey.Public); err != nil {
		t.Fatalf("大 NodeID StartOutboundForce(msgpack) 失败: %v", err)
	}
	if !highFSM.HasSession(lowID) || !lowFSM.HasSession(highID) {
		t.Fatal("大 NodeID StartOutboundForce(msgpack) 后双方未建链")
	}

	// Raw 帧格式
	lowFSM = newAuditFSM(lowID, netID, psk, lowKey, func(_ NodeID, f []byte) error {
		_, err := highFSM.OnFrame(f)
		return err
	})
	highFSM = newAuditFSM(highID, netID, psk, highKey, func(_ NodeID, f []byte) error {
		_, err := lowFSM.OnFrame(f)
		return err
	})
	highFSM.setFraming(lowID, hsFramingRaw)
	if err := highFSM.StartOutboundForce(lowID, lowKey.Public); err != nil {
		t.Fatalf("大 NodeID StartOutboundForce(raw) 失败: %v", err)
	}
	if !highFSM.HasSession(lowID) || !lowFSM.HasSession(highID) {
		t.Fatal("大 NodeID StartOutboundForce(raw) 后双方未建链")
	}
}

// ---- H-19: HandshakeFSM 并发安全 + 失败不泄漏 pending ----

func TestAuditH19HandshakeFSMConcurrencyAndNoLeak(t *testing.T) {
	netID := DeriveNetworkID("audit-h19")
	psk := DerivePSK("audit-h19", "psk")
	aID, bID := NodeID{1}, NodeID{2}
	aKey, bKey := auditKeypair(t), auditKeypair(t)

	// 非法静态公钥长度导致 NewInitiatorHandshake 失败时，不能残留 pending[bID]
	fsm := newAuditFSM(aID, netID, psk, aKey, func(NodeID, []byte) error { return nil })
	if err := fsm.StartOutboundForce(bID, []byte{1, 2, 3}); err == nil {
		t.Fatal("非法公钥应报错")
	}
	fsm.mu.Lock()
	leaked := fsm.pending[bID] != nil
	fsm.mu.Unlock()
	if leaked {
		t.Fatal("startOutbound 失败后泄漏了 pending[bID]")
	}

	// 并发下同时收到 Init / KeyMaterial / RetryPending 不能 panic 或 data race
	initHS, _ := NewInitiatorHandshake(psk, netID[:], aKey, bKey)
	msg1, _ := initHS.WriteMessage(nil)
	initPayload := encodeHandshakeMsg(hsMessage{Kind: hsKindInit, Body: msg1})
	initFrame, _ := (&Frame{Version: WireVersionV2, Type: MsgHandshake, TTL: 8, Src: aID, Dst: bID, Payload: initPayload}).Encode()
	kmPayload := encodeHandshakeMsg(hsMessage{Kind: hsKindKeyMaterial, Body: make([]byte, 64)})
	kmFrame, _ := (&Frame{Version: WireVersionV2, Type: MsgHandshake, TTL: 8, Src: aID, Dst: bID, Payload: kmPayload}).Encode()

	respFSM := newAuditFSM(bID, netID, psk, bKey, func(NodeID, []byte) error { return nil })
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(3)
		go func() { defer wg.Done(); _, _ = respFSM.OnFrame(initFrame) }()
		go func() { defer wg.Done(); _, _ = respFSM.OnFrame(kmFrame) }()
		go func() { defer wg.Done(); _ = respFSM.RetryPending(time.Now(), time.Second) }()
	}
	wg.Wait()
}

// ---- H-20: Session & ReplayWindow 并发加密/解密/封装无竞争 ----

func TestAuditH20SessionAndReplayConcurrency(t *testing.T) {
	initSess, respSess := testSessionPair(t)
	srcID, dstID := NodeID{1}, NodeID{2}

	const goroutines = 8
	const perG = 25
	framesCh := make(chan []byte, goroutines*perG)
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < perG; i++ {
				pkt := v4Packet([4]byte{10, 0, byte(gid), byte(i)}, [4]byte{10, 0, 9, 9})
				raw, err := Encapsulate(pkt, srcID, dstID, initSess)
				if err != nil {
					t.Errorf("并发 Encapsulate 失败: %v", err)
					return
				}
				framesCh <- raw
			}
		}(g)
	}
	wg.Wait()
	close(framesCh)

	var frames [][]byte
	for f := range framesCh {
		frames = append(frames, f)
	}
	if len(frames) != goroutines*perG {
		t.Fatalf("期望 %d 帧，实际 %d", goroutines*perG, len(frames))
	}

	// 并发解封所有帧：每帧恰好成功一次，重放全部失败
	var okCount atomic.Int64
	for _, f := range frames {
		raw := f
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := Decapsulate(raw, dstID, respSess); err == nil {
				okCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != int64(len(frames)) {
		t.Fatalf("并发 Decapsulate 成功数 %d != %d", okCount.Load(), len(frames))
	}
	for _, f := range frames[:10] {
		if _, err := Decapsulate(f, dstID, respSess); err == nil {
			t.Fatal("重放帧必须被 ReplayWindow 拒绝")
		}
	}
}

// ---- H-21: StripSignedKeys 截断标量不 panic、巨型 map/array 不 OOM ----

func TestAuditH21MsgpackRawBoundsAndNoOOM(t *testing.T) {
	// 所有固定长度标量/ext 类型 0xca..0xd8 截断时必须返回 error 而非 panic
	for b := byte(0xca); b <= 0xd8; b++ {
		// fixmap(1): key="a" (0xa1,'a'), val=截断的 b
		raw := []byte{0x81, 0xa1, 'a', b}
		if _, err := StripSignedKeys(raw); err == nil {
			t.Fatalf("截断标量 0x%02x 应报错", b)
		}
	}
	// 0xdf 0xffffffff 声称 42 亿条目：必须立刻报错，不 OOM
	hugeMap := []byte{0xdf, 0xff, 0xff, 0xff, 0xff}
	if _, err := StripSignedKeys(hugeMap); err == nil {
		t.Fatal("0xdf 0xffffffff 应立刻拒绝")
	}
	// 嵌套巨型数组 0xdd 0xffffffff
	hugeArr := []byte{0x81, 0xa1, 'a', 0xdd, 0xff, 0xff, 0xff, 0xff}
	if _, err := StripSignedKeys(hugeArr); err == nil {
		t.Fatal("0xdd 0xffffffff 应立刻拒绝")
	}
	// 超深嵌套
	deep := make([]byte, 0, 100)
	deep = append(deep, 0x81, 0xa1, 'a')
	for i := 0; i < msgpackMaxDepth+5; i++ {
		deep = append(deep, 0x91) // fixarray(1)
	}
	deep = append(deep, 0x00)
	if _, err := StripSignedKeys(deep); err == nil {
		t.Fatal("超深嵌套 msgpack 应拒绝")
	}
}

// ---- H-22: handshake_msg mpReader 32 位整数溢出保护 ----

func TestAuditH22HandshakeMsgOverflowSafety(t *testing.T) {
	cases := [][]byte{
		{0x81, 0xdb, 0x7f, 0xff, 0xff, 0xff},       // str32 len = MaxInt32
		{0x81, 0xdb, 0xff, 0xff, 0xff, 0xff},       // str32 len = MaxUint32
		{0x81, 0xa4, 'I', 'n', 'i', 't', 0xc6, 0x7f, 0xff, 0xff, 0xff}, // bin32 len = MaxInt32
		{0xdf, 0xff, 0xff, 0xff, 0xff},             // map32 len = MaxUint32
		{0x81, 0xa4, 'I', 'n', 'i', 't', 0xdd, 0xff, 0xff, 0xff, 0xff}, // array32 len = MaxUint32
	}
	for i, raw := range cases {
		if _, ok := decodeHandshakeMsg(raw); ok {
			t.Fatalf("case %d: 畸形大长度应返回 ok=false", i)
		}
	}
}

// ---- H-23: 单包未认证帧不锁死 framing/wireVersion + peer map 有上限 ----

func TestAuditH23NoUnauthenticatedFramingOrWireVersionPoisoning(t *testing.T) {
	netID := DeriveNetworkID("audit-h23")
	psk := DerivePSK("audit-h23", "psk")
	aID, bID := NodeID{1}, NodeID{2}
	aKey, bKey := auditKeypair(t), auditKeypair(t)

	wv := NewPeerWireVersions()
	bobFSM := newAuditFSM(bID, netID, psk, bKey, func(NodeID, []byte) error { return nil })
	bobFSM.SetWireVersions(wv)

	// 攻击者发一帧非法的 96B raw 垃圾握手帧，试图把 aID 锁成 hsFramingRaw 并污染 wireVersion=v1
	garbage := make([]byte, 96)
	badFrame, _ := (&Frame{
		Version: WireVersionV1, Type: MsgHandshake, TTL: 8,
		Src: aID, Dst: bID, Payload: garbage,
	}).Encode()
	if _, err := bobFSM.OnFrame(badFrame); err == nil {
		t.Fatal("垃圾握手帧应报错")
	}
	if bobFSM.framingFor(aID) != hsFramingMsgpack {
		t.Fatalf("未认证垃圾包不应锁死 framing，实际 %v", bobFSM.framingFor(aID))
	}
	if wv.Known(aID) {
		t.Fatal("未认证垃圾包不应污染 PeerWireVersions")
	}

	// PeerWireVersions 容量上限
	for i := 0; i < maxWireVersionEntries+50; i++ {
		id := NodeID{byte(i >> 8), byte(i), 0xaa}
		wv.Learn(id, WireVersionV1)
	}
	wv.mu.RLock()
	wvLen := len(wv.m)
	wv.mu.RUnlock()
	if wvLen > maxWireVersionEntries {
		t.Fatalf("PeerWireVersions 未限容: %d > %d", wvLen, maxWireVersionEntries)
	}
	_ = aKey
}

// ---- H-27: Gossip 僵尸节点到期淘汰 + 在线自刷新 + 重启后 seq 严格递增 ----

func TestAuditH27GossipExpirySelfRefreshAndRestart(t *testing.T) {
	idA := auditIdentity(t, 21)
	idB := auditIdentity(t, 22)
	idC := auditIdentity(t, 23)

	base := time.Unix(1_700_000_000, 0)
	now := base
	clock := func() time.Time { return now }

	gA, err := NewGossip(idA, "10.97.0.1")
	if err != nil {
		t.Fatal(err)
	}
	gB, err := NewGossip(idB, "10.97.0.2")
	if err != nil {
		t.Fatal(err)
	}
	gC, err := NewGossip(idC, "10.97.0.3")
	if err != nil {
		t.Fatal(err)
	}
	gA.now, gB.now, gC.now = clock, clock, clock

	// A 和 B 都收到 C 的初始描述符
	snapC, err := gC.SnapshotBytes(MaxPayload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gA.OnGossip(snapC); err != nil {
		t.Fatal(err)
	}
	if _, err := gB.OnGossip(snapC); err != nil {
		t.Fatal(err)
	}

	// 模拟 C 离线，A 与 B 在 20 分钟内反复互相反熵（携带 C 的旧 seq）
	for step := 1; step <= 4; step++ {
		now = base.Add(time.Duration(step) * 5 * time.Minute)
		snapA, err := gA.SnapshotBytes(MaxPayload)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := gB.OnGossip(snapA); err != nil {
			t.Fatal(err)
		}
		snapB, err := gB.SnapshotBytes(MaxPayload)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := gA.OnGossip(snapB); err != nil {
			t.Fatal(err)
		}
	}

	// 超过 DescriptorLease(15m) 后：C 必须已过期，而在线的 A、B 靠定期自刷新继续留在对方 LSDB！
	if _, ok := gA.Descriptors()[idC.NodeID]; ok {
		t.Fatal("已离线节点 C 不应因 A/B 反熵被永久续租")
	}
	if _, ok := gA.Descriptors()[idB.NodeID]; !ok {
		t.Fatal("在线节点 B 应靠定期自刷新继续留在 A 的 LSDB")
	}

	// 模拟 B 重启（新建 Gossip 实例，当前墙钟 > B 启动时的墙钟）
	time.Sleep(2 * time.Millisecond)
	gBRestart, err := NewGossip(idB, "10.97.0.22")
	if err != nil {
		t.Fatal(err)
	}
	restartSnap, err := gBRestart.SnapshotBytes(MaxPayload)
	if err != nil {
		t.Fatal(err)
	}
	// A 的时钟拉回当前真实时间
	gA.now = nil
	added, err := gA.OnGossip(restartSnap)
	if err != nil {
		t.Fatal(err)
	}
	if len(added) == 0 || added[0].VirtualIPv4 != "10.97.0.22" {
		t.Fatalf("重启后的节点 B 应立刻被接受，added=%+v", added)
	}
}

// ---- H-31: ProbeTracker 仅在新鲜匹配 Pong 时返回地址，ClearPongSource 清空陈旧地址 ----

func TestAuditH31ProbeFreshPongOnlyAndClear(t *testing.T) {
	self, peer := NodeID{1}, NodeID{2}
	hub, err := NewUdpHub("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	udpA := sink.LocalAddr().(*net.UDPAddr)

	tr := NewProbeTracker(hub, self)
	tr.SetPeer(peer, udpA)

	// 1. Ping (FlagAckReq) 不应返回 freshPongFrom
	pingPayload, _ := EncodePing(&PingMsg{TimestampMS: MonotonicMS(), Nonce: 77})
	pingFrame, _ := (&Frame{Version: WireVersionV2, Type: MsgUdpProbe, Flags: FlagAckReq, TTL: 1, Src: peer, Dst: self, Payload: pingPayload}).Encode()
	_, fresh, err := tr.onProbeFrameFromWithPong(context.Background(), udpA, pingFrame)
	if err != nil || fresh != nil {
		t.Fatalf("Ping 不应触发 freshPongFrom: fresh=%v err=%v", fresh, err)
	}

	// 2. 发一个真实探针并回匹配的 Pong -> 返回 freshPongFrom
	nonce, err := tr.SendProbe(context.Background(), peer)
	if err != nil {
		t.Fatal(err)
	}
	pongPayload, _ := EncodePing(&PingMsg{TimestampMS: MonotonicMS(), Nonce: nonce})
	pongFrame, _ := (&Frame{Version: WireVersionV2, Type: MsgUdpProbe, Flags: 0, TTL: 1, Src: peer, Dst: self, Payload: pongPayload}).Encode()
	_, fresh, err = tr.onProbeFrameFromWithPong(context.Background(), udpA, pongFrame)
	if err != nil || fresh == nil || fresh.String() != udpA.String() {
		t.Fatalf("匹配 Pong 应返回 freshPongFrom=%s，实际 fresh=%v err=%v", udpA, fresh, err)
	}

	// 3. 重复同一 nonce（过期 Pong）不能再返回 freshPongFrom
	_, fresh2, err := tr.onProbeFrameFromWithPong(context.Background(), udpA, pongFrame)
	if err != nil || fresh2 != nil {
		t.Fatalf("重复/迟到 Pong 不应返回 freshPongFrom: fresh=%v err=%v", fresh2, err)
	}

	// 4. ClearPongSource 清空 PongSource
	tr.ClearPongSource(peer)
	if got := tr.PongSource(peer); got != nil {
		t.Fatalf("ClearPongSource 后 PongSource 应为 nil，实际 %v", got)
	}
}

// ---- H-33: DiscoverNatFamily 早退与 ProbeTracker 并发无 data race ----

func TestAuditH33StunAndProbeConcurrencyRace(t *testing.T) {
	// 1. ProbeTracker 并发 SendProbe / SetPeer / SetWireVersionProvider
	self, peer := NodeID{1}, NodeID{2}
	probeHub, err := NewUdpHub("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer probeHub.Close()
	tr := NewProbeTracker(probeHub, self)
	tr.SetPeer(peer, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820})
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(3)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, _ = tr.SendProbe(context.Background(), peer)
			}
		}(i)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				tr.SetPeer(peer, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000 + idx*20 + j})
			}
		}(i)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				tr.SetWireVersionProvider(func(NodeID) byte { return WireVersionV2 })
			}
		}(i)
	}
	wg.Wait()

	// 2. DiscoverNatFamily：2 台快 STUN + 1 台慢 STUN 触发 soft 早退，在 -race 下验证无 perServer 竞态
	startFakeStun := func(delay time.Duration, mappedPort int) string {
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		go func() {
			buf := make([]byte, 512)
			for {
				n, addr, err := pc.ReadFromUDP(buf)
				if err != nil || n < 20 {
					return
				}
				tx := append([]byte(nil), buf[8:20]...)
				go func(dst *net.UDPAddr, txid []byte) {
					if delay > 0 {
						time.Sleep(delay)
					}
					resp := make([]byte, 32)
					binary.BigEndian.PutUint16(resp[0:2], 0x0101)
					binary.BigEndian.PutUint16(resp[2:4], 12)
					binary.BigEndian.PutUint32(resp[4:8], stunMagicCookie)
					copy(resp[8:20], txid)
					binary.BigEndian.PutUint16(resp[20:22], 0x0020) // XOR-MAPPED-ADDRESS
					binary.BigEndian.PutUint16(resp[22:24], 8)
					resp[25] = 0x01
					binary.BigEndian.PutUint16(resp[26:28], uint16(mappedPort)^uint16(stunMagicCookie>>16))
					ipVal := binary.BigEndian.Uint32([]byte{203, 0, 113, 55}) ^ stunMagicCookie
					binary.BigEndian.PutUint32(resp[28:32], ipVal)
					_, _ = pc.WriteToUDP(resp, dst)
				}(addr, tx)
			}
		}()
		return pc.LocalAddr().String()
	}

	s1 := startFakeStun(0, 40001)
	s2 := startFakeStun(0, 40001)
	s3 := startFakeStun(40*time.Millisecond, 40001) // 故意在 softDeadline 左右返回，触发并发写 perServer
	hub, err := NewUdpHub("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	ass := DiscoverNatFamily(context.Background(), hub, []string{s1, s2, s3}, 500*time.Millisecond, 4)
	if ass.Type != "NAT3" {
		t.Fatalf("期望 NAT3，实际 %+v", ass)
	}
}

// ---- H-34: UdpHub 中继未知 Src 触发 onIncoming（不遗留孤儿队列），RelayMgmt 不触发 ----

func TestAuditH34UdpHubRelayInvokesOnIncoming(t *testing.T) {
	h := newRxTestHub()
	relay := udpAddr(40050)
	peerX, self := nid(0x55), nid(0x01)
	h.AddRelayAddr(relay)

	var incoming []NodeID
	h.setIncomingHandler(func(id NodeID, addr *net.UDPAddr) {
		incoming = append(incoming, id)
	})
	h.onControl = func(*net.UDPAddr, []byte) {}

	// RelayMgmt 来自中继地址：只进 onControl，不建孤儿对端链路也不调 onIncoming
	h.observeDatagram(relay, mustFrame(t, MsgRelayMgmt, nid(0x99), self))
	if len(incoming) != 0 {
		t.Fatalf("RelayMgmt 不应触发 onIncoming: %v", incoming)
	}
	if h.byNode[nid(0x99)] != nil {
		t.Fatal("RelayMgmt 不应在 byNode 创建对端中继腿")
	}

	// 普通中继数据帧来自未知 peerX：建中继腿且触发 onIncoming
	h.observeDatagram(relay, mustFrame(t, MsgHandshake, peerX, self))
	if len(incoming) != 1 || incoming[0] != peerX {
		t.Fatalf("未知中继对端首帧应触发 onIncoming(peerX)，实际 %v", incoming)
	}
	// 第二帧不再重复触发 onIncoming
	h.observeDatagram(relay, mustFrame(t, MsgData, peerX, self))
	if len(incoming) != 1 {
		t.Fatalf("同一中继对端第二帧不应重复触发 onIncoming，实际 %d 次", len(incoming))
	}
}

// ---- M-21: WsConn.RecvFrame 与 TcpLink.Send 响应 ctx 取消 ----

func TestAuditM21WsRecvAndTcpSendRespectCtx(t *testing.T) {
	// 1. WsConn.RecvFrame 响应 ctx 取消
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srvDone := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		<-srvDone
	}))
	defer func() {
		close(srvDone)
		srv.Close()
	}()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	rawConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	ws := &WsConn{conn: rawConn}
	defer ws.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	_, err = ws.RecvFrame(ctx)
	if err == nil {
		t.Fatal("阻塞读在 ctx 超时后应返回错误")
	}
	if d := time.Since(t0); d > time.Second {
		t.Fatalf("WsConn.RecvFrame 未及时响应 ctx 取消，耗时 %s", d)
	}

	// 2. TcpLink.Send 在对端不读阻塞时响应 ctx 取消并关闭死链
	c1, c2 := net.Pipe()
	defer c2.Close()
	tl, err := NewTCPLink(c1)
	if err != nil {
		t.Fatal(err)
	}
	defer tl.Close()
	sendCtx, sendCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer sendCancel()
	t1 := time.Now()
	if err := tl.Send(sendCtx, []byte("blocked-write")); err == nil {
		t.Fatal("阻塞写超时应返回错误")
	}
	if d := time.Since(t1); d > time.Second {
		t.Fatalf("TcpLink.Send 未响应 ctx 取消，耗时 %s", d)
	}
}

// ---- M-23: RouteTable.NextHops 严格水平分割 ----

func TestAuditM23SplitHorizonNoBackup(t *testing.T) {
	a, b, c := NodeID{1}, NodeID{2}, NodeID{3}
	rt := &RouteTable{
		Self: a,
		Routes: map[NodeID]RouteDecision{
			c: {Primary: b, HasBackup: false},
		},
	}
	if hops := rt.NextHops(c, b); len(hops) != 0 {
		t.Fatalf("无备跳且主跳 == from 时必须返回空（水平分割），实际 %v", hops)
	}
	if hops := rt.NextHops(c, NodeID{9}); len(hops) != 1 || hops[0] != b {
		t.Fatalf("from != Primary 时应返回 [b]，实际 %v", hops)
	}
}

// ---- M-25: Encrypt 计数器上限 + StartRekey 排空窗口 + KeyMaterial 重传 + 回调不持锁 ----

func TestAuditM25SessionCeilingRekeyKeyMatRetryAndCallbackNoDeadlock(t *testing.T) {
	// 1. Encrypt 硬上限（RekeyCounterThreshold）
	initSess, _ := testSessionPair(t)
	initSess.sendMu.Lock()
	initSess.sendCounter = RekeyCounterThreshold
	initSess.sendMu.Unlock()
	if _, _, err := initSess.Encrypt([]byte("hi"), nil); err == nil {
		t.Fatal("达到 RekeyCounterThreshold 后 Encrypt 必须拒绝加密")
	}

	// 2. StartRekey 保留旧会话在 DecryptSessions，且 onEstablished 内可重入调用 fsm.Session 不死锁
	netID := DeriveNetworkID("audit-m25")
	psk := DerivePSK("audit-m25", "psk")
	aID, bID := NodeID{1}, NodeID{2}
	aKey, bKey := auditKeypair(t), auditKeypair(t)

	var aFSM, bFSM *HandshakeFSM
	var callbackDone atomic.Bool
	aFSM = newAuditFSM(aID, netID, psk, aKey, func(_ NodeID, f []byte) error {
		_, err := bFSM.OnFrame(f)
		return err
	})
	bFSM = newAuditFSM(bID, netID, psk, bKey, func(_ NodeID, f []byte) error {
		_, err := aFSM.OnFrame(f)
		return err
	})
	aFSM.SetOnEstablished(func(peer NodeID, _ *Session) {
		// 若回调期间仍持有 f.mu，此处会直接死锁！
		if _, ok := aFSM.Session(peer); ok {
			callbackDone.Store(true)
		}
	})
	if err := aFSM.StartOutbound(bID, bKey.Public); err != nil {
		t.Fatal(err)
	}
	if !callbackDone.Load() {
		t.Fatal("onEstablished 未执行或无法查询 Session")
	}
	oldSess, _ := aFSM.Session(bID)
	// 新鲜会话尚未到期时 StartRekey 应为安全空操作
	if err := aFSM.StartRekey(bID, bKey.Public); err != nil {
		t.Fatalf("未到期 StartRekey 不应报错: %v", err)
	}
	if cur, _ := aFSM.Session(bID); cur != oldSess {
		t.Fatal("未到期会话不应提前重握手")
	}
	// 超过 RekeyAgeSec 后 NeedsRekey()==true，StartRekey 应切换到新会话并保留旧会话排空
	oldSess.establishedAt = time.Now().Add(-(RekeyAgeSec + 5) * time.Second)
	if !oldSess.NeedsRekey() {
		t.Fatal("超龄会话 NeedsRekey() 应为 true")
	}
	if err := aFSM.StartRekey(bID, bKey.Public); err != nil {
		t.Fatalf("StartRekey 失败: %v", err)
	}
	newSess, _ := aFSM.Session(bID)
	if newSess == oldSess {
		t.Fatal("StartRekey 后应切换到新会话")
	}
	dec := aFSM.DecryptSessions(bID)
	if len(dec) < 2 {
		t.Fatalf("重握手后 DecryptSessions 应保留排空旧会话，实际 %d 个", len(dec))
	}

	// 3. KeyMaterial 丢失时由 RetryPending 重传，确认后停止
	var dropKM atomic.Bool
	dropKM.Store(true)
	var kmSent atomic.Int32
	now := time.Unix(1_700_000_000, 0)
	var a2, b2 *HandshakeFSM
	a2 = newAuditFSM(aID, netID, psk, aKey, func(_ NodeID, f []byte) error {
		parsed, _ := Decode(f)
		if msg, ok := decodeHandshakeMsg(parsed.Payload); ok && msg.Kind == hsKindKeyMaterial {
			kmSent.Add(1)
			if dropKM.Load() {
				return nil // 模拟首包 KeyMaterial 丢包
			}
		}
		_, err := b2.OnFrame(f)
		return err
	})
	a2.SetClock(func() time.Time { return now })
	b2 = newAuditFSM(bID, netID, psk, bKey, func(_ NodeID, f []byte) error {
		_, err := a2.OnFrame(f)
		return err
	})
	if err := a2.StartOutbound(bID, bKey.Public); err != nil {
		t.Fatal(err)
	}
	if b2.HasSession(aID) {
		t.Fatal("首包 KeyMaterial 已丢弃，响应方此时不应有会话")
	}
	// 推进时钟触发 RetryPending 重传 KeyMaterial
	now = now.Add(5 * time.Second)
	dropKM.Store(false)
	if n := a2.RetryPending(now, time.Second); n != 1 {
		t.Fatalf("RetryPending 应重传 1 次 KeyMaterial，实际 %d", n)
	}
	if !b2.HasSession(aID) {
		t.Fatal("重传 KeyMaterial 后响应方应成功建立会话")
	}
	a2.ConfirmKeyMaterial(bID)
	a2.mu.Lock()
	if km := a2.keyMat[bID]; km != nil {
		t.Fatal("ConfirmKeyMaterial 后应清除重传缓存")
	}
	a2.mu.Unlock()
}

// ---- M-26: 邀请链接负 Exp 拒绝 + ttlSeconds=0 清空旧 Exp ----

func TestAuditM26InviteNegativeExpAndClearOnPermanent(t *testing.T) {
	// 1. 负 Exp 必须拒绝
	bad := InvitePayload{V: 1, Network: "net", PSK: "secret", Exp: -100}
	raw, _ := json.Marshal(bad)
	badURI := InviteURIPrefix + base64.RawURLEncoding.EncodeToString(raw)
	if _, err := ParseInvite(badURI); err == nil {
		t.Fatal("p.Exp < 0 的邀请链接必须被拒绝")
	}

	// 2. ttlSeconds=0 必须清零载荷里残留的旧 Exp
	reused := InvitePayload{Network: "net", PSK: "secret", Exp: time.Now().Unix() - 50}
	permURI, err := BuildInvite(reused, 0)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseInvite(permURI)
	if err != nil {
		t.Fatalf("ttlSeconds=0 生成的永久链接应有效，实际 %v", err)
	}
	if parsed.Exp != 0 {
		t.Fatalf("ttlSeconds=0 应清空旧 Exp，实际 %d", parsed.Exp)
	}
}

// ---- M-27: InviteStore 跨网络 Online、离线不刷 LastSeenMS、字段持久化、大写 NodeID ----

func TestAuditM27InviteStoreFixes(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_700_000_000, 0)
	store, err := NewInviteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	store.now = func() time.Time { return now }

	_, _, err = store.Create(InvitePayload{Network: "netA", PSK: "s", NodeID: "0100000000000001"}, 3600, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = store.Create(InvitePayload{Network: "netB", PSK: "s", NodeID: "0100000000000001"}, 3600, nil)
	if err != nil {
		t.Fatal(err)
	}

	guestA := Peer{NodeID: "0a0b0c0d0e0f0001", Name: "设备A", VirtualIP: "10.97.0.2", Online: true}
	guestB := Peer{NodeID: "0a0b0c0d0e0f0002", Name: "设备B", VirtualIP: "10.98.0.2", Online: true}
	store.Attribute("netA", []Peer{guestA})
	store.Attribute("netB", []Peer{guestB})

	// 1. 刷新 netA 不应清空 netB 的 Online
	store.Attribute("netA", []Peer{guestA})
	if listB := store.List("netB"); len(listB) != 1 || len(listB[0].Guests) != 1 || !listB[0].Guests[0].Online {
		t.Fatalf("Attribute(netA) 误清空了 netB 的 Online: %+v", listB)
	}

	// 2. 离线不应刷新 LastSeenMS，同时 Name/VirtualIP 更新必须持久化到磁盘
	firstSeen := store.List("netA")[0].Guests[0].LastSeenMS
	now = now.Add(10 * time.Minute)
	updatedOffline := Peer{NodeID: "0A0B0C0D0E0F0001", Name: "设备A-改名", VirtualIP: "10.97.0.9", Online: false}
	store.Attribute("netA", []Peer{updatedOffline})
	gotA := store.List("netA")[0].Guests[0]
	if gotA.LastSeenMS != firstSeen {
		t.Fatalf("离线对端不应刷新 LastSeenMS: got=%d want=%d", gotA.LastSeenMS, firstSeen)
	}

	// 重开 store 验证改名/VirtualIP/Online=false 已持久化
	reopened, err := NewInviteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	persisted := reopened.List("netA")[0].Guests[0]
	if persisted.Name != "设备A-改名" || persisted.VirtualIP != "10.97.0.9" || persisted.Online {
		t.Fatalf("更新字段未持久化: %+v", persisted)
	}

	// 3. 大写 NodeID 拉黑/解封一致性
	if err := reopened.SetBlocked("0A0B0C0D0E0F0001", "netA", true); err != nil {
		t.Fatal(err)
	}
	if !reopened.List("netA")[0].Guests[0].Blocked {
		t.Fatal("大写 NodeID 拉黑未能标记小写 guest")
	}
	if err := reopened.SetBlocked("0a0b0c0d0e0f0001", "netA", false); err != nil {
		t.Fatal(err)
	}
	if len(reopened.BlockedIDs("netA")) != 0 || reopened.List("netA")[0].Guests[0].Blocked {
		t.Fatal("大小写混合解封失败")
	}
}

// ---- M-28: PubKey.UnmarshalMsgpack / NodeID.UnmarshalJSON / NodeID.UnmarshalMsgpack 范围校验 ----

func TestAuditM28CodecRejectsOutOfRangeBytes(t *testing.T) {
	// NodeID JSON 数组越界（>255 / <0）
	for _, raw := range []string{`[256,0,0,0,0,0,0,0]`, `[-1,0,0,0,0,0,0,0]`} {
		var id NodeID
		if err := json.Unmarshal([]byte(raw), &id); err == nil {
			t.Fatalf("NodeID.UnmarshalJSON 应拒绝越界值 %s", raw)
		}
	}
	// NodeID MsgPack 数组越界
	for _, ints := range [][]int{{256, 0, 0, 0, 0, 0, 0, 0}, {-1, 0, 0, 0, 0, 0, 0, 0}} {
		b, err := msgpack.Marshal(ints)
		if err != nil {
			t.Fatal(err)
		}
		var id NodeID
		if err := msgpack.Unmarshal(b, &id); err == nil {
			t.Fatalf("NodeID.UnmarshalMsgpack 应拒绝越界值 %v", ints)
		}
	}
	// PubKey MsgPack 数组越界
	for _, badVal := range []int{256, -5} {
		ints := make([]int, 32)
		ints[0] = badVal
		b, err := msgpack.Marshal(ints)
		if err != nil {
			t.Fatal(err)
		}
		var pk PubKey
		if err := msgpack.Unmarshal(b, &pk); err == nil {
			t.Fatalf("PubKey.UnmarshalMsgpack 应拒绝越界值 %d", badVal)
		}
	}
}

// ---- Low: LossWindow 增量 pong + Identity 原子写入 ----

func TestAuditLowDegradeDeltaPongAndAtomicIdentity(t *testing.T) {
	// 1. LossWindow.RecordIfSent 按增量判应答：pongTotal 停在 1 不应把后续所有丢包判成 0% 丢包
	w := NewLossWindow()
	w.RecordIfSent(1, 1) // 收到
	for s := uint64(2); s <= 10; s++ {
		w.RecordIfSent(s, 1) // pongTotal 未增长 -> 全部丢包
	}
	if loss := w.LossRate(); loss < 0.85 {
		t.Fatalf("后续 9 次无新 pong 应报告 ~90%% 丢包，实际 %.2f", loss)
	}

	// 2. LoadOrCreateIdentity 原子写入，不遗留临时文件
	dir := t.TempDir()
	ident, err := LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("原子写入遗留临时文件: %s", e.Name())
		}
	}
	ident2, err := LoadOrCreateIdentity(dir)
	if err != nil || ident2.NodeID != ident.NodeID {
		t.Fatalf("重载身份不一致: err=%v id1=%v id2=%v", err, ident.NodeID, ident2.NodeID)
	}
	_ = filepath.Join(dir, "identity.key")
	_ = io.EOF
}
