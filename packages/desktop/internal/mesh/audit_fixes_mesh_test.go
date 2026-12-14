//go:build mesh

package mesh

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---- C-9: 生日打洞获胜 socket 被从 pool 摘除后仍保持存活 ----

func TestAuditC9BirthdayPunchKeepsWinnerAlive(t *testing.T) {
	selfID := lifecycleTestIdentity(t, 61)
	peerID := lifecycleTestIdentity(t, 62)

	// 模拟对端 UDP socket：收到任意打洞 Probe 后立即回 Reply
	peerSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peerSock.Close()

	// 再起一个本地接收端测试获胜 socket 仍可收发
	replySent := make(chan *net.UDPAddr, 1)
	go func() {
		buf := make([]byte, MaxFrame)
		for {
			n, from, err := peerSock.ReadFromUDP(buf)
			if err != nil {
				return
			}
			f, err := Decode(buf[:n])
			if err != nil || f.Type != MsgHolePunch {
				continue
			}
			msg, err := DecodePunchMessage(f.Payload)
			if err != nil || msg.PunchProbe == nil {
				continue
			}
			ack := &PunchMessage{PunchAck: &PunchAck{
				From:  peerID.NodeID,
				Nonce: msg.PunchProbe.Nonce,
			}}
			pl, _ := EncodePunchMessage(ack)
			raw, _ := (&Frame{
				Version: WireVersionV2, Type: MsgHolePunch, TTL: DefaultTTL,
				Src: peerID.NodeID, Dst: selfID.NodeID, Payload: pl,
			}).Encode()
			_, _ = peerSock.WriteToUDP(raw, from)
			select {
			case replySent <- from:
			default:
			}
			return
		}
	}()

	cfg := lifecycleTestConfig(selfID, "10.97.6.1")
	cfg.RelayDomain = ""
	cfg.Peers = []PeerConfig{{
		NodeID:    peerID.NodeID,
		Addr:      "127.0.0.1:9",
		StaticPub: peerID.TunnelPub,
		VirtualIP: "10.97.6.2",
	}}
	lc := &meshLifecycle{cfg: cfg, tunOverride: newLifecycleTestTun()}
	if err := lc.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer stopLifecycleWithin(t, lc)

	// 故意让初始链路为中继态，以便 adoptPunchedLink 接管
	lc.mu.Lock()
	lc.links[peerID.NodeID] = &fakeRelayLink{relayed: true}
	runCtx := lc.runCtx
	lc.mu.Unlock()

	const nonce uint64 = 999
	probePL, _ := EncodePunchMessage(&PunchMessage{PunchProbe: &PunchProbe{From: selfID.NodeID, Nonce: nonce}})
	probeFrame, _ := (&Frame{
		Version: WireVersionV2, Type: MsgHolePunch, TTL: DefaultTTL,
		Src: selfID.NodeID, Dst: peerID.NodeID, Payload: probePL,
	}).Encode()

	pool, err := bindPoolV4(4)
	if err != nil {
		t.Fatal(err)
	}
	hits := make(chan PunchedSocket, poolHitsBuffer)
	pool.Run(runCtx, func(_ *net.UDPAddr, payload []byte) bool {
		return punchFrameMatchesNonce(payload, nonce)
	}, hits)

	target := peerSock.LocalAddr().(*net.UDPAddr)
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		lc.birthdayProbeLoop(runCtx, pool, []*net.UDPAddr{target}, probeFrame, hits)
	}()
	select {
	case <-loopDone:
	case <-time.After(3 * time.Second):
		t.Fatal("birthdayProbeLoop 未及时结束")
	}

	adopted, ok := lc.linkForPeer(peerID.NodeID).(*punchedLink)
	if !ok || adopted == nil {
		t.Fatalf("生日打洞未接管获胜 punchedLink，当前 %T", lc.linkForPeer(peerID.NodeID))
	}
	// birthdayProbeLoop 已退出且 defer pool.CloseExcept(winner) 已执行：winner 仍必须可写！
	pingFrame, _ := (&Frame{
		Version: WireVersionV2, Type: MsgPing, TTL: 1,
		Src: selfID.NodeID, Dst: peerID.NodeID, Payload: []byte("still-alive"),
	}).Encode()
	if err := adopted.Send(context.Background(), pingFrame); err != nil {
		t.Fatalf("获胜 socket 在 pool 关闭后不可写（被 defer Close 误关）: %v", err)
	}
}

// ---- C-12: 死 TcpLink 被 recvFromPeer 摘除并允许立即重连 ----

func TestAuditC12DeadTcpLinkDetachedAndReconnects(t *testing.T) {
	listenerID, dialerID := lifecycleTestIdentity(t, 63), lifecycleTestIdentity(t, 64)
	if !lessNodeID(dialerID.NodeID, listenerID.NodeID) {
		listenerID, dialerID = dialerID, listenerID
	}

	lCfg := lifecycleTestConfig(listenerID, "10.99.6.1")
	lCfg.TCPListen = "127.0.0.1:0"
	lCfg.RelayDomain = ""
	listener := &meshLifecycle{cfg: lCfg, tunOverride: newLifecycleTestTun()}
	if err := listener.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer stopLifecycleWithin(t, listener)

	listener.mu.Lock()
	port := listener.tcpListen.tcpListenPort()
	listener.mu.Unlock()

	dCfg := lifecycleTestConfig(dialerID, "10.99.6.2")
	dCfg.RelayDomain = ""
	dCfg.Peers = []PeerConfig{{
		NodeID: listenerID.NodeID, Addr: net.JoinHostPort("127.0.0.1", itoa(port)),
		StaticPub: listenerID.TunnelPub, VirtualIP: lCfg.VirtualIP, TCP: true,
	}}
	dialer := &meshLifecycle{cfg: dCfg, tunOverride: newLifecycleTestTun()}
	if err := dialer.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer stopLifecycleWithin(t, dialer)

	waitForMeshPeerTransports(t, listener, dialer, "tcp")

	// 强行掐断 listener 侧底层 TCP 连接（模拟 FIN/RST）
	oldLink := listener.linkForPeer(dialerID.NodeID).(*TcpLink)
	_ = oldLink.conn.Close()

	// 两端应自动清理旧链并由 dialer 重连出一条新 TcpLink
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		cur := listener.linkForPeer(dialerID.NodeID)
		if curTCP, ok := cur.(*TcpLink); ok && curTCP != oldLink {
			return // 重连成功！
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("TcpLink 断连后未能清理死链并重新建链")
}

// ---- H-28: 对称 NAT 观测到 >=2 个端口步长时应实际产出预测目标 ----

func TestAuditH28SymmetricPortStepPredictionRuns(t *testing.T) {
	cands := []Candidate{
		{Addr: NewV4Addr([4]byte{198, 51, 100, 20}, 40000), Kind: CandidateServerReflexive},
		{Addr: NewV4Addr([4]byte{198, 51, 100, 20}, 40002), Kind: CandidateServerReflexive},
	}
	// shouldSprayHardSym 在两端口时返回 false（保持原契约），但 predictedPortTargets 仍必须产出预测端口！
	if shouldSprayHardSym(true, cands) {
		t.Fatal("两端口反射候选不应触发盲喷 shouldSprayHardSym")
	}
	predicted := predictedPortTargets(cands)
	if len(predicted) == 0 {
		t.Fatal("观测到步长 +2 时 predictedPortTargets 不应为空")
	}
	found40004 := false
	for _, a := range predicted {
		if a.Port == 40004 {
			found40004 = true
			break
		}
	}
	if !found40004 {
		t.Fatalf("期望预测端口 40004，实际 %v", predicted)
	}
}

// ---- H-29: TCP:true 对端已有直连或 attach 被拒时不发生 0ms 重连风暴 ----

func TestAuditH29TCPPeerLoopNoReconnectStorm(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var accepts atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			_ = c.Close()
		}
	}()

	lc := &meshLifecycle{links: make(map[NodeID]PeerLink)}
	peerCfg := PeerConfig{NodeID: NodeID{7}, Addr: ln.Addr().String(), TCP: true}

	ctx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
	defer cancel()

	// onLink 始终返回 false（模拟 attach 被拒绝）时应退避，绝不能 0ms 疯狂拨号
	lc.runTCPPeerLoop(ctx, peerCfg, func(NodeID, PeerLink) bool {
		return false
	})
	if n := accepts.Load(); n > 2 {
		t.Fatalf("attach 被拒后发生重连风暴：350ms 内拨号 %d 次", n)
	}

	// 若 m.links 已有非中继直连链路，则一次都不应拨号
	accepts.Store(0)
	lc.mu.Lock()
	lc.links[peerCfg.NodeID] = &fakeRelayLink{relayed: false}
	lc.mu.Unlock()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel2()
	lc.runTCPPeerLoop(ctx2, peerCfg, func(NodeID, PeerLink) bool {
		return true
	})
	if n := accepts.Load(); n != 0 {
		t.Fatalf("已有直连链路时不应重复拨 TCP，实际拨号 %d 次", n)
	}
}

// ---- H-31 & H-32: TCP:true 对端不进入 UDP probes/degrade，且不被 WSS 覆盖 ----

func TestAuditH32TCPPeerNotOverwrittenByWSSDegrade(t *testing.T) {
	idA := lifecycleTestIdentity(t, 65)
	idB := lifecycleTestIdentity(t, 66)
	cfg := lifecycleTestConfig(idA, "10.99.7.1")
	cfg.RelayDomain = ""
	cfg.EnableDegrade = true
	cfg.Peers = []PeerConfig{{
		NodeID: idB.NodeID, Addr: "127.0.0.1:9",
		StaticPub: idB.TunnelPub, VirtualIP: "10.99.7.2", TCP: true,
	}}
	lc := &meshLifecycle{cfg: cfg, tunOverride: newLifecycleTestTun()}
	if err := lc.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer stopLifecycleWithin(t, lc)

	// 1. TCP:true 对端不应注册到 UDP ProbeTracker
	if lc.probes != nil {
		lc.probes.mu.Lock()
		_, hasProbe := lc.probes.peers[idB.NodeID]
		lc.probes.mu.Unlock()
		if hasProbe {
			t.Fatal("TCP:true 对端不应注册到 UDP ProbeTracker")
		}
	}

	// 2. 安装一条 *TcpLink 后，installWssRoomLocked 不应覆盖它
	c1, c2 := net.Pipe()
	defer c2.Close()
	tcpLink, err := NewTCPLink(c1)
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLink.Close()
	lc.mu.Lock()
	lc.links[idB.NodeID] = tcpLink
	room := NewWssRoom(newMemoryWsConn(), idA.NodeID)
	defer room.Close()
	lc.installWssRoomLocked(lc.runCtx, room)
	got := lc.links[idB.NodeID]
	lc.mu.Unlock()
	if got != tcpLink {
		t.Fatalf("installWssRoomLocked 覆盖了健康 *TcpLink，当前 %T", got)
	}
}

// ---- H-34: sendToPeer / forwardHops 尊重 Dijkstra 质量路由而非短接直连，主跳失败回退直连 ----

type failingSendLink struct {
	fakeRelayLink
	err error
}

func (l *failingSendLink) Send(ctx context.Context, frame []byte) error {
	if l.err != nil {
		return l.err
	}
	return l.fakeRelayLink.Send(ctx, frame)
}

func TestAuditH34DijkstraPreferredOverDirectLink(t *testing.T) {
	idSelf := lifecycleTestIdentity(t, 71)
	idRelay := lifecycleTestIdentity(t, 72)
	idDst := lifecycleTestIdentity(t, 73)

	gSelf, err := NewGossip(idSelf, "10.99.10.1")
	if err != nil {
		t.Fatal(err)
	}
	gRelay, err := NewGossip(idRelay, "10.99.10.2")
	if err != nil {
		t.Fatal(err)
	}
	gDst, err := NewGossip(idDst, "10.99.10.3")
	if err != nil {
		t.Fatal(err)
	}
	// 直连 dst 劣质（300ms + 50% 丢包），经 relay 两跳极优（5ms + 5ms，0% 丢包）
	if _, err := gSelf.SetNeighbors([]NeighborEntry{
		{NodeID: idDst.NodeID, RTTMS: 300, LossRate: 0.50},
		{NodeID: idRelay.NodeID, RTTMS: 5, LossRate: 0},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := gRelay.SetNeighbors([]NeighborEntry{
		{NodeID: idDst.NodeID, RTTMS: 5, LossRate: 0},
		{NodeID: idSelf.NodeID, RTTMS: 5, LossRate: 0},
	}); err != nil {
		t.Fatal(err)
	}
	snapRelay, _ := gRelay.SnapshotBytes(MaxPayload)
	snapDst, _ := gDst.SnapshotBytes(MaxPayload)
	if _, err := gSelf.OnGossip(snapRelay); err != nil {
		t.Fatal(err)
	}
	if _, err := gSelf.OnGossip(snapDst); err != nil {
		t.Fatal(err)
	}

	directLink := &fakeRelayLink{}
	relayLink := &failingSendLink{}
	lc := &meshLifecycle{
		cfg:    Config{NodeID: idSelf.NodeID},
		gossip: gSelf,
		links:  map[NodeID]PeerLink{idDst.NodeID: directLink, idRelay.NodeID: relayLink},
	}

	raw, _ := (&Frame{
		Version: WireVersionV2, Type: MsgData, TTL: 8,
		Src: idSelf.NodeID, Dst: idDst.NodeID, Payload: []byte("via-dijkstra"),
	}).Encode()
	if _, err := lc.sendToPeer(context.Background(), idDst.NodeID, raw); err != nil {
		t.Fatal(err)
	}
	if len(relayLink.sent) != 1 || len(directLink.sent) != 0 {
		t.Fatalf("应走 Dijkstra 主下一跳 relay，实际 relay=%d direct=%d", len(relayLink.sent), len(directLink.sent))
	}

	// 主跳发送失败时自动回退到直连链路兜底
	relayLink.err = ErrLinkClosed
	if _, err := lc.sendToPeer(context.Background(), idDst.NodeID, raw); err != nil {
		t.Fatalf("主跳失败后应回退直连，实际报错: %v", err)
	}
	if len(directLink.sent) != 1 {
		t.Fatalf("回退后直连链路应发出 1 帧，实际 %d", len(directLink.sent))
	}
}

// ---- M-21: Stop() 关闭所有活跃 m.links ----

type closeTrackingLink struct {
	fakeRelayLink
	closed atomic.Bool
}

func (l *closeTrackingLink) Close() error {
	l.closed.Store(true)
	return nil
}

func TestAuditM21StopClosesActiveLinks(t *testing.T) {
	idA := lifecycleTestIdentity(t, 67)
	cfg := lifecycleTestConfig(idA, "10.99.8.1")
	cfg.RelayDomain = ""
	lc := &meshLifecycle{cfg: cfg, tunOverride: newLifecycleTestTun()}
	if err := lc.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	tracked := &closeTrackingLink{}
	lc.mu.Lock()
	lc.links[NodeID{0x77}] = tracked
	lc.mu.Unlock()

	stopLifecycleWithin(t, lc)
	if !tracked.closed.Load() {
		t.Fatal("Stop() 未关闭活跃的 m.links")
	}
}

// ---- M-22: tcpAcceptLoop 并发 adopt，慢/空闲连接不阻塞正常对端 ----

func TestAuditM22TCPAcceptNoHeadOfLineBlocking(t *testing.T) {
	listenerID, dialerID := lifecycleTestIdentity(t, 68), lifecycleTestIdentity(t, 69)
	if !lessNodeID(dialerID.NodeID, listenerID.NodeID) {
		listenerID, dialerID = dialerID, listenerID
	}

	lCfg := lifecycleTestConfig(listenerID, "10.99.9.1")
	lCfg.TCPListen = "127.0.0.1:0"
	lCfg.RelayDomain = ""
	listener := &meshLifecycle{cfg: lCfg, tunOverride: newLifecycleTestTun()}
	if err := listener.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer stopLifecycleWithin(t, listener)

	listener.mu.Lock()
	port := listener.tcpListen.tcpListenPort()
	listener.mu.Unlock()
	addr := net.JoinHostPort("127.0.0.1", itoa(port))

	// 连入 3 个发不出任何字节的慢/恶意 TCP 客户端，模拟 HoL DoS
	var idleConns []net.Conn
	for i := 0; i < 3; i++ {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		idleConns = append(idleConns, c)
	}
	defer func() {
		for _, c := range idleConns {
			_ = c.Close()
		}
	}()

	// 合法拨号方必须能立即握手建链（远低于 5s tcpFirstFrameTimeout）
	dCfg := lifecycleTestConfig(dialerID, "10.99.9.2")
	dCfg.RelayDomain = ""
	dCfg.Peers = []PeerConfig{{
		NodeID: listenerID.NodeID, Addr: addr,
		StaticPub: listenerID.TunnelPub, VirtualIP: lCfg.VirtualIP, TCP: true,
	}}
	dialer := &meshLifecycle{cfg: dCfg, tunOverride: newLifecycleTestTun()}
	t0 := time.Now()
	if err := dialer.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer stopLifecycleWithin(t, dialer)

	waitForMeshPeerTransports(t, listener, dialer, "tcp")
	if d := time.Since(t0); d > 3*time.Second {
		t.Fatalf("空闲连接阻塞了正常对端握手（HoL），耗时 %s", d)
	}
}

// ---- M-23 & Low: recvFromPeer 仅转发 IsE2ERouted() 帧 + rxDropped/txDropped 计数 ----

type scriptedLink struct {
	baseLink
	mu     sync.Mutex
	frames [][]byte
	closed chan struct{}
	once   sync.Once
}

func newScriptedLink(frames ...[]byte) *scriptedLink {
	return &scriptedLink{frames: frames, closed: make(chan struct{})}
}

func (l *scriptedLink) Send(context.Context, []byte) error      { return nil }
func (l *scriptedLink) SendProbe(context.Context, []byte) error { return nil }
func (l *scriptedLink) Recv(ctx context.Context) ([]byte, error) {
	l.mu.Lock()
	if len(l.frames) > 0 {
		f := l.frames[0]
		l.frames = l.frames[1:]
		l.mu.Unlock()
		return f, nil
	}
	l.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.closed:
		return nil, ErrLinkClosed
	}
}
func (l *scriptedLink) IsRelayed() bool { return false }
func (l *scriptedLink) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func TestAuditM23ForwardChecksIsE2ERoutedAndRxDropCounter(t *testing.T) {
	self, src, dst := NodeID{1}, NodeID{2}, NodeID{3}
	pingForDst, _ := (&Frame{Version: WireVersionV2, Type: MsgPing, TTL: 8, Src: src, Dst: dst, Payload: []byte("hop-only")}).Encode()
	badRaw := []byte{0x00, 0x01, 0x02} // 解码失败 -> rxDropped++

	inLink := newScriptedLink(pingForDst, badRaw)
	dstLink := &fakeRelayLink{}

	lc := &meshLifecycle{
		cfg:   Config{NodeID: self},
		links: map[NodeID]PeerLink{src: inLink, dst: dstLink},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	lc.recvFromPeer(ctx, src, inLink)

	if len(dstLink.sent) != 0 {
		t.Fatalf("逐跳 MsgPing 不应被 E2E 转发，实际转发 %d 帧", len(dstLink.sent))
	}
	if lc.rxDropped.Load() < 2 {
		t.Fatalf("rxDropped 应至少为 2（非法帧 + 丢弃的逐跳帧），实际 %d", lc.rxDropped.Load())
	}
}
