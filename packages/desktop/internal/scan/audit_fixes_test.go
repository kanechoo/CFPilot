package scan

import (
	"bufio"
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

// C-13：RunMeshEntry 在 ctx 取消时必须退出外层尝试循环，不得在未获取令牌时执行 <-sem 导致死锁。
func TestRunMeshEntryCancelDoesNotDeadlock(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	// 接受连接但故意不响应，让占满并发槽位的探针保持在途，其余候选阻塞在 select 等待 sem。
	var connsMu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connsMu.Lock()
			conns = append(conns, c)
			connsMu.Unlock()
		}
	}()
	defer func() {
		connsMu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		connsMu.Unlock()
	}()

	addr := ln.Addr().(*net.TCPAddr)
	cands := make([]string, 8)
	// 用不同端口/写法去重后保证有多个候选都在抢 concurrency=2 的信号量
	for i := range cands {
		cands[i] = ln.Addr().String()
	}
	// 用多个不同的本地端口或 127.0.0.x 避免去重
	cands = []string{
		net.JoinHostPort("127.0.0.1", itoa(addr.Port)),
		net.JoinHostPort("127.0.0.2", itoa(addr.Port)),
		net.JoinHostPort("127.0.0.3", itoa(addr.Port)),
		net.JoinHostPort("127.0.0.4", itoa(addr.Port)),
		net.JoinHostPort("127.0.0.5", itoa(addr.Port)),
		net.JoinHostPort("127.0.0.6", itoa(addr.Port)),
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()

	done := make(chan error, 1)
	go func() {
		_, runErr := RunMeshEntry(ctx, MeshEntryOptions{
			Candidates:  cands,
			RelayDomain: "relay.example.com",
			Room:        "0123456789abcdef",
			Concurrency: 2,
			Attempts:    2,
			TimeoutMs:   5000,
		})
		done <- runErr
	}()

	select {
	case runErr := <-done:
		if runErr == nil {
			t.Fatal("ctx 取消后 RunMeshEntry 应返回取消错误")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RunMeshEntry 在 ctx 取消后死锁（信号量下溢）")
	}
}

// H-35：阶段一 TCP 失败也必须上报 ProbeObserver（即使全部失败），不能让网络档案误判所有 /24 通过率 100%。
func TestRunStage1TCPObservesFailures(t *testing.T) {
	// 找一个立即被拒的本地端口
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	var mu sync.Mutex
	var observed []struct {
		ip, stage string
		ok        bool
	}
	sum, err := Run(context.Background(), Options{
		Host:         "test.example.com",
		Port:         closedPort,
		Candidates:   []string{"127.0.0.1"},
		Retries:      1,
		TCPTimeoutMs: 300,
		SkipSpeed:    true,
		ProbeObserver: func(ip, stage string, ok bool, latencyMs int64) {
			mu.Lock()
			observed = append(observed, struct {
				ip, stage string
				ok        bool
			}{ip, stage, ok})
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("Run 不应返回硬错误：%v", err)
	}
	if sum.Stats["tcpOk"] != 0 {
		t.Fatalf("关闭端口不应 TCP 成功：%+v", sum.Stats)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(observed) != 1 || observed[0].stage != "tcp" || observed[0].ok || observed[0].ip != "127.0.0.1" {
		t.Fatalf("TCP 失败必须上报 ProbeObserver，实际：%v", observed)
	}
}

// H-36：阶段二并发 worker 写 matchedCount 与调度端 shouldStop 并发读必须无数据竞争（go test -race）。
func TestRunStage2MatchedCountRaceFree(t *testing.T) {
	srv := newRawTLSServer(t, func(conn net.Conn) {
		r := bufio.NewReader(conn)
		if !readRequestHead(r) {
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nCf-Ray: abc-LAX\r\n\r\n"))
	})
	defer srv.stop()

	cands := make([]string, 16)
	for i := range cands {
		cands[i] = srv.Addr
	}
	sum, err := Run(context.Background(), Options{
		Host:             "test.example.com",
		Port:             srv.Port,
		Candidates:       cands,
		Countries:        []string{"LAX"},
		SpeedLimit:       2, // earlyExitTarget = 3，触发早退逻辑
		ProbeConcurrency: 8,
		Concurrency:      8,
		TLSConcurrency:   8,
		Retries:          1,
		SkipSpeed:        true,
		Top:              4,
	})
	if err != nil {
		t.Fatalf("Run 应成功：%v", err)
	}
	if len(sum.Entries) == 0 {
		t.Fatal("应命中 LAX 节点")
	}
}

// M-35：LightCheckCandidates 批次超时（workCtx.Err() != nil）时，
// 不得把在途被取消的候选写成 TCPOk=false 或 TLSOk=false（避免拉黑 7 天）。
func TestLightCheckCandidatesTimeoutDoesNotBlacklist(t *testing.T) {
	sourcesTestDir(t)
	port := 443
	inputs := []CandidateInput{
		{IP: "104.16.0.1", Port: &port},
		{IP: "104.16.0.2", Port: &port},
	}

	// 场景 1：TCP 在途被批次超时打断
	out := LightCheckCandidates(context.Background(), inputs, LightCheckOptions{
		TotalTimeoutMS:   40,
		ConnectTimeoutMS: 2000,
		Concurrency:      2,
		TCPProbe: func(ctx context.Context, ip string, port int, timeout time.Duration) bool {
			<-ctx.Done()
			return false
		},
	})
	for _, c := range out {
		if c.LightCheck != nil {
			t.Fatalf("批次超时中断 TCP 时不得写 LightCheck 失败拉黑候选：%s -> %+v", c.IP, c.LightCheck)
		}
	}

	// 场景 2：TCP 成功但 TLS 在途被批次超时打断
	out = LightCheckCandidates(context.Background(), inputs, LightCheckOptions{
		TotalTimeoutMS:   40,
		ConnectTimeoutMS: 2000,
		Concurrency:      2,
		TCPProbe: func(ctx context.Context, ip string, port int, timeout time.Duration) bool {
			return true
		},
		TLSProbe: func(ctx context.Context, ip string, port int, host string, timeout time.Duration) (bool, int64) {
			<-ctx.Done()
			return false, 0
		},
	})
	for _, c := range out {
		if c.LightCheck != nil {
			t.Fatalf("批次超时中断 TLS 时不得写 LightCheck 失败拉黑候选：%s -> %+v", c.IP, c.LightCheck)
		}
	}
}

// Low：TestIP 复测时若 WSPath 为 /__edge_probe（探针端点），不得误跑 VerifyTunnel 造成假阴性。
func TestRetestSkipsVerifyTunnelOnEdgeProbePath(t *testing.T) {
	srv := newRawTLSServer(t, func(conn net.Conn) {
		r := bufio.NewReader(conn)
		if !readRequestHead(r) {
			return
		}
		_, _ = conn.Write([]byte(upgrade101))
		// 若错误地对 /__edge_probe 发了 VLESS 头，这里直接发 close 1000 模拟假阴性
		_, _, ok := readClientFrame(r)
		if ok {
			_, _ = conn.Write(serverFrame(0x08, []byte{0x03, 0xe8}))
		}
	})
	defer srv.stop()

	res := TestIP(context.Background(), TestTarget{IP: srv.Addr, Port: srv.Port}, TestOptions{
		Host:   "test.example.com",
		WSPath: ProbeDefaultPath,
		UUID:   "11111111-2222-3333-4444-555555555555",
	})
	if !res.OK || !res.WSOK {
		t.Fatalf("101 复测应通过：%+v", res)
	}
	if res.TunnelOK != nil {
		t.Fatalf("WSPath=%s 时应跳过 VerifyTunnel（TunnelOK 应为 nil），实际 %v", ProbeDefaultPath, *res.TunnelOK)
	}
}
