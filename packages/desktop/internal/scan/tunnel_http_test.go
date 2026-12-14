package scan

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"testing"
)

// 判定优先级对照 CLI website-compatibility：挑战头 → 403 → 429 → 非 2xx →
// 压缩/超限 → 挑战正文 → 正文标记 → ok。
func TestClassifyTunnelResponsePriorities(t *testing.T) {
	mk := func(status int, headers map[string]string, body string) TunnelWebsiteResult {
		h := http.Header{}
		for k, v := range headers {
			h.Set(k, v)
		}
		return classifyTunnelResponse(status, h, []byte(body), "")
	}
	if got := mk(200, map[string]string{"Cf-Mitigated": "challenge"}, ""); got.Status != "challenge" || !got.ChallengeHeader {
		t.Fatalf("挑战头应优先: %+v", got)
	}
	if got := mk(403, nil, ""); got.Status != "forbidden" {
		t.Fatalf("403 应为 forbidden: %+v", got)
	}
	if got := mk(429, nil, ""); got.Status != "rate_limited" {
		t.Fatalf("429 应为 rate_limited: %+v", got)
	}
	if got := mk(302, nil, ""); got.Status != "http_error" {
		t.Fatalf("重定向不跟随应为 http_error: %+v", got)
	}
	if got := mk(200, map[string]string{"Content-Encoding": "gzip"}, "x"); got.Status != "invalid_response" {
		t.Fatalf("压缩内容应为 invalid_response: %+v", got)
	}
	if got := mk(200, map[string]string{"Content-Type": "text/html"}, `<script src="/cdn-cgi/challenge-platform/x.js">`); got.Status != "challenge" {
		t.Fatalf("挑战正文应为 challenge: %+v", got)
	}
	if got := mk(200, map[string]string{"Content-Type": "text/plain"}, "hello"); got.Status != "ok" {
		t.Fatalf("普通 2xx 应为 ok: %+v", got)
	}
	// 正文标记不匹配 → invalid_response 且 expectedContentOk=false。
	h := http.Header{}
	got := classifyTunnelResponse(200, h, []byte("something else"), "ready")
	if got.Status != "invalid_response" || got.ExpectedContentOK == nil || *got.ExpectedContentOK {
		t.Fatalf("正文标记不匹配应为 invalid_response: %+v", got)
	}
}

func TestValidateTunnelTargetRejectsLocal(t *testing.T) {
	for _, bad := range []TunnelWebsiteTarget{
		{Host: "127.0.0.1", Port: 80, Path: "/"},
		{Host: "192.168.1.1", Port: 80, Path: "/"},
		{Host: "localhost", Port: 80, Path: "/"},
		{Host: "example.com", Port: 443, Path: "no-slash"},
		{Host: "example.com", Port: 0, Path: "/"},
	} {
		if err := validateTunnelTarget(bad); err == nil {
			t.Fatalf("应拒绝: %+v", bad)
		}
	}
	if err := validateTunnelTarget(TunnelWebsiteTarget{Host: "example.com", Port: 443, Path: "/"}); err != nil {
		t.Fatalf("公网域名应放行: %v", err)
	}
}

func makeRawServerFrame(fin bool, opcode byte, payload []byte) []byte {
	first := opcode & 0x0f
	if fin {
		first |= 0x80
	}
	var out []byte
	switch {
	case len(payload) < 126:
		out = []byte{first, byte(len(payload))}
	case len(payload) <= 65535:
		out = make([]byte, 4)
		out[0], out[1] = first, 126
		binary.BigEndian.PutUint16(out[2:4], uint16(len(payload)))
	default:
		out = make([]byte, 10)
		out[0], out[1] = first, 127
		binary.BigEndian.PutUint64(out[2:10], uint64(len(payload)))
	}
	return append(out, payload...)
}

// H-37：覆盖 >4096B 大帧跨 TCP 分片、continuation 帧（opcode 0）、中间插 ping 帧、
// 1B+1B 拆分的 VLESS 首帧头以及与 close 同包的尾载荷交付。
func TestTunnelConnBuffersLargeFragmentedAndVlessSplitFrames(t *testing.T) {
	clientRaw, serverRaw := net.Pipe()
	defer func() {
		_ = clientRaw.Close()
		_ = serverRaw.Close()
	}()

	largeBody := bytes.Repeat([]byte("CERT-CHAIN-BLOCK-"), 512) // ~8.7 KiB (> 4096B)
	tailBody := []byte("CONTINUATION-TAIL")
	want := append(append([]byte(nil), largeBody...), tailBody...)

	// 模拟 101 之后 rest 中已经带着首个 1 字节 VLESS 头半帧的片段
	vlessByte1 := makeRawServerFrame(false, 0x02, []byte{0x00})
	vlessByte2 := makeRawServerFrame(false, 0x00, []byte{0x00})
	bigChunk := makeRawServerFrame(false, 0x00, largeBody)
	pingFrame := makeRawServerFrame(true, 0x09, []byte("hi"))
	contTail := makeRawServerFrame(true, 0x00, tailBody)
	closeFrame := makeRawServerFrame(true, 0x08, []byte{0x03, 0xe8})

	stream := append([]byte{}, vlessByte1...)
	stream = append(stream, vlessByte2...)
	stream = append(stream, bigChunk...)
	stream = append(stream, pingFrame...)
	stream = append(stream, contTail...)
	stream = append(stream, closeFrame...)

	// 前 2 字节放进 rawBuf 模拟 openTunnel rest 半帧
	tc := &tunnelConn{raw: clientRaw, rawBuf: append([]byte(nil), stream[:2]...), stripVless: true}

	pongReceived := make(chan bool, 1)
	go func() {
		// 并发读走客户端回的 pong 帧，避免 net.Pipe 阻塞
		buf := make([]byte, 64)
		n, err := serverRaw.Read(buf)
		pongReceived <- (err == nil && n > 0 && buf[0]&0x0f == 0x0A)
	}()
	go func() {
		// 按 257B 小分片写入，把 >8KiB 大帧切碎成几十段 TCP 分片
		rem := stream[2:]
		for len(rem) > 0 {
			step := 257
			if step > len(rem) {
				step = len(rem)
			}
			if _, err := serverRaw.Write(rem[:step]); err != nil {
				return
			}
			rem = rem[step:]
		}
	}()

	got, err := io.ReadAll(tc)
	if err != nil {
		t.Fatalf("tunnelConn.Read 应完整读取大帧与续帧，实际错误: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("读取载荷不匹配：got %d bytes, want %d bytes", len(got), len(want))
	}
	if !<-pongReceived {
		t.Error("收到 ping 帧时应回写 pong 帧")
	}
}
