package mesh

import (
	"crypto/subtle"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flynn/noise"
)

// 握手 FSM（Phase 3b-2c 阶段 1b，对齐 MobiHop dataplane/session.rs:551-1041）。
//
// 真实流程是**被动触发 + 三帧经链路交换**：
//  1. 发起方（小 NodeId）首个出站包 → start_initiator → 发 msg1（-> e, es, s, ss）
//  2. 响应方收 msg1 → 发 msg2（<- e, ee, se, psk）→ 等 KeyMaterial
//  3. 发起方收 msg2 → 握手完成 → InitiatorKeyMaterial 生成 data_key+session+wire → 发 wire
//  4. 响应方收 wire → ResponderFromKeyMaterial 建立 session
//
// 三帧都经 sendFn（由 router/link 注入）发送，与具体传输（UDP/WSS）解耦。
// Session 按 NodeId 安装，与链路无关（降级只换链路不重建会话）。

// HandshakeState 是握手状态。
type HandshakeState int

const (
	HSIdle            HandshakeState = iota // 无握手
	HSWaitMsg2                              // 发起方：已发 msg1，等 msg2
	HSWaitKeyMaterial                       // 响应方：已发 msg2，等 KeyMaterial
	HSEstablished                           // 会话已建立
)

func (s HandshakeState) String() string {
	switch s {
	case HSIdle:
		return "idle"
	case HSWaitMsg2:
		return "wait-msg2"
	case HSWaitKeyMaterial:
		return "wait-key-material"
	case HSEstablished:
		return "established"
	default:
		return "unknown"
	}
}

const (
	// maxPendingHandshakes 限制进行中握手条目上限，防止未认证或恶意包撑爆 pending 表。
	maxPendingHandshakes = 256
	// pendingHandshakeTTL 是响应方等待 KeyMaterial 的超时上限。
	pendingHandshakeTTL = 30 * time.Second
	// maxTrackedPeers 限制 framing / confirm / keyMat 等 per-peer 映射上限。
	maxTrackedPeers = 1024
	// maxKeyMatRetries 是发起方对丢失 KeyMaterial 的最大重发次数（含首次）。
	maxKeyMatRetries = 3
)

// pending 是进行中的握手（对齐 Pending 枚举，session.rs:556-572）。
type pending struct {
	state    HandshakeState
	hs       *Handshake // flynn/noise 状态机（握手完成后其 CipherState 用于 KeyMaterial）
	started  time.Time
	attempts int
	// lastMsg 是最近一次发出去的握手载荷（不含 32B 头）。
	// ADR-0016 的降级兜底要「用 v1 重发 Init」，重发的必须是与首次**同一份** Noise 字节。
	lastMsg []byte
	// sentAt 是 lastMsg 的发送时刻（重试节流用）。
	sentAt time.Time
	// downgraded 表示已经因「从未收到该对端帧」把版本降到 v1（只降一次）。
	downgraded bool
	// forced 表示通过 StartOutboundForce/StartRekey 强制发起，收到 Reply 时不应被破对称丢弃。
	forced bool
}

// keyMaterialRetry 缓存已发出但尚未收到业务帧确认的 KeyMaterial，供 RetryPending 重传。
type keyMaterialRetry struct {
	wire     []byte
	confirm  [32]byte
	framing  hsFraming
	sentAt   time.Time
	attempts int
}

// peerSession 是已建立的会话（对齐 PeerSession：current + draining，session.rs:551-554）。
type peerSession struct {
	current  *Session
	draining []*Session
}

// HandshakeFSM 管理到多个对端的握手与会话。
type HandshakeFSM struct {
	mu       sync.Mutex
	selfID   NodeID
	network  [32]byte
	psk      [32]byte
	static   noise.DHKey
	pending  map[NodeID]*pending
	sessions map[NodeID]*peerSession

	// peerStaticFn 查询某 NodeID 已知/已签名描述符的 X25519 静态公钥（C-7）。
	// 注入后 onInit 必须核对 hs.PeerStatic() 与之完全一致，未知或不一致一律拒绝。
	peerStaticFn func(NodeID) ([]byte, bool)
	// peerStatics 允许独立调用方按 NodeID 登记预期静态公钥。
	peerStatics map[NodeID][]byte

	// wireVersions 与生命周期共享：控制帧按对端版本编码，学到 v1 后立刻降级。
	wireVersions *PeerWireVersions
	// now 可注入（测试用）；nil 时用 time.Now。
	now func() time.Time

	sendFn        func(dst NodeID, frame []byte) error
	onEstablished func(peer NodeID, sess *Session)

	// framing 记录每个对端的握手载荷封装形态（W4）。默认 MessagePack（与
	// MobiHop 一致），仅在 Noise 认证通过后记录，避免单包未认证垃圾锁定 raw。
	framing      map[NodeID]hsFraming
	framingOrder []NodeID
	// confirm 是「响应方已建会话、等 Reply2 校验」的期望标签（H2-2）。
	confirm      map[NodeID][32]byte
	confirmOrder []NodeID
	// keyMat 缓存发起方待重传的 KeyMaterial（防 UDP 丢包致单边建链）。
	keyMat      map[NodeID]*keyMaterialRetry
	keyMatOrder []NodeID
	// 密钥确认结果（对外暴露给 Status / metrics；不参与握手流程控制）。
	keyConfirmed atomic.Uint64
	keyMismatch  atomic.Uint64
}

// hsFraming 是对端握手载荷的封装形态。
type hsFraming int

const (
	hsFramingMsgpack hsFraming = iota // MessagePack（MobiHop / 新版本 CFPilot）
	hsFramingRaw                      // 裸 Noise 字节（<= 0.60.0-beta.2 的 CFPilot）
)

func NewHandshakeFSM(selfID NodeID, network, psk [32]byte, static noise.DHKey) *HandshakeFSM {
	return &HandshakeFSM{
		selfID:       selfID,
		network:      network,
		psk:          psk,
		static:       static,
		pending:      make(map[NodeID]*pending),
		sessions:     make(map[NodeID]*peerSession),
		peerStatics:  make(map[NodeID][]byte),
		framing:      make(map[NodeID]hsFraming),
		confirm:      make(map[NodeID][32]byte),
		keyMat:       make(map[NodeID]*keyMaterialRetry),
		wireVersions: NewPeerWireVersions(),
	}
}

// SetPeerStaticLookup 注入对端静态公钥查询回调（用于响应方 onInit 校验发起方身份）。
func (f *HandshakeFSM) SetPeerStaticLookup(fn func(NodeID) ([]byte, bool)) {
	f.mu.Lock()
	f.peerStaticFn = fn
	f.mu.Unlock()
}

// SetPeerStatic 登记某对端的预期 X25519 静态公钥（32 字节）。
func (f *HandshakeFSM) SetPeerStatic(peer NodeID, pub []byte) {
	if len(pub) != 32 {
		return
	}
	f.mu.Lock()
	if f.peerStatics == nil {
		f.peerStatics = make(map[NodeID][]byte)
	}
	f.peerStatics[peer] = append([]byte(nil), pub...)
	f.mu.Unlock()
}

// WireVersions 返回共享的对端版本登记表（生命周期用它做学习与编码）。
func (f *HandshakeFSM) WireVersions() *PeerWireVersions { return f.wireVersions }

// SetWireVersions 注入共享登记表（到一个进程只有一份的语义）。
func (f *HandshakeFSM) SetWireVersions(v *PeerWireVersions) {
	if v != nil {
		f.wireVersions = v
	}
}

// SetClock 注入时钟（测试用）。
func (f *HandshakeFSM) SetClock(now func() time.Time) { f.now = now }

func (f *HandshakeFSM) clock() time.Time {
	if f.now != nil {
		return f.now()
	}
	return time.Now()
}

func (f *HandshakeFSM) SetSendFn(fn func(NodeID, []byte) error) {
	f.mu.Lock()
	f.sendFn = fn
	f.mu.Unlock()
}

func (f *HandshakeFSM) SetOnEstablished(fn func(NodeID, *Session)) {
	f.mu.Lock()
	f.onEstablished = fn
	f.mu.Unlock()
}

// IsInitiator 破对称：小 NodeId 保留发起方（session.rs:927）。
func (f *HandshakeFSM) IsInitiator(peer NodeID) bool { return lessNodeID(f.selfID, peer) }

// EncodeHandshakeFrame 封装 0x01 Handshake 帧（不置 ENCRYPTED，control.rs:41-43）。
//
// wireVersion 省略时按默认（v2）；对已知 v1 对端必须传 WireVersionV1 ——
// 否则旧节点在头部版本校验处直接丢帧，握手永远建立不起来。
func EncodeHandshakeFrame(src, dst NodeID, msg []byte, wireVersion ...byte) ([]byte, error) {
	v := WireVersionDefault
	if len(wireVersion) > 0 && wireVersion[0] != 0 {
		v = wireVersion[0]
	}
	return (&Frame{
		Version: v, Type: MsgHandshake, Flags: 0, TTL: DefaultTTL,
		Payload: msg, Src: src, Dst: dst, Counter: 0,
	}).Encode()
}

// StartOutbound 首个出站包触发握手（session.rs:679-703）。
func (f *HandshakeFSM) StartOutbound(peer NodeID, peerStatic []byte) error {
	return f.startOutbound(peer, peerStatic, false, false)
}

// StartOutboundForce 忽略「只有小 NodeId 才发起」的破对称规则，强制发起握手。
//
// 用途：一端重启后会话失效，但**发起方是另一端**且它仍持有旧会话，不会主动重来。
// 此时由需要发数据的一方强制发 Init；对端若已有旧会话，会在 KeyMaterial 到达时
// 用新会话替换（旧会话在新会话装好前保持可用，避免被伪造 Init 直接打掉）。
func (f *HandshakeFSM) StartOutboundForce(peer NodeID, peerStatic []byte) error {
	return f.startOutbound(peer, peerStatic, true, false)
}

// StartRekey 在当前会话满足 NeedsRekey 时发起重握手，旧会话保持可用直到新会话装好。
func (f *HandshakeFSM) StartRekey(peer NodeID, peerStatic []byte) error {
	return f.startOutbound(peer, peerStatic, false, true)
}

func (f *HandshakeFSM) startOutbound(peer NodeID, peerStatic []byte, force, rekey bool) error {
	f.mu.Lock()
	now := f.clock()
	f.prunePendingLocked(now)
	if !rekey {
		if _, ok := f.sessions[peer]; ok {
			f.mu.Unlock()
			return nil
		}
	} else {
		ps := f.sessions[peer]
		if ps == nil || ps.current == nil || !ps.current.NeedsRekey() {
			f.mu.Unlock()
			return nil
		}
		// 发起方优先重握手；若本端非发起方但已超宽限（+30s）或计数触顶，则强制发起。
		if !f.IsInitiator(peer) {
			if ps.current.SendCounter() >= RekeyCounterThreshold || time.Since(ps.current.establishedAt) >= (RekeyAgeSec+30)*time.Second {
				force = true
			} else {
				f.mu.Unlock()
				return nil
			}
		}
	}
	if _, ok := f.pending[peer]; ok {
		f.mu.Unlock()
		return nil
	}
	if !force && !rekey && !f.IsInitiator(peer) {
		f.mu.Unlock()
		return nil // 非发起方：等对端 Init（除非调用方要求强制重建）
	}
	if len(f.pending) >= maxPendingHandshakes {
		f.mu.Unlock()
		return fmt.Errorf("handshake fsm: 进行中握手数已达上限")
	}
	f.mu.Unlock()

	hs, err := NewInitiatorHandshake(f.psk, f.network[:], f.static, noise.DHKey{Public: peerStatic})
	if err != nil {
		return fmt.Errorf("handshake fsm: 构造发起方失败: %w", err)
	}
	msg1, err := hs.WriteMessage(nil)
	if err != nil {
		return fmt.Errorf("handshake fsm: 生成 msg1 失败: %w", err)
	}
	// 仅在 msg1 已构造就绪后再发布 pending，避免 WriteMessage 失败泄漏半状态。
	f.mu.Lock()
	now = f.clock()
	f.prunePendingLocked(now)
	if !rekey {
		if _, ok := f.sessions[peer]; ok {
			f.mu.Unlock()
			return nil
		}
	}
	if _, ok := f.pending[peer]; ok {
		f.mu.Unlock()
		return nil
	}
	if len(f.pending) >= maxPendingHandshakes {
		f.mu.Unlock()
		return fmt.Errorf("handshake fsm: 进行中握手数已达上限")
	}
	f.pending[peer] = &pending{
		state:    HSWaitMsg2,
		hs:       hs,
		started:  now,
		attempts: 1,
		lastMsg:  append([]byte(nil), msg1...),
		sentAt:   now,
		forced:   force || rekey,
	}
	f.mu.Unlock()
	return f.sendFrame(peer, hsMessage{Kind: hsKindInit, Body: msg1})
}

// RetryPending 维护发起方的 Init 与未确认 KeyMaterial：**周期性重发**，
// 并在「从未收到该对端任何帧」时降级到 v1 重发（ADR-0016 / session.rs:1452）。
//
// 返回本次真正重发的条目数（诊断/测试用）。
func (f *HandshakeFSM) RetryPending(now time.Time, after time.Duration) int {
	type resendInit struct {
		peer    NodeID
		msg     []byte
		version byte
	}
	type resendKM struct {
		peer    NodeID
		wire    []byte
		confirm [32]byte
		framing hsFraming
		version byte
	}
	var initTodo []resendInit
	var kmTodo []resendKM

	f.mu.Lock()
	f.prunePendingLocked(now)
	for peer, p := range f.pending {
		if p.state != HSWaitMsg2 || len(p.lastMsg) == 0 {
			continue // 只重发「发起方等 msg2」的 Init
		}
		if now.Sub(p.sentAt) < after {
			continue
		}
		version := f.wireVersions.VersionFor(peer)
		// 从未学到该对端任何帧 ⇒ 首次降级到 v1（v1 节点才解得开）
		if !p.downgraded && !f.wireVersions.Known(peer) {
			p.downgraded = true
			f.wireVersions.ForceVersion(peer, WireVersionV1)
			version = WireVersionV1
		}
		p.sentAt = now
		p.attempts++
		initTodo = append(initTodo, resendInit{peer: peer, msg: append([]byte(nil), p.lastMsg...), version: version})
	}
	for peer, km := range f.keyMat {
		if now.Sub(km.sentAt) < after {
			continue
		}
		km.sentAt = now
		km.attempts++
		version := f.wireVersions.VersionFor(peer)
		kmTodo = append(kmTodo, resendKM{
			peer:    peer,
			wire:    append([]byte(nil), km.wire...),
			confirm: km.confirm,
			framing: km.framing,
			version: version,
		})
		if km.attempts >= maxKeyMatRetries {
			delete(f.keyMat, peer)
		}
	}
	sendFn := f.sendFn
	f.mu.Unlock()

	for _, r := range initTodo {
		payload := f.buildPayload(r.peer, hsMessage{Kind: hsKindInit, Body: r.msg})
		frame, err := EncodeHandshakeFrame(f.selfID, r.peer, payload, r.version)
		if err != nil || sendFn == nil {
			continue
		}
		_ = sendFn(r.peer, frame)
	}
	for _, r := range kmTodo {
		if sendFn == nil {
			continue
		}
		kmPayload := f.buildPayloadWithFraming(r.framing, hsMessage{Kind: hsKindKeyMaterial, Body: r.wire})
		if frame, err := EncodeHandshakeFrame(f.selfID, r.peer, kmPayload, r.version); err == nil {
			_ = sendFn(r.peer, frame)
		}
		if r.framing == hsFramingMsgpack {
			r2Payload := encodeHandshakeMsg(hsMessage{Kind: hsKindReply2, Confirm: r.confirm})
			if frame, err := EncodeHandshakeFrame(f.selfID, r.peer, r2Payload, r.version); err == nil {
				_ = sendFn(r.peer, frame)
			}
		}
	}
	return len(initTodo) + len(kmTodo)
}

// ConfirmKeyMaterial 在收到对端成功解密的数据帧后停止重传该对端的 KeyMaterial。
func (f *HandshakeFSM) ConfirmKeyMaterial(peer NodeID) {
	f.mu.Lock()
	delete(f.keyMat, peer)
	f.mu.Unlock()
}

// OnFrame 处理入站 Handshake 帧。返回 (consumed, error)。
// 注意：不在此处提前写入 framing 或 wireVersion，仅在密码学校验通过后才提交，
// 防止单包未认证垃圾降级帧格式或毒化版本表。
func (f *HandshakeFSM) OnFrame(frame []byte) (bool, error) {
	parsed, err := Decode(frame)
	if err != nil {
		return false, err
	}
	if parsed.Type != MsgHandshake {
		return false, nil
	}

	// 先试 MessagePack（MobiHop / 新版本对端），失败再按裸 Noise 兼容旧版。
	if msg, ok := decodeHandshakeMsg(parsed.Payload); ok {
		return true, f.onHandshakeMsg(parsed.Src, parsed.Version, msg)
	}
	return true, f.onRawHandshake(parsed)
}

// onHandshakeMsg 按载荷里自带的变体名分派（有显式类型，不再靠 pending 状态猜）。
func (f *HandshakeFSM) onHandshakeMsg(src NodeID, version byte, msg hsMessage) error {
	switch msg.Kind {
	case hsKindInit:
		return f.onInit(src, version, hsFramingMsgpack, msg.Body)
	case hsKindReply:
		return f.onMsg2(src, version, hsFramingMsgpack, msg.Body)
	case hsKindKeyMaterial:
		return f.onKeyMaterial(src, version, hsFramingMsgpack, msg.Body)
	case hsKindReply2:
		f.onReply2(src, msg.Confirm)
		return nil
	}
	return nil
}

// onRawHandshake 是旧版（裸 Noise）对端的兼容路径：载荷没有类型信息，
// 只能按 pending 状态判断这是 msg1 / msg2 / KeyMaterial。
func (f *HandshakeFSM) onRawHandshake(parsed *Frame) error {
	f.mu.Lock()
	p := f.pending[parsed.Src]
	var state HandshakeState
	var forced bool
	if p != nil {
		state, forced = p.state, p.forced
	}
	f.mu.Unlock()

	if p == nil {
		return f.onInit(parsed.Src, parsed.Version, hsFramingRaw, parsed.Payload)
	}
	switch state {
	case HSWaitMsg2:
		// 双向同时发起时大 NodeId 放弃自己的 pending 改当响应方；
		// 若是 StartOutboundForce 发起且收到 48B 左右的 msg2，则走 onMsg2。
		if !f.IsInitiator(parsed.Src) {
			if forced && len(parsed.Payload) < 96 {
				return f.onMsg2(parsed.Src, parsed.Version, hsFramingRaw, parsed.Payload)
			}
			// 先验 msg1（不提前删 pending，避免未认证垃圾帧破坏有效 pending）。
			return f.onInit(parsed.Src, parsed.Version, hsFramingRaw, parsed.Payload)
		}
		return f.onMsg2(parsed.Src, parsed.Version, hsFramingRaw, parsed.Payload)
	case HSWaitKeyMaterial:
		return f.onKeyMaterial(parsed.Src, parsed.Version, hsFramingRaw, parsed.Payload)
	default:
		return fmt.Errorf("handshake fsm: 来自 %x 的握手帧状态异常 %s", parsed.Src[:4], state)
	}
}

// verifyPeerStatic 校验 Noise IK 解出的对端静态公钥与 src 绑定一致（C-7）。
func (f *HandshakeFSM) verifyPeerStatic(src NodeID, got []byte) error {
	if len(got) != 32 {
		return fmt.Errorf("发起方静态公钥长度非法 %d", len(got))
	}
	f.mu.Lock()
	lookup := f.peerStaticFn
	pinned := f.peerStatics[src]
	f.mu.Unlock()

	if lookup != nil {
		expected, ok := lookup(src)
		if !ok || len(expected) != 32 {
			return fmt.Errorf("未知对端 %x，拒绝未登记静态公钥的握手", src[:4])
		}
		if subtle.ConstantTimeCompare(got, expected) != 1 {
			return fmt.Errorf("对端 %x 静态公钥与已登记 TunnelPub 不匹配", src[:4])
		}
		return nil
	}
	if len(pinned) == 32 && subtle.ConstantTimeCompare(got, pinned) != 1 {
		return fmt.Errorf("对端 %x 静态公钥与已登记 TunnelPub 不匹配", src[:4])
	}
	return nil
}

// onInit 响应方收 msg1 → 校验静态公钥 → 发 msg2 → 等 KeyMaterial（session.rs:925-958）。
func (f *HandshakeFSM) onInit(src NodeID, version byte, fr hsFraming, noiseMsg []byte) error {
	f.mu.Lock()
	now := f.clock()
	f.prunePendingLocked(now)
	// 破对称：本端更小、且已有该对端的发起 pending ⇒ 忽略对端 Init（避免双向同时发起）。
	// 没有 pending 时仍接受：对端可能刚重启，它主动发 Init 是唯一恢复通路。
	if f.IsInitiator(src) {
		if cur := f.pending[src]; cur != nil && cur.state == HSWaitMsg2 {
			f.mu.Unlock()
			return nil
		}
	}
	// 响应方去重：发起方会周期性重发同一份 Init（UDP 无连接，5s 一次）。
	if cur, ok := f.pending[src]; ok && cur.state == HSWaitKeyMaterial &&
		now.Sub(cur.started) < 5*time.Second {
		f.mu.Unlock()
		return nil
	}
	if _, exists := f.pending[src]; !exists && len(f.pending) >= maxPendingHandshakes {
		f.mu.Unlock()
		return fmt.Errorf("handshake fsm: 进行中握手数已达上限")
	}
	f.mu.Unlock()

	hs, err := NewResponderHandshake(f.psk, f.network[:], f.static)
	if err != nil {
		return fmt.Errorf("handshake fsm: 构造响应方失败: %w", err)
	}
	if _, err := hs.ReadMessage(noiseMsg); err != nil {
		return fmt.Errorf("handshake fsm: 读 msg1 失败: %w", err)
	}
	if err := f.verifyPeerStatic(src, hs.PeerStatic()); err != nil {
		return fmt.Errorf("handshake fsm: 静态公钥校验失败: %w", err)
	}
	// 先完成 WriteMessage 使 RecvState()/SendState() 就绪，再发布 pending（修复 H-19 空指针 panic）。
	msg2, err := hs.WriteMessage(nil)
	if err != nil {
		return fmt.Errorf("handshake fsm: 生成 msg2 失败: %w", err)
	}

	f.mu.Lock()
	now = f.clock()
	f.prunePendingLocked(now)
	if f.IsInitiator(src) {
		if cur := f.pending[src]; cur != nil && cur.state == HSWaitMsg2 {
			f.mu.Unlock()
			return nil
		}
	}
	if cur, ok := f.pending[src]; ok && cur.state == HSWaitKeyMaterial &&
		now.Sub(cur.started) < 5*time.Second {
		f.mu.Unlock()
		return nil
	}
	if _, exists := f.pending[src]; !exists && len(f.pending) >= maxPendingHandshakes {
		f.mu.Unlock()
		return fmt.Errorf("handshake fsm: 进行中握手数已达上限")
	}
	f.setFramingLocked(src, fr)
	f.wireVersions.Learn(src, version)
	f.pending[src] = &pending{
		state:   HSWaitKeyMaterial,
		hs:      hs,
		started: now,
		lastMsg: append([]byte(nil), msg2...),
		sentAt:  now,
	}
	f.mu.Unlock()

	return f.sendFrame(src, hsMessage{Kind: hsKindReply, Body: msg2})
}

// onMsg2 发起方收 msg2 → 完成握手 → 生成 KeyMaterial 并发送（session.rs:970-1002）。
func (f *HandshakeFSM) onMsg2(src NodeID, version byte, fr hsFraming, msg2 []byte) error {
	f.mu.Lock()
	p := f.pending[src]
	if p == nil || p.state != HSWaitMsg2 || p.hs == nil {
		f.mu.Unlock()
		return nil // 迟到 / 重放的 msg2：本端没有对应的发起，忽略
	}
	if !f.IsInitiator(src) && !p.forced {
		// 非强制的双向同时发起破对称：大的一侧放弃自己的 pending。
		delete(f.pending, src)
		f.mu.Unlock()
		return nil
	}
	if _, err := p.hs.Complete(msg2); err != nil {
		f.mu.Unlock()
		return fmt.Errorf("handshake fsm: 读 msg2 失败: %w", err)
	}
	wire, sess, err := InitiatorKeyMaterial(p.hs.SendState())
	if err != nil {
		f.mu.Unlock()
		return fmt.Errorf("handshake fsm: 生成 KeyMaterial 失败: %w", err)
	}
	f.setFramingLocked(src, fr)
	f.wireVersions.Learn(src, version)
	f.installSessionLocked(src, sess)
	effectiveFraming := f.framingForLocked(src)
	f.setKeyMatLocked(src, &keyMaterialRetry{
		wire:     append([]byte(nil), wire...),
		confirm:  sess.KeyConfirmation(),
		framing:  effectiveFraming,
		sentAt:   f.clock(),
		attempts: 1,
	})
	onEst := f.onEstablished
	f.mu.Unlock()

	if err := f.sendFrame(src, hsMessage{Kind: hsKindKeyMaterial, Body: wire}); err != nil {
		if onEst != nil {
			onEst(src, sess)
		}
		return err
	}
	// H2-2（ADR-0016）：KeyMaterial 之后紧跟一条密钥确认。旧版（raw 封装）
	// 对端没有这个变体，只对 MessagePack 对端发。
	var reply2Err error
	if effectiveFraming == hsFramingMsgpack {
		reply2Err = f.sendFrame(src, hsMessage{Kind: hsKindReply2, Confirm: sess.KeyConfirmation()})
	}
	if onEst != nil {
		onEst(src, sess)
	}
	return reply2Err
}

// onKeyMaterial 响应方收 KeyMaterial → 建立 session（session.rs:1005-1041）。
func (f *HandshakeFSM) onKeyMaterial(src NodeID, version byte, fr hsFraming, wire []byte) error {
	f.mu.Lock()
	p := f.pending[src]
	if p == nil || p.state != HSWaitKeyMaterial || p.hs == nil || p.hs.RecvState() == nil {
		f.mu.Unlock()
		return nil // 没有对应的响应方握手：旧会话 / 重放，忽略
	}
	sess, err := ResponderFromKeyMaterial(p.hs.RecvState(), wire)
	if err != nil {
		f.mu.Unlock()
		return fmt.Errorf("handshake fsm: 恢复 KeyMaterial 失败: %w", err)
	}
	f.setFramingLocked(src, fr)
	f.wireVersions.Learn(src, version)
	f.installSessionLocked(src, sess)
	// 记下本端算出的期望标签，等对端的 Reply2 到来时比对（H2-2）。
	f.setConfirmLocked(src, sess.KeyConfirmation())
	onEst := f.onEstablished
	f.mu.Unlock()

	if onEst != nil {
		onEst(src, sess)
	}
	return nil
}

// onReply2 校验对端的密钥确认标签（session.rs:1449-1462）。
//
// 不匹配**不改会话**：会话已由 KeyMaterial 建好，标签只回答「两端派生是否
// 一致」。真出问题时表现为数据帧全部解不开，这里给出的是那之前的信号。
func (f *HandshakeFSM) onReply2(src NodeID, confirm [32]byte) {
	f.mu.Lock()
	expected, ok := f.confirm[src]
	delete(f.confirm, src)
	f.mu.Unlock()
	if !ok {
		// 没有待确认的握手：重放 / 迟到 / 对端重复发。只计数。
		f.keyMismatch.Add(1)
		return
	}
	if subtle.ConstantTimeCompare(expected[:], confirm[:]) != 1 {
		f.keyMismatch.Add(1)
		return
	}
	f.keyConfirmed.Add(1)
}

func (f *HandshakeFSM) sendFrame(dst NodeID, m hsMessage) error {
	// 回帧版本跟随该对端：已学到 v1 就必须用 v1，否则旧节点丢帧。
	version := f.wireVersions.VersionFor(dst)
	frame, err := EncodeHandshakeFrame(f.selfID, dst, f.buildPayload(dst, m), version)
	if err != nil {
		return err
	}
	f.mu.Lock()
	sendFn := f.sendFn
	f.mu.Unlock()
	if sendFn == nil {
		return fmt.Errorf("handshake fsm: sendFn 未设置")
	}
	return sendFn(dst, frame)
}

// buildPayload 按对端已学到的封装形态生成载荷。
func (f *HandshakeFSM) buildPayload(peer NodeID, m hsMessage) []byte {
	return f.buildPayloadWithFraming(f.framingFor(peer), m)
}

func (f *HandshakeFSM) buildPayloadWithFraming(fr hsFraming, m hsMessage) []byte {
	if fr == hsFramingRaw {
		return append([]byte(nil), m.Body...)
	}
	return encodeHandshakeMsg(m)
}

// framingFor 返回对端的封装形态（未学过时按 MessagePack）。
func (f *HandshakeFSM) framingFor(peer NodeID) hsFraming {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.framingForLocked(peer)
}

func (f *HandshakeFSM) framingForLocked(peer NodeID) hsFraming {
	if fr, ok := f.framing[peer]; ok {
		return fr
	}
	return hsFramingMsgpack
}

// setFraming 记录对端的封装形态（带容量上限）。
func (f *HandshakeFSM) setFraming(peer NodeID, fr hsFraming) {
	f.mu.Lock()
	f.setFramingLocked(peer, fr)
	f.mu.Unlock()
}

func (f *HandshakeFSM) setFramingLocked(peer NodeID, fr hsFraming) {
	if f.framing == nil {
		f.framing = make(map[NodeID]hsFraming)
	}
	if _, exists := f.framing[peer]; !exists {
		for len(f.framing) >= maxTrackedPeers && len(f.framingOrder) > 0 {
			oldest := f.framingOrder[0]
			f.framingOrder = f.framingOrder[1:]
			delete(f.framing, oldest)
		}
		f.framingOrder = append(f.framingOrder, peer)
	}
	f.framing[peer] = fr
}

func (f *HandshakeFSM) setConfirmLocked(peer NodeID, tag [32]byte) {
	if f.confirm == nil {
		f.confirm = make(map[NodeID][32]byte)
	}
	if _, exists := f.confirm[peer]; !exists {
		for len(f.confirm) >= maxTrackedPeers && len(f.confirmOrder) > 0 {
			oldest := f.confirmOrder[0]
			f.confirmOrder = f.confirmOrder[1:]
			delete(f.confirm, oldest)
		}
		f.confirmOrder = append(f.confirmOrder, peer)
	}
	f.confirm[peer] = tag
}

func (f *HandshakeFSM) setKeyMatLocked(peer NodeID, km *keyMaterialRetry) {
	if f.keyMat == nil {
		f.keyMat = make(map[NodeID]*keyMaterialRetry)
	}
	if _, exists := f.keyMat[peer]; !exists {
		for len(f.keyMat) >= maxTrackedPeers && len(f.keyMatOrder) > 0 {
			oldest := f.keyMatOrder[0]
			f.keyMatOrder = f.keyMatOrder[1:]
			delete(f.keyMat, oldest)
		}
		f.keyMatOrder = append(f.keyMatOrder, peer)
	}
	f.keyMat[peer] = km
}

func (f *HandshakeFSM) prunePendingLocked(now time.Time) {
	for id, p := range f.pending {
		if p.state == HSWaitKeyMaterial && now.Sub(p.started) > pendingHandshakeTTL {
			delete(f.pending, id)
		}
	}
}

func (f *HandshakeFSM) pendingFor(peer NodeID) *pending {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pending[peer]
}

func (f *HandshakeFSM) dropPending(peer NodeID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.pending, peer)
}

// KeyConfirmCounters 返回 (密钥确认通过, 不匹配) 累计次数（H2-2 可观测信号）。
func (f *HandshakeFSM) KeyConfirmCounters() (uint64, uint64) {
	return f.keyConfirmed.Load(), f.keyMismatch.Load()
}

// Reset 丢弃某对端的会话与进行中的握手，允许重新握手。
func (f *HandshakeFSM) Reset(peer NodeID) {
	f.mu.Lock()
	delete(f.sessions, peer)
	delete(f.pending, peer)
	delete(f.confirm, peer)
	delete(f.keyMat, peer)
	f.mu.Unlock()
}

// HasSession 报告是否已有会话（诊断用）。
func (f *HandshakeFSM) HasSession(peer NodeID) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.sessions[peer]
	return ok
}

// AllSessions 返回所有已建立会话的快照（供生命周期检查重握手与失活会话）。
func (f *HandshakeFSM) AllSessions() map[NodeID]*Session {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[NodeID]*Session, len(f.sessions))
	for id, ps := range f.sessions {
		if ps != nil && ps.current != nil {
			out[id] = ps.current
		}
	}
	return out
}

// installSessionLocked 在持有 f.mu 时安装新会话（不在此处调用回调，避免持锁死锁）。
func (f *HandshakeFSM) installSessionLocked(peer NodeID, sess *Session) {
	var draining []*Session
	if prev := f.sessions[peer]; prev != nil && prev.current != nil {
		draining = append(draining, prev.current)
		for _, old := range prev.draining {
			if time.Since(old.establishedAt) < (RekeyAgeSec+DrainAgeSec)*time.Second {
				draining = append(draining, old)
			}
		}
		if len(draining) > 2 {
			draining = draining[:2]
		}
	}
	f.sessions[peer] = &peerSession{current: sess, draining: draining}
	delete(f.pending, peer)
}

// DecryptSessions 返回可用于解密该对端数据帧的会话列表（当前会话优先，其次 draining 旧会话）。
func (f *HandshakeFSM) DecryptSessions(peer NodeID) []*Session {
	f.mu.Lock()
	defer f.mu.Unlock()
	ps, ok := f.sessions[peer]
	if !ok || ps == nil {
		return nil
	}
	out := make([]*Session, 0, 1+len(ps.draining))
	if ps.current != nil {
		out = append(out, ps.current)
	}
	out = append(out, ps.draining...)
	return out
}

// Session 返回到对端的已建立会话。
func (f *HandshakeFSM) Session(peer NodeID) (*Session, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ps, ok := f.sessions[peer]
	if !ok {
		return nil, false
	}
	return ps.current, true
}

// State 返回到对端的握手状态（诊断用）。
func (f *HandshakeFSM) State(peer NodeID) HandshakeState {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ps, ok := f.sessions[peer]; ok && ps.current != nil {
		return HSEstablished
	}
	if p, ok := f.pending[peer]; ok {
		return p.state
	}
	return HSIdle
}

func lessNodeID(a, b NodeID) bool {
	for i := 0; i < 8; i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}
