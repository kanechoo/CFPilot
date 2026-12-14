//go:build mesh

package mesh

import (
	"context"
	"errors"
	"log"
	"net"
	"time"
)

// tcpMaxPendingAdopts 限制并发首帧窥探（PeekFrame）的连接数上限，防止慢连接队头阻塞或耗尽 FD（M-22）。
const tcpMaxPendingAdopts = 32

// TCP 直连在生命周期里的接入（对齐 MobiHop node.rs 的 tcp_listen 与出站拨号责任划分）。

// startTCPLoops 启动 TCP 接受循环与出站拨号循环。
//
// ctx 结束时两个循环都退出；Stop 里通过 Close 监听器唤醒 Accept。
func (m *meshLifecycle) startTCPLoops(ctx context.Context) {
	if m.tcpListen != nil {
		m.wg.Go(func() { m.tcpAcceptLoop(ctx) })
	}
	// 只有显式标记了 TCP 的对端才主动拨号：不要对每个 seed 都去试 TCP，
	// 那会在对端没开监听时刷一堆连接失败。
	for _, peer := range m.cfg.Peers {
		if !peer.TCP {
			continue
		}
		peer := peer
		m.wg.Go(func() {
			m.runTCPPeerLoop(ctx, peer, func(id NodeID, link PeerLink) bool {
				return m.attachTCPLink(ctx, id, link)
			})
		})
	}
}

// tcpAcceptLoop 接受入站 TCP 直连，并用有界并发执行首帧 PeekFrame，避免单条空闲连接队头阻塞（M-22）。
func (m *meshLifecycle) tcpAcceptLoop(ctx context.Context) {
	sem := make(chan struct{}, tcpMaxPendingAdopts)
	for {
		if ctx.Err() != nil {
			return
		}
		ln := m.tcpListen
		if ln == nil {
			return
		}
		conn, err := ln.acceptConn(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("[mesh] TCP 接受连接失败: %v", err)
			timer := time.NewTimer(200 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		m.wg.Go(func() {
			defer func() { <-sem }()
			id, link, aerr := ln.adopt(ctx, conn)
			if aerr != nil {
				if ctx.Err() == nil && m.cfg.Verbose {
					log.Printf("[mesh] TCP 首帧识别失败: %v", aerr)
				}
				return
			}
			if m.isBlocked(id) {
				_ = link.Close()
				return
			}
			if m.cfg.Verbose {
				log.Printf("[mesh] 收到对端 %s 的 TCP 直连 %s", shortNodeID(id), link.TCPAddr())
			}
			m.attachTCPLink(ctx, id, link)
		})
	}
}

// attachTCPLink 把 TCP 链路挂到对端上（必要时替换现有链路）；返回是否真正挂载。
//
// 挂载规则与 UDP 入站保持一致：
//   - 还没有链路：直接挂上；
//   - 现有链路是中继腿：换成 TCP 直连（直连优于中继）；
//   - 现有链路已是直连（UDP 或 TCP）：保留现有的，把新链路关掉并返回 false。
func (m *meshLifecycle) attachTCPLink(ctx context.Context, id NodeID, link PeerLink) bool {
	m.mu.Lock()
	if ctx.Err() != nil || m.recvLoops == nil || m.blockedLocked(id) {
		m.mu.Unlock()
		_ = link.Close()
		return false
	}
	cur, exists := m.links[id]
	if exists && !cur.IsRelayed() {
		m.mu.Unlock()
		_ = link.Close()
		return false
	}
	m.links[id] = link
	m.mu.Unlock()

	// 与 UDP 入站同一纪律：切链路后必须重启接收循环，并把旧链路关掉，
	// 否则旧循环还绑在原来的腿上，新链路上的握手帧没人读。
	m.syncRecvLoops(ctx)
	if exists && cur != link {
		_ = cur.Close()
	}
	// 先发送本机已签名 Gossip 描述符（让零配置入站监听侧在收到 Init 前就能核验 TunnelPub，C-7）。
	if m.gossip != nil {
		m.refreshNeighbors()
		m.sendGossipFrames(ctx, link, m.wireVersionFor(id))
	}
	// 新链路上重发 Init（握手按链路独立进行）。
	if _, ok := m.fsm.Session(id); !ok {
		if pub := m.peerStaticKey(id); len(pub) == 32 {
			_ = m.fsm.StartOutbound(id, pub)
		}
	}
	if m.cfg.Verbose {
		log.Printf("[mesh] 对端 %s 已切换到 TCP 直连", shortNodeID(id))
	}
	return true
}
