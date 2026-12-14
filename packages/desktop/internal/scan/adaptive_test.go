package scan

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// TestAdaptiveConcurrencyNeverExceedsLimit 验证自适应降并发不会突破用户设置的上限。
//
// 回归点：早前降并发的下限写死 8，用户设 2 / 4 / 6 时反而会被抬到 8 ——
// 与「限制并发」的意图完全相反，且与 CLI 版行为不一致。
func TestAdaptiveConcurrencyNeverExceedsLimit(t *testing.T) {
	for _, limit := range []int{1, 2, 4, 6} {
		limit := limit
		var active int32
		var peak int32

		items := make([]int, 40)
		for i := range items {
			items[i] = i
		}

		out := forEachIPAdaptive(context.Background(), items, limit, func(int) (TCPResult, bool) {
			cur := atomic.AddInt32(&active, 1)
			for {
				old := atomic.LoadInt32(&peak)
				if cur <= old || atomic.CompareAndSwapInt32(&peak, old, cur) {
					break
				}
			}
			time.Sleep(2 * time.Millisecond)
			atomic.AddInt32(&active, -1)
			// 第二个返回值 = 「保留这条结果」；结果本身是失败（OK=false），
			// 于是整批成功率 0% → 触发降并发分支。
			return TCPResult{OK: false}, true
		}, nil, 10)

		if len(out) != len(items) {
			t.Fatalf("并发上限 %d：结果数 %d，期望 %d", limit, len(out), len(items))
		}
		if got := int(atomic.LoadInt32(&peak)); got > limit {
			t.Fatalf("并发上限 %d 时观察到的峰值为 %d —— 自适应不得突破用户设置", limit, got)
		}
	}
}

// H-35：当 fn 对失败项返回 ok=false（与阶段一 TCP / TLS 真实调用一致）时，
// forEachIPAdaptive 必须按实际尝试数计算成功率并触发降并发（不能因 results 为空而把成功率算成 1.0）。
func TestForEachIPAdaptiveBacksOffWhenFailuresFilteredOut(t *testing.T) {
	items := make([]int, 40) // 4 批 × 10，初始并发 32 → 降到 16 → 降到 8
	for i := range items {
		items[i] = i
	}
	var batchPeak [4]int32
	var active [4]int32

	out := forEachIPAdaptive(context.Background(), items, 32, func(i int) (TCPResult, bool) {
		b := i / 10
		cur := atomic.AddInt32(&active[b], 1)
		for {
			old := atomic.LoadInt32(&batchPeak[b])
			if cur <= old || atomic.CompareAndSwapInt32(&batchPeak[b], old, cur) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		atomic.AddInt32(&active[b], -1)
		return TCPResult{OK: false}, false
	}, nil, 10)

	if len(out) != 0 {
		t.Fatalf("全部失败时结果应为空，实际 %d", len(out))
	}
	// 第 1 批并发 32（实际 10 条并发最多 10）；第 2 批降到 16；第 3 批降到 8（minConcurrency）
	if got := atomic.LoadInt32(&batchPeak[2]); got > 8 {
		t.Fatalf("连续 0%% 成功率后第 3 批并发应退避到 <=8，实际峰值 %d（peaks=%v）", got, batchPeak)
	}
}
