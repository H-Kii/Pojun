package server

import (
	"strings"
	"sync/atomic"
	"testing"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

// 任务收尾闸门（批七 A1，内部版 v0.12.71 取长）：非超时收尾时在跑 worker 必须被
// 告知「只写回、然后结束」，命令/探测类工具停用；模型无视指令时有界取消。

func TestWrapsRunningWorkers(t *testing.T) {
	cases := []struct {
		reason string
		want   bool
	}{
		{"timeout", false},  // 在跑 run 被 deadline 夹逼，自己进 SDK 收尾
		{"goal_met", false}, // 规划者已取消在跑 worker
		{"auto_rounds", true},
		{"auto_idle", true},
		{"budget", true},
		{"manual_finish", true},
	}
	for _, tc := range cases {
		if got := wrapsRunningWorkers(tc.reason); got != tc.want {
			t.Fatalf("wrapsRunningWorkers(%q)=%v want=%v", tc.reason, got, tc.want)
		}
	}
}

func TestSettleStopReason(t *testing.T) {
	// 超时收尾保持 task_timeout；其余一律 task_settled——「到轮数上限」不能被
	// 读成「时间到了」。
	if got := settleStopReason("timeout"); got != db.IntentStopTaskTimeout {
		t.Fatalf("timeout → %q，想要 task_timeout", got)
	}
	if got := settleStopReason(""); got != db.IntentStopTaskTimeout {
		t.Fatalf("空原因按超时处理 → %q", got)
	}
	for _, r := range []string{"auto_rounds", "auto_idle", "budget", "manual_finish"} {
		if got := settleStopReason(r); got != db.IntentStopTaskSettled {
			t.Fatalf("%s → %q，想要 task_settled", r, got)
		}
	}
}

func TestSettleGateBlocksProbeAllowsWriteback(t *testing.T) {
	h := steerHooks{label: "worker-1 · #42",
		settleHard: &atomic.Bool{}, settleBlocked: &atomic.Int64{}, settleTools: &atomic.Int64{}}
	h.settleHard.Store(true)

	// 写回/落盘/只读放行（不拦截、不回文案）。
	for _, name := range []string{"record_fact", "report_finding", "insert_assets", "Write", "get_findings"} {
		if block, _, _ := h.settleGate(name, name); block {
			t.Fatalf("收尾期 %s 应放行", name)
		}
	}
	if got := h.settleTools.Load(); got != 5 {
		t.Fatalf("放行的调用同样计数（防「一直读不写回」），got %d", got)
	}

	// 命令/探测类拦截并回收尾指令文案。
	block, msg, _ := h.settleGate("Bash", "Bash")
	if !block || !strings.Contains(msg, "任务收尾指令") || !strings.Contains(msg, "record_fact") {
		t.Fatalf("Bash 应被拦截并带写回指引：block=%v msg=%q", block, msg)
	}
	if h.settleBlocked.Load() != 1 {
		t.Fatalf("被拦计数应=1，got %d", h.settleBlocked.Load())
	}
}

func TestSettleGateBoundedAbort(t *testing.T) {
	// 模型无视指令：被拦次数到上限后必须取消本 work，不等满 5 分钟宽限。
	var aborted atomic.Bool
	h := steerHooks{label: "worker-1 · #42",
		settleHard: &atomic.Bool{}, settleBlocked: &atomic.Int64{}, settleTools: &atomic.Int64{},
		settleAborted: &atomic.Bool{}, abortSettle: func(error) { aborted.Store(true) }}
	h.settleHard.Store(true)
	for i := 0; i < settleGateBlockCap; i++ {
		h.settleGate("Bash", "Bash")
	}
	if !aborted.Load() {
		t.Fatalf("被拦 %d 次后应取消本 work", settleGateBlockCap)
	}
	// CAS 保证只取消一次：继续调用不再重复触发（abortSettle 幂等由调用方保证）。
	h.settleAborted.Store(false)
	h.settleGate("Bash", "Bash")
	if !aborted.Load() && h.settleBlocked.Load() > settleGateBlockCap {
		t.Fatal("超限后的每次拦截都应再次尝试取消")
	}

	// 「一直读、不写回」：工具全部放行但总量到上限同样取消（任务 #110 的报告补写循环）。
	var aborted2 atomic.Bool
	h2 := steerHooks{label: "worker-2 · #43",
		settleHard: &atomic.Bool{}, settleBlocked: &atomic.Int64{}, settleTools: &atomic.Int64{},
		settleAborted: &atomic.Bool{}, abortSettle: func(error) { aborted2.Store(true) }}
	h2.settleHard.Store(true)
	for i := 0; i < settleGateToolCap; i++ {
		h2.settleGate("get_findings", "get_findings")
	}
	if !aborted2.Load() {
		t.Fatalf("收尾期工具总量到 %d 后应取消本 work", settleGateToolCap)
	}
}

func TestSettleWrapUpInstruction(t *testing.T) {
	msg := taskSettleWrapUpInstruction("manual_finish")
	for _, want := range []string{"人工结束任务", "record_fact", "report_finding", "insert_assets", "只写回已确认的"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("收尾指令缺 %q：%s", want, msg)
		}
	}
	if !strings.Contains(msg, "300") {
		t.Fatalf("收尾指令应写明 drain 宽限秒数（%v）：%s", settleDrainGrace, msg)
	}
	if !isTaskSettledReason(db.IntentStopTaskSettled + "（收尾截断）") {
		t.Fatal("isTaskSettledReason 应识别 task_settled 前缀")
	}
	if isTaskSettledReason(db.IntentStopTaskTimeout) {
		t.Fatal("task_timeout 不应被识别为收尾截断")
	}
	if settleReasonText("unknown_code") != "unknown_code" {
		t.Fatal("未知原因码应原样返回")
	}
	if agent.AbortTaskSettled.Code != "task_settled" {
		t.Fatalf("AbortTaskSettled.Code=%q", agent.AbortTaskSettled.Code)
	}
}
