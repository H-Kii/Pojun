package server

import (
	"strings"
	"testing"
)

// auto_rounds 的「有产出则延长」（批七 A14，内部版 v0.12.71 取长）。任务 #110 在
// 第 40 轮被硬收尾时近一小时高危还在涨、4 条意图零写回——上限的本意是防空转烧钱，
// 不是掐死仍在产出的任务。本文件验证预算跟踪器的记账/延长/收尾判定全链路。

func TestRoundsBudgetObserve(t *testing.T) {
	b := newRoundsBudgetTracker(40)
	// 同轮重复记录（失败轮不推进成功轮号）覆盖最后一条。
	b.observe(progressPoint{round: 1, facts: 3})
	b.observe(progressPoint{round: 1, facts: 5})
	if got := b.hist[len(b.hist)-1]; got.facts != 5 || len(b.hist) != 1 {
		t.Fatalf("同轮记录应覆盖：hist=%+v", b.hist)
	}
	// 轮号回退（计数器被清零）说明是新一世，旧历史必须丢弃——否则延长判定会拿
	// 上一世的产出当基线。
	b.observe(progressPoint{round: 2, facts: 6})
	b.observe(progressPoint{round: 1, facts: 1})
	if len(b.hist) != 1 || b.hist[0].round != 1 {
		t.Fatalf("轮号回退应清空历史：hist=%+v", b.hist)
	}
	// 历史只保留窗口+1 条，基线永远在窗口边缘。
	for r := int64(2); r <= 30; r++ {
		b.observe(progressPoint{round: r, facts: r})
	}
	if len(b.hist) > roundsProgressWindow+1 {
		t.Fatalf("历史应截断到 %d 条，实际 %d", roundsProgressWindow+1, len(b.hist))
	}
}

func TestRoundsBudgetProductive(t *testing.T) {
	b := newRoundsBudgetTracker(40)
	// 基线：第 10 轮 facts=10, findings=2, tested=3。
	b.observe(progressPoint{round: 10, facts: 10, findings: 2, tested: 3})
	cases := []struct {
		name string
		p    progressPoint
		want bool
	}{
		// 单条事实不算产出：一条「意图不可执行」的否定事实同样计入 facts。
		{"single-fact-not-productive", progressPoint{round: 20, facts: 11}, false},
		{"two-facts-productive", progressPoint{round: 20, facts: 12}, true},
		{"new-finding-productive", progressPoint{round: 20, findings: 3}, true},
		{"new-tested-productive", progressPoint{round: 20, tested: 4}, true},
		{"flat-not-productive", progressPoint{round: 20, facts: 10, findings: 2, tested: 3}, false},
		{"regress-not-productive", progressPoint{round: 20, facts: 5, findings: 1, tested: 1}, false},
	}
	for _, tc := range cases {
		b.hist = append(b.hist[:1], tc.p)
		if got := b.productive(20); got != tc.want {
			t.Fatalf("%s: productive=%v want=%v", tc.name, got, tc.want)
		}
	}
	// 历史只有当前一条（进程重启后第一轮就到点）没有可比基线，按无产出收尾。
	b2 := newRoundsBudgetTracker(40)
	b2.observe(progressPoint{round: 40, facts: 999, findings: 999, tested: 999})
	if b2.productive(40) {
		t.Fatal("无基线时 productive 应为 false（宁可早收也不凭空延长）")
	}
}

func TestRoundsBudgetExtend(t *testing.T) {
	// 步长=配置值的 1/4（至少 5），硬上限=配置×3。
	b := newRoundsBudgetTracker(40)
	if _, ok := b.extend(); !ok || b.limit != 50 {
		t.Fatalf("40 的第一步延长应到 50，实际 %d", b.limit)
	}
	if _, ok := b.extend(); !ok || b.limit != 60 {
		t.Fatalf("第二步应到 60，实际 %d", b.limit)
	}
	b.limit = 115 // 逼到硬上限边缘：越界步长被夹到硬上限
	if _, ok := b.extend(); !ok || b.limit != 120 {
		t.Fatalf("越界延长应夹到硬上限 120，实际 %d", b.limit)
	}
	// 已在硬上限：无步长可加，保持不动。
	if _, ok := b.extend(); ok || b.limit != 120 {
		t.Fatalf("硬上限处 extend 应 no-op，实际 %d", b.limit)
	}
	// 配置 0=不限：延长开关无效（roundsDecision 的 reached 已挡），extend 不动作。
	zero := newRoundsBudgetTracker(0)
	if _, ok := zero.extend(); ok {
		t.Fatal("base=0（不限轮数）不应延长")
	}
	// 小配置：步长下限 5。
	small := newRoundsBudgetTracker(8)
	if _, ok := small.extend(); !ok || small.limit != 13 {
		t.Fatalf("8 的步长应为下限 5，实际 %d", small.limit)
	}
}

func TestRoundsBudgetRebase(t *testing.T) {
	b := newRoundsBudgetTracker(40)
	b.extend()
	if b.limit == b.base {
		t.Fatal("前置：应已延长")
	}
	// 用户把上限改小：延长出来的额度必须清零，不能沿用旧配置的预算。
	b.rebase(20)
	if b.base != 20 || b.limit != 20 {
		t.Fatalf("rebase 后应回到配置值：base=%d limit=%d", b.base, b.limit)
	}
	// 同值 rebase 是幂等的（每轮 roundsBudgetFor 都会调）。
	b.extend()
	b.rebase(20)
	if b.limit == 20 {
		t.Fatal("同值 rebase 不应清掉本次延长")
	}
}

func TestRoundsDecision(t *testing.T) {
	// 关闭开关：严格按配置轮数收尾（v0.12.71 之前的行为）。
	strict := newRoundsBudgetTracker(40)
	for r := int64(1); r <= 40; r++ {
		strict.observe(progressPoint{round: r, findings: r})
	}
	settle, detail, limit := roundsDecision(strict, 40, false)
	if !settle || limit != 40 || !strings.Contains(detail, "达到最大规划轮数 40") {
		t.Fatalf("extendOn=false 应按配置收尾：settle=%v detail=%q limit=%d", settle, detail, limit)
	}

	// 有产出：延长且不收尾，下一轮按新上限继续。
	product := newRoundsBudgetTracker(40)
	for r := int64(1); r <= 40; r++ {
		product.observe(progressPoint{round: r, findings: r}) // 窗口内 findings 12→40
	}
	settle, detail, limit = roundsDecision(product, 40, true)
	if settle || limit != 50 || detail != "" {
		t.Fatalf("有产出应延长：settle=%v detail=%q limit=%d", settle, detail, limit)
	}
	if product.reached(41) {
		t.Fatal("延长后第 41 轮不应再判到点")
	}

	// 无产出：到点即收，并说明判断依据（连续 N 轮无新增）。
	idle := newRoundsBudgetTracker(40)
	for r := int64(1); r <= 40; r++ {
		idle.observe(progressPoint{round: r, facts: 7}) // 恒定无新增
	}
	settle, detail, _ = roundsDecision(idle, 40, true)
	if !settle || !strings.Contains(detail, "无新增事实/漏洞/已测资产") {
		t.Fatalf("无产出应收尾：settle=%v detail=%q", settle, detail)
	}

	// 有产出但已到硬上限：仍要收，说明是硬上限而非配置值。
	ceiling := newRoundsBudgetTracker(8)
	for r := int64(1); r <= 24; r++ {
		ceiling.observe(progressPoint{round: r, findings: r})
	}
	for ceiling.limit < ceiling.ceiling() {
		ceiling.extend()
	}
	if ceiling.limit != 24 {
		t.Fatalf("前置：硬上限应为 24，实际 %d", ceiling.limit)
	}
	settle, detail, _ = roundsDecision(ceiling, 24, true)
	if !settle || !strings.Contains(detail, "硬上限 24") {
		t.Fatalf("硬上限应收尾并写明：settle=%v detail=%q", settle, detail)
	}

	// 未到点：什么都不做。
	settle, detail, limit = roundsDecision(strict, 39, true)
	if settle || detail != "" || limit != 40 {
		t.Fatalf("未到点不应收尾：settle=%v detail=%q limit=%d", settle, detail, limit)
	}
}

// 配置上限变化后 rebase 生效：旧配置延长出来的额度清零，到点判定按新配置重跑——
// 有产出仍可按新配置的规则延长（但硬上限跟着新配置走），无产出/关闭开关按新配置收。
func TestRoundsDecisionAfterRebase(t *testing.T) {
	b := newRoundsBudgetTracker(100)
	for r := int64(1); r <= 60; r++ {
		b.observe(progressPoint{round: r, findings: r})
	}
	// 关闭开关或无产出：改小配置后超轮立即收，不能沿用旧额度。
	b.rebase(50)
	settle, _, _ := roundsDecision(b, 60, false)
	if !settle {
		t.Fatal("改小配置后 extendOn=false 应按新配置直接收尾")
	}
	// 有产出：按新配置（50）延长到 62，而不是沿用旧配置的硬上限 300。
	settle, _, limit := roundsDecision(b, 60, true)
	if settle || limit != 62 {
		t.Fatalf("rebase 后应按新配置延长：settle=%v limit=%d（想要 62）", settle, limit)
	}
	if b.ceiling() != 150 {
		t.Fatalf("硬上限应跟新配置走：ceiling=%d（想要 150）", b.ceiling())
	}
}
