package server

import (
	"fmt"
	"log"
	"sync"

	"github.com/chu0119/pojun/db"
)

// auto_rounds 的「有产出则延长」（v0.12.71）。
//
// auto_finish_max_rounds 数的是「planner 被唤醒并成功跑完一轮」的次数，它不知道这一轮
// 有没有挖到东西。任务 #110 在第 40 轮被收尾时，近一小时高危从 13 涨到 17、还有 68 个
// 未测资产、4 条意图在跑——排空 5 分钟后硬取消，4 条意图全部零写回。上限的本意是
// 「不要空转烧钱」，所以到点后先看最近 roundsProgressWindow 轮的产出：仍在产出就按
// 步长延长；没有产出（或已到硬上限）才收尾。#106 那种读态势空转的任务没有新事实/
// 漏洞/已测资产，不会被延长。
const (
	// roundsProgressWindow 是判定「仍在产出」的回看窗口（成功规划轮数）。
	roundsProgressWindow = 12
	// roundsHardCeilingFactor：延长后的上限最多是配置值的多少倍，防止无限跑下去。
	roundsHardCeilingFactor = 3
)

// progressPoint 是某一成功规划轮结束时的事实/漏洞/已测资产累计数。
type progressPoint struct {
	round    int64
	facts    int64
	findings int64
	tested   int64
}

// roundsBudgetTracker 保存单个任务的轮数上限与最近一个窗口的进度快照。进程内状态，
// 随 plannerRoundOK 在任务移除与终态复活时一并清理。
type roundsBudgetTracker struct {
	mu    sync.Mutex
	base  int64 // 配置的上限（0=不限）
	limit int64 // 当前生效的上限（延长后 > base）
	hist  []progressPoint
}

func newRoundsBudgetTracker(maxRounds int) *roundsBudgetTracker {
	return &roundsBudgetTracker{base: int64(maxRounds), limit: int64(maxRounds)}
}

// observe 记录一轮的进度。同轮重复记录（失败轮不推进成功轮号）覆盖最后一条；
// 轮号回退（计数器被清零）说明是新一世，丢弃旧历史。
func (b *roundsBudgetTracker) observe(p progressPoint) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n := len(b.hist); n > 0 {
		switch last := b.hist[n-1].round; {
		case p.round == last:
			b.hist[n-1] = p
			return
		case p.round < last:
			b.hist = b.hist[:0]
		}
	}
	b.hist = append(b.hist, p)
	if len(b.hist) > roundsProgressWindow+1 {
		b.hist = b.hist[len(b.hist)-(roundsProgressWindow+1):]
	}
}

// rebase 在配置的上限变化时重置：上限是用户随时可改的设置，改小后不能继续沿用
// 旧配置延长出来的额度。
func (b *roundsBudgetTracker) rebase(maxRounds int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.base == int64(maxRounds) {
		return
	}
	b.base = int64(maxRounds)
	b.limit = int64(maxRounds)
}

func (b *roundsBudgetTracker) reached(round int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limit > 0 && round >= b.limit
}

func (b *roundsBudgetTracker) currentLimit() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limit
}

func (b *roundsBudgetTracker) ceiling() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.base * roundsHardCeilingFactor
}

func (b *roundsBudgetTracker) baseValue() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.base
}

// windowBase 返回与 round 比较用的基线快照：窗口内最早的一条；历史不足一个窗口时
// 用已有的最早一条。当前轮是唯一一条（没有更早的可比）时返回 false。
func (b *roundsBudgetTracker) windowBase(round int64) (base, cur progressPoint, ok bool) {
	i := 0
	for i < len(b.hist) && b.hist[i].round < round-roundsProgressWindow {
		i++
	}
	if i >= len(b.hist) {
		return progressPoint{}, progressPoint{}, false
	}
	if b.hist[i].round >= round {
		if i == 0 {
			return progressPoint{}, progressPoint{}, false
		}
		i--
	}
	return b.hist[i], b.hist[len(b.hist)-1], true
}

// productive 判断最近一个窗口是否仍有实质产出。单条事实不算：一条「意图不可执行」
// 的否定事实同样计入 facts，不足以支撑继续烧预算。
func (b *roundsBudgetTracker) productive(round int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	base, cur, ok := b.windowBase(round)
	if !ok {
		return false
	}
	return cur.findings > base.findings || cur.facts >= base.facts+2 || cur.tested > base.tested
}

// windowDelta 返回窗口基线到当前的增量（用于向用户说明为什么延长）。
func (b *roundsBudgetTracker) windowDelta(round int64) (base, cur progressPoint, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.windowBase(round)
}

// extend 把上限抬一步（配置值的 1/4，至少 5 轮），不超过硬上限。
func (b *roundsBudgetTracker) extend() (int64, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.base <= 0 {
		return b.limit, false
	}
	step := b.base / 4
	if step < 5 {
		step = 5
		if step > b.base {
			step = b.base
		}
	}
	next := b.limit + step
	if ceil := b.base * roundsHardCeilingFactor; next > ceil {
		next = ceil
	}
	if next <= b.limit {
		return b.limit, false
	}
	b.limit = next
	return next, true
}

// roundsDecision 在上限到达时决定收尾还是延长。extendOnProgress=false（设置关闭）
// 时严格按配置的轮数收尾，即 v0.12.71 之前的行为。
func roundsDecision(b *roundsBudgetTracker, round int64, extendOnProgress bool) (settle bool, detail string, limit int64) {
	if !b.reached(round) {
		return false, "", b.limit
	}
	if !extendOnProgress {
		return true, fmt.Sprintf("达到最大规划轮数 %d", b.limit), b.limit
	}
	if b.productive(round) {
		if next, ok := b.extend(); ok {
			return false, "", next
		}
		return true, fmt.Sprintf("达到最大规划轮数硬上限 %d（近 %d 轮仍有新产出）", b.ceiling(), roundsProgressWindow), b.limit
	}
	return true, fmt.Sprintf("达到最大规划轮数 %d（近 %d 轮无新增事实/漏洞/已测资产）", b.limit, roundsProgressWindow), b.limit
}

// roundsBudgetFor 返回任务的轮数预算跟踪器（没有就按当前配置新建）。
func (e *Engine) roundsBudgetFor(taskID string, maxRounds int) *roundsBudgetTracker {
	v, _ := e.roundsBudget.LoadOrStore(taskID, newRoundsBudgetTracker(maxRounds))
	b := v.(*roundsBudgetTracker)
	b.rebase(maxRounds)
	return b
}

// noteRoundsExtended 把一次延长写进日志、自主推进事件与任务活动流：任务比设置里
// 写的轮数跑得久，必须在任务页上能看到原因。
func (e *Engine) noteRoundsExtended(t *Task, b *roundsBudgetTracker, round, next int64) {
	base, cur, _ := b.windowDelta(round)
	msg := fmt.Sprintf("达到最大规划轮数 %d，但近 %d 轮仍有新产出（事实 +%d、漏洞 +%d、已测资产 +%d），延长至 %d 轮（硬上限 %d）",
		b.baseValue(), cur.round-base.round, cur.facts-base.facts, cur.findings-base.findings, cur.tested-base.tested, next, b.ceiling())
	log.Printf("[auto-finish] task %s %s", t.ID, msg)
	if e.m == nil {
		return
	}
	if e.m.pg != nil {
		_ = e.m.pg.InsertAutopilotEvent(t.ID, "rounds_extended", msg)
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: msg})
}
