package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

// 自动收尾设置（v0.5.0）。全局生效；0 表示该判据关闭（coverage/max）。
const (
	settingAutoFinishEnabled    = "auto_finish_enabled"
	settingAutoFinishIdleRounds = "auto_finish_idle_rounds"
	settingAutoFinishMinRounds  = "auto_finish_min_rounds"
	settingAutoFinishCoverage   = "auto_finish_coverage_pct"
	settingAutoFinishMaxRounds  = "auto_finish_max_rounds"
	// 「有产出则延长」（内部版 v0.12.71 取长，批七 A14）：轮数到点后先看最近
	// roundsProgressWindow 轮的产出，仍有新增（事实+2/漏洞/已测资产）就按步长延长，
	// 硬上限=配置值×3；关闭则严格按配置轮数收尾（v0.12.71 之前的行为）。
	settingAutoFinishExtendOnProgress = "auto_finish_extend_on_progress"

	defaultAutoFinishIdleRounds = 3
	defaultAutoFinishMinRounds  = 5
	defaultAutoFinishCoverage   = 0
	defaultAutoFinishMaxRounds  = 80
)

type autoFinishConfig struct {
	Enabled     bool
	IdleRounds  int
	MinRounds   int
	CoveragePct int
	MaxRounds   int
	// ExtendOnProgress：max 到点后「有产出则延长」开关（默认开）。
	ExtendOnProgress bool
}

// autoFinishConfigFromPG 读取全局设置并夹逼到安全范围。读库失败时用默认值，
// 绝不能因为设置查询失败把任务卡死在“永不收尾”。
func autoFinishConfigFromPG(pg *db.DB) autoFinishConfig {
	c := autoFinishConfig{
		Enabled:          true,
		IdleRounds:       defaultAutoFinishIdleRounds,
		MinRounds:        defaultAutoFinishMinRounds,
		CoveragePct:      defaultAutoFinishCoverage,
		MaxRounds:        defaultAutoFinishMaxRounds,
		ExtendOnProgress: true,
	}
	if pg == nil {
		return c
	}
	if v, ok, err := pg.GetSetting(settingAutoFinishEnabled); err == nil && ok {
		c.Enabled = v == "true" || v == "1"
	}
	if v, ok, err := pg.GetSetting(settingAutoFinishExtendOnProgress); err == nil && ok {
		c.ExtendOnProgress = !(v == "false" || v == "0")
	}
	if n, ok := settingInt(pg, settingAutoFinishIdleRounds); ok {
		c.IdleRounds = clampInt(n, 2, 20)
	}
	if n, ok := settingInt(pg, settingAutoFinishMinRounds); ok {
		c.MinRounds = clampInt(n, 1, 50)
	}
	if n, ok := settingInt(pg, settingAutoFinishCoverage); ok {
		c.CoveragePct = clampInt(n, 0, 100)
	}
	if n, ok := settingInt(pg, settingAutoFinishMaxRounds); ok {
		c.MaxRounds = clampInt(n, 0, 500)
	}
	return c
}

func settingInt(pg *db.DB, key string) (int, bool) {
	v, ok, err := pg.GetSetting(key)
	if err != nil || !ok || strings.TrimSpace(v) == "" {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return 0, false
	}
	return n, true
}

func clampInt(n, lo, hi int) int {
	if n < lo {
		return lo
	}
	if n > hi {
		return hi
	}
	return n
}

// evaluateAutoFinish 是纯判定函数（便于单测）。active 表示存在 open/running
// 意图；coveragePct 为 0..100，0=覆盖率不可用/关闭。maxRounds 是本轮生效的
// 轮数上限（0=不限）——生产路径由 roundsBudgetTracker 给出（可能因有产出被
// 延长过），纯函数本身不再读 cfg.MaxRounds，避免与 roundsDecision 双头判定。
//
// 判定优先级：最大轮数（硬上限，可在有意图时收）→ 覆盖率 → 连续零新增。
// idle/coverage 都要求 active=false，避免把正在推进的任务误收。
func evaluateAutoFinish(round int64, idle int, active bool, coveragePct int, maxRounds int64, cfg autoFinishConfig) (reason, detail string, ok bool) {
	if !cfg.Enabled {
		return "", "", false
	}
	if maxRounds > 0 && round >= maxRounds {
		return "auto_rounds", fmt.Sprintf("达到最大规划轮数 %d", maxRounds), true
	}
	if round < int64(cfg.MinRounds) {
		return "", "", false
	}
	if active {
		return "", "", false
	}
	if cfg.CoveragePct > 0 && idle >= 1 && coveragePct >= cfg.CoveragePct {
		return "auto_coverage", fmt.Sprintf("资产覆盖率 %d%% ≥ %d%%（且连续 %d 轮无新增）", coveragePct, cfg.CoveragePct, idle), true
	}
	if idle >= cfg.IdleRounds {
		return "auto_idle", fmt.Sprintf("连续 %d 轮无新增（第 %d 轮）", idle, round), true
	}
	return "", "", false
}

// freshDirection 判断本轮 trigger 是否包含用户新增目标/提示；是则收尾计数归零，
// 避免刚加目标就因旧 idle 计数被收掉。
func freshDirection(triggers []agent.TriggerEvent) bool {
	for _, ev := range triggers {
		switch ev.Kind {
		case "goal", "goal_edited", "goal_deleted", "hint":
			return true
		}
	}
	return false
}

// recordAndEvaluateAutoFinish 在一个常规规划轮结束后记录进度并登记收尾原因。
// 只登记，不执行 settle：调用方（plannerLoop）在本轮 inflight 释放后再收尾。
func (e *Engine) recordAndEvaluateAutoFinish(t *Task, round int64, triggers []agent.TriggerEvent) {
	pg := e.m.pg
	if pg == nil || t.ExpID <= 0 || t.Store == nil {
		return
	}
	cfg := autoFinishConfigFromPG(pg)
	if !cfg.Enabled {
		return
	}
	facts, findings, err := pg.CountExplorationProgress(t.ExpID)
	if err != nil {
		log.Printf("[auto-finish] task %s 读取进度失败: %v", t.ID, err)
		return
	}
	tested := int64(0)
	coveragePct := 0
	if t.CoverageEnabled {
		if taskID, err := strconv.ParseInt(t.ID, 10, 64); err == nil && e.m.assets != nil {
			if cov, err := e.m.assets.TaskCoverageWithSources(taskID); err == nil && cov != nil {
				tested = int64(cov.Tested)
				if cov.Pct != nil {
					coveragePct = clampInt(int(*cov.Pct*100+0.5), 0, 100)
				}
			}
		}
	}
	idle, err := pg.RecordTaskProgress(t.ID, round, facts, findings, tested)
	if err != nil {
		log.Printf("[auto-finish] task %s 记录进度失败: %v", t.ID, err)
		return
	}
	if freshDirection(triggers) {
		if err := pg.ResetTaskProgress(t.ID); err == nil {
			idle = 0
		}
	}
	active := true
	if a, err := t.Store.HasActiveIntent(); err == nil {
		active = a
	} else {
		log.Printf("[auto-finish] task %s 读取 frontier 失败，暂不判定: %v", t.ID, err)
		return
	}
	// 轮数上限（批七 A14，v0.12.71 取长）：到点后先看最近窗口的产出——仍在产出
	// 就延长并在任务页写明原因（任务比设置里的轮数跑得久必须可见），无产出/已到
	// 硬上限/开关关闭才按配置轮数收尾。
	maxRounds := int64(0)
	if cfg.MaxRounds > 0 {
		tracker := e.roundsBudgetFor(t.ID, cfg.MaxRounds)
		tracker.observe(progressPoint{round: round, facts: facts, findings: findings, tested: tested})
		prevLimit := tracker.currentLimit()
		settle, detail, limit := roundsDecision(tracker, round, cfg.ExtendOnProgress)
		if settle {
			log.Printf("[auto-finish] task %s 触发收尾：%s（round=%d idle=%d active=%v coverage=%d%%）",
				t.ID, detail, round, idle, active, coveragePct)
			t.requestSettle("auto_rounds", detail)
			return
		}
		if limit > prevLimit {
			e.noteRoundsExtended(t, tracker, round, limit)
		}
		maxRounds = limit
	}
	reason, detail, ok := evaluateAutoFinish(round, idle, active, coveragePct, maxRounds, cfg)
	if !ok {
		return
	}
	log.Printf("[auto-finish] task %s 触发收尾：%s（round=%d idle=%d active=%v coverage=%d%%）",
		t.ID, detail, round, idle, active, coveragePct)
	t.requestSettle(reason, detail)
}

// maybePendingSettle 在 plannerLoop 中执行挂起的收尾。返回 true 表示已进入收尾。
// goal_met 要求「open+running 意图=0」（先把 frontier 抽干再收）；auto_rounds 是
// 轮数硬上限，可以在有意图时收（settle 自己会 drain）；idle/coverage 已由判定保证
// active=false，这里再校验一次以防并发新增意图。
func (e *Engine) maybePendingSettle(ctx context.Context, t *Task) bool {
	reason, detail := t.peekSettle()
	if reason == "" {
		return false
	}
	if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) || t.Store == nil {
		return false
	}
	if isTerminalStatus(t.lifecycleSnapshot().Status) {
		return false
	}
	if reason != "auto_rounds" {
		active, err := t.Store.HasActiveIntent()
		if err != nil {
			return false
		}
		if active {
			log.Printf("[settle] task %s 挂起收尾(%s)等待在跑意图结束", t.ID, reason)
			return false
		}
	}
	// goal_met 是 planner 基于「当时」的目标集下的判定，而新增目标先落库、再由
	// NotifyGoal 追加内存触发，两者之间有窗口；按旧目标集收尾会把刚加的目标连同
	// 任务一起终结（settleTaskWithReason 会用 taskGoalProgress 重算达成情况）。
	// 这里以数据库为准复核一次：仍有 open 目标 → 撤销挂起收尾，交回规划轮重判。
	if reason == "goal_met" {
		open, err := t.Store.HasOpenGoal()
		if err != nil {
			return false // 读库失败：宁可不收尾，等下一次唤醒
		}
		if open {
			t.clearSettle()
			log.Printf("[settle] task %s 撤销 goal_met 收尾：目标集已变化，仍有未达成目标", t.ID)
			return false
		}
	}
	e.settleTaskWithReason(ctx, t, reason, detail)
	return true
}
