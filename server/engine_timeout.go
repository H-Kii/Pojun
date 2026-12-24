package server

import (
	"context"
	"path/filepath"
	"strings"

	"fmt"
	"github.com/chu0119/pojun/intercept"
	"log"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

// 任务级超时协调器(见 docs/任务级超时与收尾设计.md §4/§8.5)。
// 绝对墙钟:每个带 timeout 的任务一个定时 goroutine,到点驱动有序收尾时序:
//   ① settling → ② worker 停领新意图 / ③ planner 丢弃普通 notify
//   ④ 等在跑 worker drain(受 grace) → ⑤ 终局一轮 planner 判定 → ⑥ 定终态(带守卫)

const (
	// settleDrainGrace 是等在跑 worker 优雅收尾的上限;超过则硬 cancel。
	//
	// 为什么从 90s 提到 300s(2026-10-21 实测修正)：任务到点时可能同时有
	// **12 个 worker** 在跑(worker 数就是并发上限),每个都要走一遍 SDK 的
	// settlement(注入收尾词 + 禁 Bash + 写回成果 + 收尾总结)——那至少是
	// 1 轮 LLM 调用,而思考型模型(minimax-m3.1)一轮就要 30~60 秒。
	//
	// 实测线上任务 3：13:42:23 到点，13:43:53 就 drain 超时硬砍——90 秒里
	// 12 个 worker 只来得及各写回 1~3 条事实，正在写的成果直接丢了。
	// 收尾窗口必须按「并发 worker 数 × 单轮 LLM 耗时」来给，不能按单 worker 给。
	settleDrainGrace     = 300 * time.Second // 等在跑 worker 优雅收尾的上限;超过则硬 cancel
	deadlinePollInterval = 2 * time.Second   // deadline 未盖章/LLM 未就绪时的轮询间隔
	deadlineMaxSleep     = 30 * time.Second  // 单次最长睡眠(便于周期复查终态)
)

// ---------- settling 状态 ----------

func (e *Engine) isSettling(taskID string) bool {
	_, ok := e.settling.Load(taskID)
	return ok
}

// markSettling records the settle reason; returns true only for the first caller.
func (e *Engine) markSettling(taskID, reason string) bool {
	if reason == "" {
		reason = "timeout"
	}
	_, loaded := e.settling.LoadOrStore(taskID, reason)
	return !loaded
}

func (e *Engine) settleReason(taskID string) string {
	v, _ := e.settling.Load(taskID)
	s, _ := v.(string)
	return s
}

// ---------- 在跑计数(worker.Execute + planner.Plan),用于 drain ----------

func (e *Engine) inflightCounter(taskID string) *int64 {
	v, _ := e.inflight.LoadOrStore(taskID, new(int64))
	return v.(*int64)
}

// beginTaskOperation atomically registers a task-owned operation unless deletion
// has already installed its barrier. The delete handler can therefore wait for
// inflight==0 without a check-then-start race recreating files after cleanup.
func (e *Engine) beginTaskOperation(taskID string) bool {
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(taskID) {
		return false
	}
	atomic.AddInt64(e.inflightCounter(taskID), 1)
	return true
}

// decInflight 只减已存在的计数（内部版 v0.12.69 取长，批六 A6）：脱离 runtime
// waitgroup 的操作（bootstrap 目标拆解协程、人工消息直投、ManualFinishTask 收尾
// 协程等）收尾时递减的是同一个计数；StopTask 清理时不能 Delete 条目——否则
// 之后仍在跑的操作结束时 LoadOrStore 会新建计数再被减成 -1，让
// waitTaskQuiescent/inflightCount 永远等不到 0（甚至误判为有在跑）。
func (e *Engine) decInflight(taskID string) {
	if p, ok := e.inflight.Load(taskID); ok {
		atomic.AddInt64(p.(*int64), -1)
	}
}
func (e *Engine) inflightCount(taskID string) int64 {
	return atomic.LoadInt64(e.inflightCounter(taskID))
}

// ---------- deadline ----------

// taskDeadline returns the task's absolute deadline (unix). Prefers the in-process
// map (stamped this session); falls back to the DB-loaded value (restart), seeding
// the map. 0 = no timeout / not yet stamped.
func (e *Engine) taskDeadline(t *Task) int64 {
	if v, ok := e.deadline.Load(t.ID); ok {
		return v.(int64)
	}
	deadlineAt := t.lifecycleSnapshot().DeadlineAt
	if deadlineAt > 0 {
		e.deadline.Store(t.ID, deadlineAt)
		return deadlineAt
	}
	return 0
}

// resetTerminalRevival clears per-run state after PostgreSQL has atomically
// committed <terminal status> -> running and reset first_run_at/deadline_at.
// The configured TimeoutSeconds remains on Task, so the next real Planner/Worker
// run stamps a fresh full budget. coordStarted is reset because the coordinator
// that settled the previous run has already completed (or is in its final return
// path) — a revived task must get a live coordinator again, otherwise its new
// deadline would never be enforced.
//
// Covers every terminal status (timeout / done / failed), not just timeout:
// reviving a "done" task hours after its original deadline used to leave an
// expired deadline_at behind, and the restarted coordinator settled the revived
// task within seconds — silently swallowing the human follow-up intent (task 13,
// 2026-11-05: follow-up #7470 created 16:36:16, final wrap-up round 16:36:17).
func (e *Engine) resetTerminalRevival(taskID string) {
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.coordStarted.Delete(taskID)
	// plannerRound 是进程内累计计数器；复活任务若不清零，auto_finish_max_rounds
	// 会在复活第一轮立刻再次触发，把人工跟进秒收掉。
	e.plannerRound.Delete(taskID)
	// 轮数预算同理（批七 A14）：上一世「有产出则延长」攒出来的额度不能继承到
	// 复活后的新一世，否则复活任务多跑出一段用户没批的预算。
	e.roundsBudget.Delete(taskID)
	// task_progress.round_no 是上一世的规划轮号：复活后内存计数从 1 重新起，
	// 若不把它一并归零，RecordTaskProgress 的 round_no<=旧值 守卫会让 idle_rounds
	// 一直停在 0，auto_idle/auto_coverage 对复活任务静默失效一整个旧预算周期。
	if err := e.m.pg.ResetPlannerRoundForRevival(taskID); err != nil {
		log.Printf("[revival] task %s 重置 planner round 失败: %v", taskID, err)
	}
}

// stampFirstRun records first_run_at + deadline_at on the FIRST real run (LLM ready)
// of a timeout task, once per process. No-op when the task has no timeout.
func (e *Engine) stampFirstRun(t *Task) {
	if t.TimeoutSeconds <= 0 {
		return
	}
	if _, loaded := e.stamped.LoadOrStore(t.ID, true); loaded {
		return
	}
	dl, err := e.m.StampTaskFirstRun(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s 盖章 first_run 失败: %v", t.ID, err)
		e.stamped.Delete(t.ID) // 允许下次重试
		return
	}
	if dl > 0 {
		e.deadline.Store(t.ID, dl)
		log.Printf("[deadline] task %s 首次运行,截止于 %s", t.ID, time.Unix(dl, 0).Format("2006-01-02 15:04:05"))
	}
}

// clockCtx layers the task's TaskClock (absolute deadline) onto a run's context so
// worker/planner can clamp their wall-clock budget and pick per-run vs task-timeout
// wrap-up words. final marks the coordinator-driven terminal planner round.
func (e *Engine) clockCtx(base context.Context, t *Task, final bool, reason string) context.Context {
	dl := e.taskDeadline(t)
	if dl <= 0 && !final {
		return base // no timeout → unchanged behavior
	}
	return agent.WithTaskClock(base, agent.TaskClock{DeadlineUnix: dl, Final: final, FinalReason: reason, TotalSeconds: t.TimeoutSeconds})
}

// ---------- 协调器 ----------

// startDeadlineCoordinator launches the per-task deadline timer once (idempotent).
// Called from Run() and from the restart reload path, so non-active timeout tasks
// still get settled after their deadline even without live planner/worker loops.
func (e *Engine) startDeadlineCoordinator(ctx context.Context, t *Task) {
	if t == nil || t.TimeoutSeconds <= 0 {
		return
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.coordStarted.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	if rt == nil {
		e.coordStarted.Delete(t.ID)
		return
	}
	runTaskRoutine(rt, func(loopCtx context.Context) { e.deadlineCoordinator(loopCtx, t) })
}

// deadlineCoordinator waits until the task's absolute deadline, then runs the settle
// sequence. Absolute wall-clock: it keeps counting through pauses.
func (e *Engine) deadlineCoordinator(ctx context.Context, t *Task) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return // already finished (goals met / failed) — nothing to time out
		}
		dl := e.taskDeadline(t)
		if dl <= 0 {
			if sleepCtx(ctx, deadlinePollInterval) { // not yet stamped (task hasn't really run)
				return
			}
			continue
		}
		if remaining := time.Until(time.Unix(dl, 0)); remaining > 0 {
			nap := remaining
			if nap > deadlineMaxSleep {
				nap = deadlineMaxSleep
			}
			if sleepCtx(ctx, nap) {
				return
			}
			continue
		}
		e.settleTask(ctx, t)
		return
	}
}

// taskGoalProgress 返回本任务目标的达成数与总数（无目标时 0/0，视为无需证明）。
func taskGoalProgress(t *Task) (met, total int) {
	if t == nil || t.Store == nil {
		return 0, 0
	}
	goals, err := t.Store.ListByKind(db.KindGoal, 1000)
	if err != nil {
		return 0, 0
	}
	for _, g := range goals {
		total++
		if g.State == "met" {
			met++
		}
	}
	return met, total
}

// settleTerminalStatus 计算收尾终态。
//
// 语义：任务有目标时以**数据库里的达成情况**为准——目标全部 met 才是 done；
// 存在未 met 的目标（state=abandoned 按未达成计）时，无论收尾原因是什么
// （超时 / 自动空转 / 覆盖度 / 轮数上限），终态一律 timeout——UI 据此显示
// 「未完成」，而不是把做了一半的任务标成完成。无目标（totalGoals==0）的任务
// 沿用旧语义：由终局 planner 轮判定。
//
// 为什么不信 finalRoundMet（终局轮 planner 的返回值）：goal 的 met 只能由
// prove_goal 写入，是逐条证据留下的既成事实，且没有工具能把它改回去；而
// finalRoundMet 只表示「终局这一轮又调用了一次证明工具」。目标已全部 met 时
// 终局轮没有可证明的对象，planner 通常直接回「无需再证明」，此时
// finalRoundMet=false 并不提供任何相反证据，不能据此否定已成立的达成。
func settleTerminalStatus(metGoals, totalGoals int, reason string, finalRoundMet bool) string {
	if totalGoals > 0 {
		if metGoals >= totalGoals {
			return "done"
		}
		return "timeout"
	}
	if reason == "timeout" && !finalRoundMet {
		return "timeout"
	}
	// 预算耗尽按「未完成」落 timeout，即使没有目标——避免把预算中止显示成 done。
	if reason == "budget" && !finalRoundMet {
		return "timeout"
	}
	// 人工结束按「未完成」落 timeout（同预算口径），避免显示成 done。
	if reason == "manual_finish" && !finalRoundMet {
		return "timeout"
	}
	return "done"
}

// settleTask runs the ordered settle sequence once (§4 steps ①–⑥).
func (e *Engine) settleTask(ctx context.Context, t *Task) {
	e.settleTaskWithReason(ctx, t, "timeout", "到达任务超时上限")
}

// ManualFinishTask 由运营者显式结束任务（含自主推进且目标被外部条件永久阻塞的情况）。
// 目标未达成时按现有终态口径落 timeout（界面显示「未完成·已停止」），不伪造 goal met。
// 修复 autopilot + 无 deadline 目标被外部条件永久阻塞时的无限循环：planner 遵人工收尾
// 不再派意图，但 autopilot 看门狗仍每轮唤醒。settle 在后台执行（需要 drain 在跑 worker），
// 调用后返回即可轮询任务状态。（内部版 v0.12.66 取长，批四 P1）
func (e *Engine) ManualFinishTask(taskID, detail string) error {
	if e == nil || e.m == nil {
		return fmt.Errorf("引擎不可用")
	}
	t, ok := e.m.Task(taskID)
	if !ok || t == nil {
		return fmt.Errorf("任务不存在")
	}
	if isTerminalStatus(t.lifecycleSnapshot().Status) {
		return fmt.Errorf("任务已是终态，无需结束")
	}
	detail = strings.TrimSpace(detail)
	if detail == "" {
		detail = "人工结束任务"
	}
	go e.settleTaskWithReason(context.Background(), t, "manual_finish", detail)
	return nil
}

// settleTaskWithReason 是统一收尾入口。reason:
//   - timeout      任务绝对 deadline（终态按目标达成情况：全部 met→done，否则 timeout；
//     无目标任务由终局轮判定）
//   - goal_met     planner 明确判定目标达成且无在跑意图（不再跑终局轮，直接 done）
//   - auto_idle / auto_coverage / auto_rounds 程序化自动收尾（终态同样按目标达成情况判定）
func (e *Engine) settleTaskWithReason(ctx context.Context, t *Task, reason, detail string) {
	if !e.markSettling(t.ID, reason) {
		return
	}
	t.clearSettle()
	label := reason
	switch reason {
	case "timeout":
		label = "到达超时上限"
	case "goal_met":
		label = "planner 判定目标达成且无在跑意图"
	case "auto_idle", "auto_coverage", "auto_rounds":
		label = "自动收尾：" + detail
	case "budget":
		label = "任务预算耗尽：" + detail
	case "manual_finish":
		label = "人工结束任务"
	}
	log.Printf("[settle] task %s 进入收尾（%s）", t.ID, label)
	if reason != "timeout" {
		summary := fmt.Sprintf("自动收尾：%s", detail)
		if reason == "manual_finish" {
			summary = "人工结束任务：" + detail
		}
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
			Summary: summary})
	}
	// ④ 等在跑 worker/planner drain(在跑 run 因夹逼的 MaxDuration 自行进收尾);
	// 超过 grace 仍未清空 → 硬 cancel 该任务 exec ctx(settling-aware 分支正确归类)。
	// 非超时收尾：在跑 worker 没有自己的收尾阶段可依靠，先让它们进入「只写回、然后
	// 结束」（批七 A1，见 engine_settle.go）。必须排在 markSettling 之后：原因码已
	// 登记，晚于这里启动的 work 由 runIntent 复查 settling 自行置位。
	if wrapsRunningWorkers(reason) {
		if n := e.beginWorkerWrapUp(t, reason); n > 0 {
			log.Printf("[settle] task %s 已通知 %d 个在跑 worker 收尾写回", t.ID, n)
		}
	}
	hardStop := time.Now().Add(settleDrainGrace)
	for e.inflightCount(t.ID) > 0 {
		if time.Now().After(hardStop) {
			log.Printf("[settle] task %s drain 超时(%s),硬取消在跑 run", t.ID, settleDrainGrace)
			e.cancelExec(t.ID, agent.AbortSettleDrainTimeout)
			_ = sleepCtx(ctx, 3*time.Second) // 给 worker 分支一点时间落库/归类
			break
		}
		if sleepCtx(ctx, 500*time.Millisecond) {
			return // 引擎整体关停
		}
	}

	// ⑤ 终局一轮 planner。goal_met 已经是 planner 的最终判定，不再多跑一轮；
	// timeout 用超时收尾词，自动收尾用“按策略收尾”词。
	met := reason == "goal_met"
	// 预算收尾不再跑终局 planner：多跑一轮只会继续烧预算，且目标判定已无意义。
	if reason != "goal_met" && reason != "budget" && reason != "manual_finish" {
		met = e.runFinalPlannerRound(ctx, t, reason)
	}
	if !e.beginTaskOperation(t.ID) {
		// 删除屏障/并发操作挡住了终态落库。settling 已经置位（planner/worker 都已停止），
		// 若不清掉，删除 abort 回滚后任务会永久卡在 settling：planner 每轮直接 return、
		// worker 空转、deadline 协调器已退出，只能重启进程。清掉后下一轮可重新收尾。
		e.settling.Delete(t.ID)
		t.requestSettle(reason, detail) // 删除回滚后下一轮继续收尾，不能把触发丢掉
		log.Printf("[settle] task %s 落终态时被删除屏障挡住，已清除 settling 等待重试", t.ID)
		return
	}
	defer e.decInflight(t.ID)

	// ⑤′ 落终态前点名缺报告的漏洞（终局后不再派 worker，只能提示人补齐）。
	e.warnFindingsWithoutReport(t)

	// ⑥ 定终态(带守卫)：有目标时以数据库的达成情况为准（见 settleTerminalStatus）。
	// 红队版 v0.6.31 下放：自动收尾（idle/coverage/轮数）与 goal_met 在目标未达成时
	// 一律落 timeout，由界面显示「未完成·已停止」——旧的「自动收尾统一 done」正是
	// 「只做了一部分却显示完成」的来源。原因码随终态落库（批七 A10）：前端按它把
	// 「人工停止/轮数上限/预算耗尽」与真超时区分开。
	metGoals, totalGoals := taskGoalProgress(t)
	status := settleTerminalStatus(metGoals, totalGoals, reason, met)
	if status == "timeout" && metGoals < totalGoals {
		log.Printf("[settle] task %s 目标未全部达成(%d/%d)，终态记 timeout（未完成）而非 done", t.ID, metGoals, totalGoals)
	}
	won, err := e.m.SetTaskStatusGuardedReason(t.ID, status, reason)
	switch {
	case err != nil:
		// 终态写库失败：清掉 settling 并重新登记，避免任务永久卡在收尾中。
		e.settling.Delete(t.ID)
		t.requestSettle(reason, detail)
		log.Printf("[settle] task %s 落终态失败（已安排重试）: %v", t.ID, err)
	case won:
		log.Printf("[settle] task %s 收尾完成,终态=%s（%s）", t.ID, status, label)
		// 任务到终态后后台作业不应继续打目标（授权窗口结束）。
		if n := agent.KillJobsForTaskDir(filepath.Join(e.m.dir, "tasks", t.ID)); n > 0 {
			log.Printf("[settle] task %s 收尾时清理后台作业 %d 个", t.ID, n)
		}
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
			Summary: fmt.Sprintf("任务收尾完成：%s；终态 %s", label, status)})
	default:
		log.Printf("[settle] task %s 收尾时已是终态,保留原状态", t.ID)
	}
}

// runFinalPlannerRound drives exactly ONE terminal planner round with the
// task-timeout planner words (final goal judgment; no new intents). Waits for the
// LLM to be ready (bounded by ctx) so a completable task isn't mis-judged timeout.
func (e *Engine) runFinalPlannerRound(ctx context.Context, t *Task, reason string) (met bool) {
	if e.IsDeleting(t.ID) {
		return false
	}
	planner, _ := e.snapshotFor(t)
	waitDeadline := time.Now().Add(90 * time.Second)
	for planner == nil {
		if time.Now().After(waitDeadline) {
			// LLM 链不可用（provider 被禁用/配额耗尽）时不能无限等：任务会永远停在
			// settling（worker 不再领意图、planner 丢弃唤醒、终态永远不写）。按「终局
			// 判定不可得」处理，由调用方按 goal 实际达成情况落 timeout/done。
			log.Printf("[settle] task %s 等待终局 planner 超过 90s（LLM 不可用？），跳过终局判定", t.ID)
			return false
		}
		if sleepCtx(ctx, deadlinePollInterval) {
			return false
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return false
		}
		if e.IsDeleting(t.ID) {
			return false
		}
		planner, _ = e.snapshotFor(t)
	}
	// 独立 ctx(不挂 execCancel,避免 pause/硬 cancel 打断这最后一轮),带 Final 注入
	// 收尾词：timeout 用任务超时词，自动收尾用“按策略结束”词。
	fctx := e.clockCtx(ctx, t, true, reason)
	fctx = intercept.WithAutopilot(fctx, t.AutopilotEnabled) // 自主推进提示词尾巴（settle 轮）
	if !e.beginTaskOperation(t.ID) {
		return false
	}
	defer e.decInflight(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	summary := fmt.Sprintf("任务超时收尾·终局判定(第 %d 轮)", e.nextPlannerRound(t.ID))
	if reason != "timeout" {
		summary = fmt.Sprintf("自动收尾·终局判定(第 %d 轮，原因 %s)", e.nextPlannerRound(t.ID), reason)
	}
	e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round", Summary: summary})
	tTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	e.BeginLLMCall(t.ID)
	// 终局轮与普通规划轮同款墙钟护栏：fctx 是无 deadline 的 server 根 ctx，而
	// settleTask 在等这一步落终态——Plan 若卡死（上游半开连接/compactor 自死锁，
	// 两类都是线上发生过的事故），任务会永远停在 settling。超时=按「未达成」
	// 返回，走正常的超时收尾流程；卡死的 goroutine 泄漏是两害取其轻。
	roundCtx, roundCancel := context.WithTimeout(fctx, plannerRoundLimit())
	defer roundCancel()
	res := runPlannerRound(roundCtx, func(pctx context.Context) (bool, string, error) {
		return planner.Plan(pctx, tTaskID, e.m.assets, t.Store, t.Goal, t.drainTriggers(), emit)
	})
	e.EndLLMCall(t.ID)
	if res.err != nil && roundCtx.Err() != nil {
		log.Printf("[deadline] task %s 终局规划超时(%s)，按未达成继续收尾", t.ID, plannerRoundLimit())
		return false
	}
	if res.err != nil {
		log.Printf("[deadline] task %s 终局规划出错: %v", t.ID, res.err)
	} else if res.met {
		log.Printf("[deadline] task %s 终局判定目标达成: %s", t.ID, res.reason)
	}
	return res.met
}
