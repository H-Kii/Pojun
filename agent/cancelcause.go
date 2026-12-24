package agent

import (
	"context"
	"errors"
	"fmt"
)

// AbortCause names why an agent run's context was cancelled. Every cancellation
// site should attach one so the activity trace can report the real initiator.
type AbortCause struct {
	Code  string
	Short string
	Text  string
}

func (c *AbortCause) Error() string { return c.Text }

func cause(code, short, text string) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: text}
}

// Causef builds a cause that includes runtime-specific detail.
func Causef(code, short, format string, args ...any) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: fmt.Sprintf(format, args...)}
}

var (
	// Task-level execution context.
	AbortPausedByUser = cause("paused_by_user", "用户暂停了任务",
		"用户通过任务控制接口（POST /api/tasks/{id}/control，action=pause）暂停了任务。本次 Planner/Worker 运行被主动取消；运行中的意图会退回 frontier(open)，恢复任务后重新领取并从头执行")
	AbortPausedByOrchestrator = cause("paused_by_orchestrator", "编排 Agent 暂停了任务",
		"编排 Agent 调用了 pause_task 工具暂停本任务。本次 Planner/Worker 运行被主动取消；运行中的意图会退回 frontier(open)，恢复后重新执行")
	AbortTaskDeleted = cause("task_deleted", "任务被删除",
		"任务正在删除（DELETE /api/tasks/{id}），删除屏障已取消该任务正在运行的 Planner、Worker 和主 Agent；本次运行结果不会再被使用")
	// AbortPausedEgressUnreachable 是平台侧「目标连续不可达」熔断（v0.4.137 下放）：
	// 近窗口内全部目标请求都在连接阶段失败、没有任何成功请求时自动暂停，避免继续烧 token。
	AbortPausedEgressUnreachable = cause("paused_egress_unreachable", "目标连续不可达，平台自动暂停",
		"近 15 分钟内该任务的目标请求全部在连接阶段失败（timeout/refused/no route），没有任何成功请求，平台已自动暂停任务以避免继续消耗 token。已写入的事实、资产、漏洞与证据全部保留；更换出口或目标恢复后，在任务页点「继续」即可恢复")
	AbortPausedOnReload = cause("paused_on_reload", "后端恢复了任务的暂停状态",
		"后端启动时根据数据库中持久化的状态恢复了任务暂停。本次运行被取消；正常情况下恢复阶段没有正在运行的 Agent")
	AbortGoalMet = cause("goal_met", "规划者判定任务目标已达成",
		"规划者判定任务目标已达成并将任务置为 done，随后取消仍在运行的 Worker；这些意图会标记为 stopped，而不是失败")
	AbortSettleDrainTimeout = cause("settle_drain_timeout", "任务收尾的等待时间已用尽",
		"任务收尾时等待正在运行的 Worker 优雅收场，但 drain 宽限（5 分钟）仍不足，因此执行硬取消；意图会标记为 exhausted，收尾阶段已经写入的事实和资产会保留")
	// AbortTaskSettled（内部版 v0.12.71 取长，批七 A1）：任务因轮数/预算/人工结束而
	// 收尾，平台已要求本意图「只写回、然后结束」；它在收尾窗口内仍不结束（反复尝试
	// 新探测或一直读不写回），于是被提前取消。已写回的内容全部保留，意图记为
	// exhausted(task_settled)。
	AbortTaskSettled = cause("task_settled", "任务已收尾，本意图被结束",
		"任务进入收尾（达到最大规划轮数/预算用尽/人工结束），平台先要求本意图把已确认的结论写回；收尾窗口内它仍未结束，因此取消运行。已写入的事实、资产、漏洞与证据全部保留")

	// Per-work context.
	AbortIdleStop = cause("idle_stop", "无增量自动收场",
		"这条意图连续多轮没有任何写回（事实/资产/漏洞/证据），产出率已归零；系统先提示写回收手，提示后仍无写回，于是主动结束本轮。已写回的内容全部保留；意图记为 exhausted(idle_stop)，规划者据此判断该方向是否值得换角度续探")
	AbortKilledByPlanner = cause("killed_by_planner", "规划者终止了这条意图",
		"规划者调用 kill_work 主动终止了这条意图，通常表示方向跑偏或已无继续价值；意图会标记为 stopped，不会自动重新领取")
	AbortWorkPausedByUser = cause("work_paused_by_user", "用户暂停了这条 Worker 意图",
		"用户暂停了正在运行的 Worker。本次调用被取消，意图转为 paused；已经登记的意图、事实、漏洞和活动记录全部保留，恢复后从头重新执行")
	AbortWorkCancelledByUser = cause("work_cancelled_by_user", "用户删除了这条 Worker 意图",
		"用户删除了正在运行的 Worker。本次调用被取消；Worker 退出写入区后，服务端按用户选择的删除模式处理该意图——假删除仅标记为已删除并保留全部产出，真删除会级联移除该意图及仅由它支撑的下游节点")
	AbortWorkFinished = cause("work_finished", "Worker 已正常结束并释放 context",
		"Worker 已正常结束，引擎在 detachWork 中释放其 context 资源。这不是运行中断；若它出现在中断消息中，说明取消与收场事件发生了竞态")
	AbortPausedRaceGuard = cause("paused_race_guard", "任务暂停期间拒绝启动新运行",
		"任务处于暂停状态时，引擎拒绝发出新的执行 context，用于防止 claim 与暂停之间的竞态导致 Worker 继续启动；已领取的意图会退回 frontier")

	// Main Agent and standalone conversation contexts.
	AbortChatStoppedByUser = cause("chat_stopped_by_user", "用户停止了本轮对话",
		"用户点击了停止，主动中止本轮主 Agent 或会话 Agent 运行。已经产生的活动记录会保留，可以继续发送下一条消息")
	AbortChatPausedWithTask = cause("chat_paused_with_task", "任务暂停并中止了主 Agent 对话",
		"用户暂停任务时，正在运行的主 Agent 对话也被同步取消。已经产生的活动记录会保留；恢复任务后不会自动重放本轮消息")
	AbortChatTurnFinished = cause("chat_turn_finished", "本轮对话已正常结束并释放 context",
		"本轮对话已正常结束，服务端正在释放该轮 context 资源。这不是运行中断；若它出现在中断消息中，说明取消与收场事件发生了竞态")
	// AbortChatLoopGuard（批七 A12，内部版 v0.12.74 取长）：聊天会话里同一工具被
	// 近乎相同的参数连续调用达到硬阈值（典型：create_custom_tool 创建成功但本轮
	// 工具清单已固定，模型调用不到便误判失败反复重建——内部版任务 #111 实测 41 轮
	// 烧 113.8 万 input token）。平台中止本轮会话止损；活动记录保留，用户重新发
	// 消息即可继续。
	AbortChatLoopGuard = cause("chat_loop_guard", "平台检测到重复循环，中止了本轮对话",
		"同一工具被以几乎相同的参数连续调用多次（或同一确定性错误反复出现），平台已中止本轮对话以避免继续消耗额度。已产生的活动记录全部保留；这不是故障——请换一种方法、换参数，或向用户补充说明卡点后重新开始")

	// Process-level and per-run hard backstop.
	AbortShutdown = cause("shutdown", "后端进程正在关闭",
		"后端进程收到 SIGINT 或 SIGTERM，正在重启、更新或关闭。所有运行中的 Agent 会被取消；重启后残留的 running 意图会重置为 open 并重新执行")
	AbortRunHardTimeout = cause("run_hard_timeout", "单次运行的硬超时兜底已触发",
		"单次运行超过软墙钟预算及额外宽限，说明模型请求或某个工具长时间没有返回，导致正常的回合边界收尾无法执行。请重点检查中断前最后一个未返回的工具调用")
)

// AbortReason resolves the named cause attached to a cancelled run context.
func AbortReason(ctx context.Context) (code, short, text string, ok bool) {
	c := context.Cause(ctx)
	if c == nil {
		return "", "", "", false
	}
	var ac *AbortCause
	if errors.As(c, &ac) {
		return ac.Code, ac.Short, ac.Text, true
	}
	switch {
	case errors.Is(c, context.DeadlineExceeded):
		return "deadline_exceeded", "上游 context 到达 deadline",
			"上游 context 到达 deadline，但设置方没有通过 WithTimeoutCause 附加具名原因: " + c.Error(), true
	case errors.Is(c, context.Canceled):
		return "canceled_no_cause", "取消方未附加具名原因",
			"上游 context 被取消，但取消方没有通过 context.WithCancelCause 附加具名原因；请在 agent/cancelcause.go 登记原因并接入该取消点", true
	default:
		return "other", firstLine(c.Error(), 80), c.Error(), true
	}
}
