package server

import (
	"log"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

// 非超时收尾时，在跑 worker 的收场（内部版 v0.12.71 取长，批七 A1）。
//
// 超时收尾靠「run 的墙钟被任务 deadline 夹逼」让每个 worker 自己进 SDK 收尾；但
// 轮数上限 / 预算用尽 / 人工结束时，在跑 run 的预算往往还远没用完——没人告诉它
// 任务要结束了，它会一直探测到 drain 宽限（settleDrainGrace=5 分钟）耗尽被硬取消。
// 内部版任务 #110 实测：第 40 轮收尾，4 条在跑意图全部 exhausted/task_timeout 且零写回，
// 其中两条是补救「报告增量未落盘」的意图。
//
// 所以收尾一开始就做两件事：
//   - 给每条在跑 work 入队一条收尾指令（随下一次非写回工具调用送达）；
//   - 置位该 work 的收尾闸门：从下一次工具调用起，命令/探测类工具一律拦截，只放行
//     写回、落盘（Write/Edit）与只读工具。
//
// 模型无视指令时有界放弃（settleGateBlockCap / settleGateToolCap），不用等满宽限；
// 写回过的内容全部保留。
const (
	// settleGateBlockCap：收尾期第 N 次仍尝试命令/探测类工具时取消本 work。
	settleGateBlockCap = 6
	// settleGateToolCap：收尾期全部工具调用（含放行的只读/写回）达到 N 次时取消。
	// 写回是批量友好的（record_fact 一次 10 条），40 次足够落完一条深利用链的产出；
	// 而「一直读、不写回」的循环（任务 #110 的报告补写意图）会在这里被截断。
	settleGateToolCap = 40
)

// taskSettleGateText 是收尾期拦截命令/探测类工具时交回模型的拒绝原因。
const taskSettleGateText = "【任务收尾指令】任务正在收尾，命令与探测类工具已停用，不要再尝试。" +
	"现在只做收尾写回：把已经确认但还没写回的结论落库——探索结论/事实用 record_fact、" +
	"确认漏洞用 report_finding、新资产用 insert_assets；没交付的报告、PoC 或笔记用 Write " +
	"存进当前意图目录。**只写回已确认的**。写完后用一句话总结并结束；不写回等于这段工作全部丢失。"

// settleReasonText 把收尾原因码翻成给模型/日志看的一句话。
func settleReasonText(reason string) string {
	switch reason {
	case "auto_rounds":
		return "达到最大规划轮数"
	case "auto_idle":
		return "连续多轮无新增"
	case "auto_coverage":
		return "资产覆盖率达到设定阈值"
	case "budget":
		return "任务预算耗尽"
	case "manual_finish":
		return "人工结束任务"
	case "goal_met":
		return "任务目标已达成"
	case "timeout":
		return "到达任务超时上限"
	default:
		return reason
	}
}

// taskSettleWrapUpInstruction 是收尾开始时入队给在跑 worker 的指令。
func taskSettleWrapUpInstruction(reason string) string {
	return "【任务收尾指令】任务正在收尾（" + settleReasonText(reason) + "），最多再等 " +
		"约 " + itoaSeconds(settleDrainGrace) + " 秒。立即停止新的探测和命令，只做收尾：" +
		"把你已经确认但还没写回的结论落库——探索结论/事实用 record_fact、确认漏洞用 report_finding、" +
		"新资产用 insert_assets；没交付的报告、PoC 或笔记用 Write 存进当前意图目录。**只写回已确认的**。" +
		"写完后用一句话总结并结束；收尾期间命令与探测类工具不可用，不写回等于这段工作全部丢失。"
}

// itoaSeconds 把时长取整成秒的十进制字符串（只用于收尾指令文案）。
func itoaSeconds(d time.Duration) string {
	n := int64(d / time.Second)
	if n < 0 {
		n = 0
	}
	return strconv.FormatInt(n, 10)
}

// wrapsRunningWorkers 报告该收尾原因是否需要让在跑 worker 收场。超时收尾不需要
// （在跑 run 被 deadline 夹逼，自己进 SDK 收尾）；goal_met 由规划者立即取消在跑
// worker（见 handlePlannerRoundOutcome），不走这条。
func wrapsRunningWorkers(reason string) bool {
	return reason != "timeout" && reason != "goal_met"
}

// settleStopReason 给「因任务收尾被取消」的意图选原因码。轮数/预算/人工收尾不是
// 超时：写成 task_timeout 会让用户把「到轮数上限」读成「时间到了」。
func settleStopReason(settleReason string) string {
	if settleReason == "" || settleReason == "timeout" {
		return db.IntentStopTaskTimeout
	}
	return db.IntentStopTaskSettled
}

// isTaskSettledReason 判断终态原因是否为「任务收尾时被截断」。
func isTaskSettledReason(reason string) bool {
	return strings.HasPrefix(strings.TrimSpace(reason), db.IntentStopTaskSettled)
}

// settleGate 是 steerHooks 的任务收尾闸门（PreToolUse 调用，settleHard 已置位）。
// 上限判定对放行的工具同样生效——「一直读、不写回」每个工具都是放行的。
func (h steerHooks) settleGate(innerName, name string) (bool, string, []byte) {
	if h.settleTools != nil {
		h.settleTools.Add(1)
	}
	blockedTool := !agent.IsSettlementAllowedTool(innerName)
	if blockedTool && h.settleBlocked != nil {
		h.settleBlocked.Add(1)
	}
	var blocked, total int64
	if h.settleBlocked != nil {
		blocked = h.settleBlocked.Load()
	}
	if h.settleTools != nil {
		total = h.settleTools.Load()
	}
	if blocked >= settleGateBlockCap || total >= settleGateToolCap {
		if h.abortSettle != nil && (h.settleAborted == nil || h.settleAborted.CompareAndSwap(false, true)) {
			log.Printf("[work %s] 收尾期仍不结束（被拦 %d 次 / 工具 %d 次），取消本 work", h.label, blocked, total)
			h.abortSettle(agent.AbortTaskSettled)
		}
	}
	if !blockedTool {
		return false, "", nil
	}
	log.Printf("[work %s] 收尾拦截：%s（任务已在收尾，只写回不探测）", h.label, name)
	return true, taskSettleGateText, nil
}

// armWorkWrapUp 把 runIntent 建好的收尾闸门开关登记到这条 work 上。on=true 表示
// 登记时任务已经在收尾（收尾先于本 work 启动）：立即置位，否则它会带着完整能力
// 跑完整段 drain 宽限。
func (e *Engine) armWorkWrapUp(intentID int64, flag *atomic.Bool, on bool) {
	e.workMu.Lock()
	if run := e.work[intentID]; run != nil {
		run.setWrapUpFlag(flag)
	}
	e.workMu.Unlock()
	if on {
		flag.Store(true)
	}
}

// beginWorkerWrapUp 让任务下所有在跑 work 进入收场：入队收尾指令并置位闸门。
// 返回处理的 work 数。必须在 markSettling 之后调用——晚于它启动的 work 由
// runIntent 复查 settling 状态自行置位，早于它的在这里置位，两种顺序都不漏。
func (e *Engine) beginWorkerWrapUp(t *Task, reason string) int {
	type target struct {
		id  int64
		run *workExecution
	}
	e.workMu.Lock()
	targets := make([]target, 0, 4)
	for id, w := range e.work {
		if w != nil && w.taskID == t.ID {
			targets = append(targets, target{id: id, run: w})
		}
	}
	e.workMu.Unlock()
	msg := taskSettleWrapUpInstruction(reason)
	for _, tg := range targets {
		if err := e.SteerWork(tg.id, msg); err != nil {
			log.Printf("[settle] task %s 意图 #%d 收尾指令入队失败: %v", t.ID, tg.id, err)
		}
		tg.run.beginWrapUp()
	}
	return len(targets)
}
