package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"

	"github.com/chu0119/pojun/db"
)

// decodeOptionalBody 解析「可选 body」：空 body / EOF 视为零值（finish 可不带 reason）。
// 真正的非法 JSON 仍然报 400。
func decodeOptionalBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.Body == nil {
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		if err.Error() == "EOF" {
			return true
		}
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return false
	}
	return true
}

// finishTaskManual 让运营者显式结束任务（含自主推进且目标被外部条件永久阻塞的情况）。
// 目标未达成时按既有口径落 timeout（界面显示「未完成·已停止」），不伪造 goal met。
// （内部版 v0.12.66 取长：人工结束任务收口，修复 autopilot 目标未达无限循环。）
func (s *Server) finishTaskManual(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, ok := s.m.Task(id)
	if !ok || t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if isTerminalStatus(t.lifecycleSnapshot().Status) {
		writeErr(w, 409, "任务已是终态，无需结束")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if !decodeOptionalBody(w, r, &req) {
		return
	}
	if err := s.engine.ManualFinishTask(t.ID, req.Reason); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	log.Printf("[task %s] 人工结束任务（manual_finish）", t.ID)
	writeJSON(w, 202, map[string]any{"ok": true, "status": "settling"})
}

// reopenTask 让运营者把终态任务恢复续跑（批七 A11，内部版 v0.12.72 取长）：不清进度、
// 不删漏洞/资产/图谱，走与 resume 相同的终态复活准入（超时与轮数预算重置、settling
// 内存态清空）。与 rerun 的区别：rerun 清空全部运行产物重来。终态意图不自动复活，
// 由 planner 重新派单。
func (s *Server) reopenTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, ok := s.m.Task(id)
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if !decodeOptionalBody(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeErr(w, http.StatusBadRequest, "恢复续跑会重置任务的超时与轮数预算并继续消耗模型额度，需传 confirm=true")
		return
	}
	if s.engine.isSettling(t.ID) {
		writeErr(w, http.StatusConflict, "任务正在收尾，等收尾完成后再恢复")
		return
	}
	lifecycle := t.lifecycleSnapshot()
	if !isTerminalStatus(lifecycle.Status) {
		writeErr(w, http.StatusConflict, "任务未处于终态，无需恢复续跑（运行中任务用暂停/继续）")
		return
	}
	if n, err := strconv.ParseInt(t.ID, 10, 64); err == nil {
		if err := s.m.pg.IncrementReopenCount(n); err != nil {
			log.Printf("[task] #%s reopen 计数写入失败: %v", t.ID, err)
		} else {
			t.updateLifecycle(func(state *taskLifecycleState) { state.ReopenCount++ })
		}
	}
	queued, err := s.admitTask(t, "resume")
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	s.engine.ForgetEgress(t.ID)
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("任务从终态（%s）恢复续跑：事实/漏洞/资产全部保留，超时与轮数预算已重置", lifecycle.Status)})
	status := "running"
	if queued {
		status = "queued"
	}
	log.Printf("[task] #%s 已从终态 %s 恢复续跑（%s）", t.ID, lifecycle.Status, status)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": status, "queued": queued})
}
