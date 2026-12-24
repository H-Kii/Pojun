package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/chu0119/pojun/db"
)

// ── 批七 A10：终态原因入库 ────────────────────────────────────────────────────
// 未完成收尾（人工停止/轮数上限/预算耗尽）此前都被统一打成 timeout，前端只能显示
// 「已超时」。terminal_reason 列把真实原因持久化，前端按原因显示。

func newReopenTestServer(t *testing.T) (*Server, *Manager) {
	t.Helper()
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	td := tempDir(t)
	s := New(context.Background(), m, td, td, td)
	return s, m
}

func TestSetTerminalStatusGuardedRecordsReason(t *testing.T) {
	_, m := newReopenTestServer(t)
	pg := m.PG()
	task, err := pg.CreateTask("terminal reason test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.DeleteTask(task.ID) }()

	won, err := pg.SetTerminalStatusGuardedWithReason(task.ID, "timeout", "manual_finish")
	if err != nil || !won {
		t.Fatalf("guarded terminal write failed: won=%v err=%v", won, err)
	}
	got, err := pg.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "timeout" || got.TerminalReason != "manual_finish" {
		t.Fatalf("status=%s terminal_reason=%q，想要 timeout/manual_finish", got.Status, got.TerminalReason)
	}
	// 二次写不赢：终态原因保持第一个写者的值。
	if won2, _ := pg.SetTerminalStatusGuardedWithReason(task.ID, "done", "goal_met"); won2 {
		t.Fatal("第二个终态写者不应赢")
	}
	got2, _ := pg.GetTask(task.ID)
	if got2.Status != "timeout" || got2.TerminalReason != "manual_finish" {
		t.Fatalf("first writer must keep its verdict: status=%s reason=%q", got2.Status, got2.TerminalReason)
	}
	// 复活到非终态时清掉原因：下一轮收尾会重新写。
	if err := pg.SetStatus(task.ID, "paused"); err != nil {
		t.Fatal(err)
	}
	got3, _ := pg.GetTask(task.ID)
	if got3.TerminalReason != "" {
		t.Fatalf("非终态 SetStatus 必须清掉 terminal_reason，got %q", got3.TerminalReason)
	}
}

func TestSetTerminalStatusGuardedWithReasonRejectsUnknown(t *testing.T) {
	_, m := newReopenTestServer(t)
	pg := m.PG()
	task, err := pg.CreateTask("terminal reason unknown", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.DeleteTask(task.ID) }()

	if _, err := pg.SetTerminalStatusGuardedWithReason(task.ID, "timeout", "definitely-not-a-reason"); err == nil {
		t.Fatal("未知收尾原因码必须被拒绝（防任意文本灌进列）")
	}
	// 空原因按旧签名兼容。
	if _, err := pg.SetTerminalStatusGuardedWithReason(task.ID, "timeout", ""); err != nil {
		t.Fatalf("空原因应回退旧行为: %v", err)
	}
	if err := pg.IncrementReopenCount(task.ID); err != nil {
		t.Fatal(err)
	}
	if err := pg.IncrementReopenCount(task.ID); err != nil {
		t.Fatal(err)
	}
	got, _ := pg.GetTask(task.ID)
	if got.ReopenCount != 2 {
		t.Fatalf("reopen_count=%d want 2", got.ReopenCount)
	}
}

// ── 批七 A11：终态恢复续跑（reopen，不清进度）────────────────────────────────
// resume 只认 paused；rerun 清运行产物。reopen=第三条路：终态→running、
// 保留漏洞/事实/资产、清 settling 内存态，预算重置交给 admitTask(resume)。

func TestReopenTaskRouteRevivesTerminalTask(t *testing.T) {
	s, m := newReopenTestServer(t)
	task, err := m.CreateTaskWithOptions("reopen http", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskID := mustTaskID(t, task.ID)

	// 落终态（模拟「被显示成已超时」的任务）。Guarded 写入同步内存镜像，
	// lifecycle 快照直接可见。
	if _, err := m.SetTaskStatusGuarded(task.ID, "timeout"); err != nil {
		t.Fatalf("terminal write: %v", err)
	}
	cur, _ := m.Task(task.ID)
	if cur == nil || !isTerminalStatus(cur.lifecycleSnapshot().Status) {
		t.Fatalf("precondition: task should be terminal, got %+v", cur)
	}

	call := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/x/reopen", strings.NewReader(body))
		req.SetPathValue("id", i64s(taskID))
		rec := httptest.NewRecorder()
		s.reopenTask(rec, req)
		return rec
	}

	// 不带 confirm → 400（恢复续跑会重置预算并继续烧额度，必须显式确认）。
	if rec := call(`{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("reopen without confirm status=%d body=%s", rec.Code, rec.Body.String())
	}
	// 不存在的任务 → 404。
	req404 := httptest.NewRequest(http.MethodPost, "/api/tasks/x/reopen", strings.NewReader(`{}`))
	req404.SetPathValue("id", "999999999")
	rec404 := httptest.NewRecorder()
	s.reopenTask(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("reopen missing task status=%d body=%s", rec404.Code, rec404.Body.String())
	}
	// 带 confirm → 200 且任务回 running。
	rec := call(`{"confirm":true}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("reopen status=%d body=%s", rec.Code, rec.Body.String())
	}
	got, _ := m.Task(task.ID)
	if got == nil || got.lifecycleSnapshot().Status != "running" {
		t.Fatalf("task should be running after reopen: %+v", got)
	}
	// reopen 计数入库。
	dbTask, err := m.PG().GetTask(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if dbTask.ReopenCount != 1 {
		t.Fatalf("reopen_count=%d want 1", dbTask.ReopenCount)
	}
	// 再跑 → 已非终态 → 409。
	if rec := call(`{"confirm":true}`); rec.Code != http.StatusConflict {
		t.Fatalf("reopen of non-terminal status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestReopenKeepsFindingsAndResetsProgress(t *testing.T) {
	s, m := newReopenTestServer(t)
	task, err := m.CreateTaskWithOptions("reopen keeps work", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskID := mustTaskID(t, task.ID)

	// 写一条 finding（模拟收尾期已交付的成果）。
	fid, err := m.PG().AddFinding(taskID, 0, "reopen", "清理保留测试", "high", "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetTaskStatusGuarded(task.ID, "timeout"); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/tasks/x/reopen", strings.NewReader(`{"confirm":true}`))
	req.SetPathValue("id", i64s(taskID))
	rec := httptest.NewRecorder()
	s.reopenTask(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reopen status=%d body=%s", rec.Code, rec.Body.String())
	}

	// finding 保留——reopen 绝不能清成果。
	f, err := m.PG().GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("finding must survive reopen: %v", err)
	}
	// 状态确已回 running 且 completed_at 清空。
	got, err := m.PG().GetTask(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "running" || got.CompletedAt != nil {
		t.Fatalf("after reopen status=%s completed_at=%v", got.Status, got.CompletedAt)
	}
}
