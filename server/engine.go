package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/intercept"
	"github.com/jackc/pgx/v5/pgconn"
)

// isFKViolation reports whether err is a Postgres foreign-key violation (SQLSTATE
// 23503) — e.g. an activity insert whose exploration_id has no parent row.
func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// dropReason classifies why an activity write was dropped, so the log can be
// grouped/analysed by cause rather than by raw error text.
func dropReason(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503":
			return "fk_violation(23503,父exploration不存在)"
		case "23505":
			return "unique_violation(23505)"
		default:
			return "pg_error(" + pgErr.Code + ")"
		}
	}
	return "write_error"
}

// bumpDrop increments and returns the running count of dropped (unpersistable)
// activity records for a task. Concurrent planner + worker emits race here, so the
// counter is an atomic behind sync.Map. The count in the log shows loss scale at a
// glance instead of forcing a grep-and-count.
func (e *Engine) bumpDrop(taskID string) int64 {
	v, _ := e.dropCnt.LoadOrStore(taskID, new(int64))
	return atomic.AddInt64(v.(*int64), 1)
}

// preview collapses newlines and trims s to a short rune-safe snippet for one-line
// log output (avoids dumping a multi-KB summary/detail into the log).
func preview(s string, n int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

// model_error（provider/API 故障：LLM 层瞬时重试耗尽，或流已开始后中途断流）
// 收场的 work 不是「试过没做完」也不是真失败，而是外部抖动。默认把它当永久
// blocked 会白丢一条意图，所以这里对该终态额外重跑几次，每次之间退避一下，给
// provider 恢复的时间；重试期间若被暂停/终止/取消则立即让位给对应分支处理。
const (
	modelErrorRetries      = 2               // model_error 收场后额外重试的次数
	modelErrorRetryBackoff = 3 * time.Second // 每次重试前的退避
	workControlWaitTimeout = 30 * time.Second
)

var errWorkControlConflict = errors.New("work control conflict")

// retryableWorkerModelError excludes errors already handled by the task router.
// In particular, a quota error after partial streaming advances the task cursor
// for the next LLM call but must not replay this whole intent on the backup.
func retryableWorkerModelError(reason harness.TerminalReason, err error) bool {
	return reason == harness.ReasonModelError && !isTaskLLMRuntimeError(err)
}

// isTransientContextCanceled：worker run 以 err 携带 context canceled 收场、但任务级
// ctx 仍活着——取消发生在 run 内部（provider 流/内部子 ctx），不是用户暂停也不是
// planner kill。任务 5 实测 6 条意图以 blocked(error: context canceled) 白白收场全是
// 这种。与 model_error 同待遇：在 runIntent 的重试循环里退避重跑，重试耗尽才落
// blocked，一条内部取消不再白丢整条意图。
func isTransientContextCanceled(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "context canceled")
}

// Engine drives the event-driven exploration loop with real LLM agents
// (docs §4.3/§4.4): on asset/exploration-graph change (debounced) it wakes the
// planner, which reads the route, queries assets, judges goals and emits intents;
// N concurrent work agents claim intents and execute them. There is no
// simulation mode — an LLM provider is required. The planner/worker can be
// (re)installed at runtime (LLM configured from the UI); the loops always run
// but idle until an LLM is set.
type Engine struct {
	m        *Manager
	debounce time.Duration

	bc *Broadcaster // live activity pub/sub (SSE)

	// 目标连续不可达熔断（v0.12.18 下放 v0.4.137）：窗口观察器 + 平台自动暂停回调。
	egress    *egressBreaker
	autoPause func(*Task, error)

	started  sync.Map // taskID -> bool, so Run is idempotent per task
	lastAct  sync.Map // taskID -> int64 unix, last planner/worker activity (heartbeat)
	llmCalls sync.Map // taskID -> *int64, actual planner/worker/main-agent LLM calls
	paused   sync.Map // taskID -> bool, user-paused (planner + workers idle but loops alive)
	deleting sync.Map // taskID -> bool, delete barrier (no new task-owned writes)
	dropCnt  sync.Map // taskID -> *int64, running count of dropped (unpersistable) activity records
	// autoTrack: taskID -> *autopilotTrack，自主推进看门狗的内存状态。
	autoTrack sync.Map

	// deleteMu makes installing the delete barrier atomic with registering a new
	// task operation. Once BeginDelete returns, every admitted writer is reflected
	// in inflight and every later writer is rejected.
	deleteMu sync.RWMutex

	// Every long-lived task goroutine (planner, workers and deadline coordinator)
	// runs under one task-scoped context. Successful deletion cancels that context,
	// waits for all goroutines, then releases every task-level Engine reference.
	runtimeMu sync.Mutex
	runtimes  map[string]*taskRuntime

	// stopped rejects new task loops once StopAll begins; StopAll then cancels and
	// joins every runtime so no engine goroutine survives a Server.Shutdown call.
	stopped atomic.Bool
	// bg tracks engine-owned goroutines that are not task-scoped (the autopilot
	// watchdog); StopAll waits for them after the caller cancels the engine ctx.
	bg sync.WaitGroup

	// per-task execution context: each planner.Plan / worker.Execute runs under it,
	// so pausing can CANCEL an in-flight run (not just skip the next one). Recreated
	// on resume since cancelling is one-shot. Every cancellation carries a named
	// cause so the activity trace can identify the initiating control path.
	execMu     sync.Mutex
	execCancel map[string]context.CancelCauseFunc
	execCtx    map[string]context.Context

	// Per-work control lets the planner kill a worker and lets the UI pause/cancel
	// one intent without pausing the whole task. The done channel closes only after
	// runWorkerStep has stopped writing and committed its final state.
	workMu sync.Mutex
	work   map[int64]*workExecution

	// steerBox queues planner course-corrections for a running work (keyed by intent
	// id). The worker's PreToolUse hook drains it before its next tool call and hands
	// the message to the model (blocking that call) so it re-plans — no kill needed.
	steerMu  sync.Mutex
	steerBox map[int64][]string

	plannerRound sync.Map // taskID -> int, planner round counter (for UI round separators)

	// roundsBudget: taskID -> *roundsBudgetTracker，auto_finish_max_rounds 的
	// 「有产出则延长」预算（批七 A14，v0.12.71 取长）。进程内状态，随任务移除
	// （unregister 清理块）与终态复活（resetTerminalRevival）一并清理。
	roundsBudget sync.Map

	// 任务级超时(见 docs/任务级超时与收尾设计.md):
	settling     sync.Map // taskID -> bool, 任务已进入收尾时序(停止派/领新意图)
	deadline     sync.Map // taskID -> int64 unix, 绝对截止时刻(首次运行时盖章;0/缺省=不限)
	stamped      sync.Map // taskID -> bool, first_run_at 是否已盖章(本进程内只盖一次)
	inflight     sync.Map // taskID -> *int64, 在跑的 planner.Plan + worker.Execute 计数(用于 drain)
	coordStarted sync.Map // taskID -> bool, deadline 协调器是否已启动(Run/reload 去重)

	// resolve returns a task's dedicated planner/worker (wired by the server as the
	// authoritative task-router). nil,nil means this task is deliberately unavailable
	// (for example an exhausted failover chain) — there is no global-pair fallback.
	resolve              func(t *Task) (*agent.Planner, *agent.Worker)
	resolveAuthoritative bool
	// readiness reports whether a global LLM provider is configured — the signal behind
	// Ready()/the llm_configured indicator. Wired once at startup; nil → not ready.
	readiness func() bool
}

type taskRuntime struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type workExecution struct {
	cancel context.CancelCauseFunc
	done   chan error
	action string // user action: pause | cancel
	taskID string // owning task (constraint steering: SteerTaskWorkers broadcast)
	// wrapUp 是任务收尾闸门（批七 A1，见 engine_settle.go）：runIntent 建好钩子后
	// 登记，收尾时置位，让这条 work 从下一次工具调用起只写回/落盘。登记（worker
	// 协程）与置位（收尾协程）并发，登记还可能晚于置位——晚登记的一方由 runIntent
	// 复查 settling 状态补置位，所以用原子指针而不是在锁外读写字段。
	wrapUp atomic.Pointer[atomic.Bool]
}

// setWrapUpFlag 登记这条 work 的收尾闸门开关（runIntent 调用）。
func (w *workExecution) setWrapUpFlag(flag *atomic.Bool) { w.wrapUp.Store(flag) }

// beginWrapUp 置位收尾闸门；开关还没登记时是 no-op（由 runIntent 复查补置位）。
func (w *workExecution) beginWrapUp() {
	if flag := w.wrapUp.Load(); flag != nil {
		flag.Store(true)
	}
}

// EngineTaskSnapshot 是诊断包用的引擎运行态快照（只读，不读 DB、不发请求）。
type EngineTaskSnapshot struct {
	TaskID         string  `json:"task_id"`
	WorkersTarget  int64   `json:"workers_target"`
	Inflight       int64   `json:"inflight"`
	PlannerRound   int     `json:"planner_round"`
	RunningIntents []int64 `json:"running_intents"`
	Settling       bool    `json:"settling"`
	Paused         bool    `json:"paused"`
	Deleting       bool    `json:"deleting"`
	DeadlineUnix   int64   `json:"deadline_unix"`
}

// Snapshot 返回所有已启动任务的引擎内存态。锁顺序：先 runtimeMu 取任务集合，
// 再逐个读 sync.Map，避免与 kill/steer 长时间互斥。
func (e *Engine) Snapshot() []EngineTaskSnapshot {
	if e == nil {
		return nil
	}
	ids := make([]string, 0, 16)
	e.runtimeMu.Lock()
	for id := range e.runtimes {
		ids = append(ids, id)
	}
	e.runtimeMu.Unlock()
	sort.Strings(ids)
	out := make([]EngineTaskSnapshot, 0, len(ids))
	for _, id := range ids {
		s := EngineTaskSnapshot{TaskID: id}
		if v, ok := e.inflight.Load(id); ok {
			s.Inflight = atomic.LoadInt64(v.(*int64))
		}
		if v, ok := e.plannerRound.Load(id); ok {
			s.PlannerRound, _ = v.(int)
		}
		if v, ok := e.settling.Load(id); ok {
			s.Settling, _ = v.(bool)
		}
		if v, ok := e.paused.Load(id); ok {
			s.Paused, _ = v.(bool)
		}
		if v, ok := e.deleting.Load(id); ok {
			s.Deleting, _ = v.(bool)
		}
		if v, ok := e.deadline.Load(id); ok {
			s.DeadlineUnix, _ = v.(int64)
		}
		out = append(out, s)
	}
	return out
}

// nextPlannerRound returns the next planner round number for a task (1-based).
func (e *Engine) nextPlannerRound(taskID string) int {
	v, _ := e.plannerRound.LoadOrStore(taskID, 0)
	n := v.(int) + 1
	e.plannerRound.Store(taskID, n)
	return n
}

// Pause stops a task: marks it paused AND cancels any in-flight planner/worker run
// for it (a long worker.Execute would otherwise keep going until it finishes).
func (e *Engine) Pause(taskID string, cause error) {
	e.paused.Store(taskID, true)
	e.cancelExec(taskID, cause)
}

// BeginDelete installs an execution barrier before task data/files are removed.
// The temporary pause is not a user pause. The server serializes this transition
// with lifecycle admission and tells AbortDelete whether the persisted task is
// paused/queued if cleanup fails.
func (e *Engine) BeginDelete(taskID string) bool {
	e.deleteMu.Lock()
	if _, loaded := e.deleting.LoadOrStore(taskID, true); loaded {
		e.deleteMu.Unlock()
		return false
	}
	e.paused.Store(taskID, true)
	e.deleteMu.Unlock()
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	return true
}

func (e *Engine) AbortDelete(taskID string, keepPaused bool) {
	e.deleteMu.Lock()
	if !e.IsDeleting(taskID) {
		e.deleteMu.Unlock()
		return
	}
	e.deleting.Delete(taskID)
	if !keepPaused {
		e.paused.Delete(taskID)
	}
	e.deleteMu.Unlock()
	if !keepPaused && e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			t.Notify()
		}
	}
}

func (e *Engine) IsDeleting(taskID string) bool {
	_, ok := e.deleting.Load(taskID)
	return ok
}

// registerTaskRoutines reserves count goroutines in the task runtime. Callers
// hold deleteMu for reading so StopTask cannot race WaitGroup.Add with Wait.
// It returns nil after StopAll: the caller must then abandon the start.
func (e *Engine) registerTaskRoutines(parent context.Context, taskID string, count int) *taskRuntime {
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	if e.stopped.Load() {
		return nil
	}
	rt := e.runtimes[taskID]
	if rt == nil {
		ctx, cancel := context.WithCancel(parent)
		rt = &taskRuntime{ctx: ctx, cancel: cancel}
		e.runtimes[taskID] = rt
	}
	rt.wg.Add(count)
	return rt
}

func runTaskRoutine(rt *taskRuntime, fn func(context.Context)) {
	go func() {
		defer rt.wg.Done()
		fn(rt.ctx)
	}()
}

// StopTask permanently stops every long-lived goroutine and removes all Engine
// state for a successfully deleted task. The delete barrier remains installed
// until cleanup finishes, so no new task operation can race the teardown.
func (e *Engine) StopTask(taskID string) {
	// 删除/停止后作业不应继续打目标（作业进程跨 run 存活，必须显式收掉）。
	if e.m != nil {
		if n := agent.KillJobsForTaskDir(filepath.Join(e.m.dir, "tasks", taskID)); n > 0 {
			log.Printf("[engine] task %s 停止时清理后台作业 %d 个", taskID, n)
		}
	}
	e.deleteMu.Lock()
	e.deleting.Store(taskID, true)
	e.deleteMu.Unlock()

	e.cancelExec(taskID, agent.AbortTaskDeleted)
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	if rt != nil {
		rt.cancel()
	}
	e.runtimeMu.Unlock()
	if rt != nil {
		rt.wg.Wait()
	}

	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(agent.AbortTaskDeleted)
	}
	delete(e.execCancel, taskID)
	delete(e.execCtx, taskID)
	e.execMu.Unlock()

	e.runtimeMu.Lock()
	if e.runtimes[taskID] == rt {
		delete(e.runtimes, taskID)
	}
	e.runtimeMu.Unlock()

	e.started.Delete(taskID)
	e.lastAct.Delete(taskID)
	e.llmCalls.Delete(taskID)
	e.paused.Delete(taskID)
	e.dropCnt.Delete(taskID)
	e.plannerRound.Delete(taskID)
	e.roundsBudget.Delete(taskID)
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	// inflight 条目保留（内部版 v0.12.69 取长，批六 A6）：脱离 runtime waitgroup 的
	// 在跑操作（bootstrap/人工消息直投/ManualFinishTask 收尾协程）结束时仍会
	// decInflight——Delete 会让它们 LoadOrStore 新建计数再减成 -1，静默期误判。
	e.coordStarted.Delete(taskID)
	e.deleteMu.Lock()
	e.deleting.Delete(taskID)
	e.deleteMu.Unlock()
}

// cancelExec cancels a task's current per-task exec context (any in-flight
// planner.Plan / worker.Execute), if present. Shared by Pause and the settle
// sequence's hard-drain backstop.
func (e *Engine) cancelExec(taskID string, cause error) {
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	e.execMu.Unlock()
}

// Resume un-pauses a task and nudges a fresh planning round. The next exec under
// it gets a fresh (uncancelled) context.
func (e *Engine) Resume(t *Task) {
	// BeginDelete owns the pause barrier once deletion starts. A concurrent
	// resume must never clear it and let a planner/worker re-enter while cleanup
	// is waiting for task operations to drain.
	if t == nil {
		return
	}
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(t.ID) {
		return
	}
	e.paused.Delete(t.ID)
	// 暂停期间看门狗不更新 lastProgressAt；恢复时若保留旧值，下一个 tick 会把
	// 暂停时长算成「无进展」，立即误触发 stall_nudge 并推进 deadline 延长计数。
	// 恢复即重新计时。
	e.autoTrack.Delete(t.ID)
	t.Notify()
}

// execContextFor returns a live per-task context derived from parent, recreating
// it if a prior pause cancelled it.
func (e *Engine) execContextFor(parent context.Context, taskID string) context.Context {
	e.execMu.Lock()
	defer e.execMu.Unlock()
	if e.IsPaused(taskID) {
		// never hand out a live context while paused (guards the claim→Execute race)
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortPausedRaceGuard)
		return c
	}
	if c := e.execCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	c, cancel := context.WithCancelCause(parent)
	e.execCtx[taskID] = c
	e.execCancel[taskID] = cancel
	return c
}

// IsPaused reports whether a task is user-paused.
func (e *Engine) IsPaused(taskID string) bool {
	v, ok := e.paused.Load(taskID)
	return ok && v.(bool)
}

// Started reports whether the engine loops are running for a task.
func (e *Engine) Started(taskID string) bool {
	_, ok := e.started.Load(taskID)
	return ok
}

// LastActivity returns the unix time of the last planner/worker activity for a
// task (0 if none yet).
func (e *Engine) LastActivity(taskID string) int64 {
	if v, ok := e.lastAct.Load(taskID); ok {
		return v.(int64)
	}
	return 0
}

// BeginLLMCall/EndLLMCall track actual provider calls separately from the
// scheduler's task-operation counter. A task can have live loops while all of
// them are waiting for a trigger; that state must remain idle in the UI.
func (e *Engine) BeginLLMCall(taskID string) {
	v, _ := e.llmCalls.LoadOrStore(taskID, new(int64))
	atomic.AddInt64(v.(*int64), 1)
}

func (e *Engine) EndLLMCall(taskID string) {
	if v, ok := e.llmCalls.Load(taskID); ok {
		p := v.(*int64)
		if atomic.AddInt64(p, -1) <= 0 {
			atomic.StoreInt64(p, 0)
		}
	}
}

func (e *Engine) ActiveLLMCalls(taskID string) int64 {
	if v, ok := e.llmCalls.Load(taskID); ok {
		return atomic.LoadInt64(v.(*int64))
	}
	return 0
}

func (e *Engine) touch(taskID string) { e.lastAct.Store(taskID, time.Now().Unix()) }

// autoAttributeCompany 任务首次开跑时自动归属公司（v0.4.40）。
// 数据背景：companies 与 assets.company_id 都有归属，但任务的 company scope 全空
// ——任务在公司维度是「无主」的，无法按公司分组/汇报。
// 规则（保守）：范围内资产 100% 属于同一家公司，且该公司资产总量 ≤ 3×范围资产+20
// （说明公司≈该客户）才自动写 company scope 并快照资产；否则只写建议到活动流。
func (e *Engine) autoAttributeCompany(t *Task) {
	if e.m == nil || e.m.pg == nil {
		return
	}
	tid, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || tid <= 0 {
		return
	}
	has, err := e.m.pg.HasCompanyScope(tid)
	if err != nil || has {
		return
	}
	dist, total, err := e.m.pg.ScopeCompanyDistribution(tid)
	if err != nil || total == 0 {
		return
	}
	var cid int64
	others := 0
	for id, n := range dist {
		if id <= 0 || n == 0 {
			continue
		}
		if cid == 0 {
			cid = id
		} else if id != cid {
			others++
		}
	}
	if cid == 0 {
		return
	}
	if others == 0 {
		compTotal, err := e.m.pg.CompanyScopeAssetCount(cid)
		if err != nil {
			return
		}
		if compTotal <= 3*total+20 {
			reason := fmt.Sprintf("自动归属：任务范围内 %d 个资产全部属于该公司（公司现有资产 %d，已快照纳入范围；可在任务范围设置中撤销）", total, compTotal)
			if err := e.m.pg.AddCompanyScopeAuto(tid, cid, reason); err == nil {
				log.Printf("[task %s] 自动归属公司 #%d（scope 资产 %d，公司资产 %d）", t.ID, cid, total, compTotal)
				e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
					Summary: fmt.Sprintf("任务已自动归属到公司 #%d：范围内 %d 个资产全部属于该公司，其现有 %d 个资产已一并纳入测试范围；如需调整可在任务范围设置中撤销。", cid, total, compTotal)})
				return
			}
		}
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
			Summary: fmt.Sprintf("归属建议：范围内 %d 个资产全部属于公司 #%d，但该公司共有 %d 个资产（超出本任务范围较多）——如需一并测试，请在任务范围设置里手动关联该公司。", total, cid, compTotal)})
		return
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("归属提示：任务范围内资产分属多家公司（主要公司 #%d）。如需按公司组织任务，请在任务范围设置里关联对应企业。", cid)})
}

func NewEngine(m *Manager) *Engine {
	return &Engine{m: m, debounce: 800 * time.Millisecond, bc: NewBroadcaster(), egress: newEgressBreaker(),
		execCancel: map[string]context.CancelCauseFunc{}, execCtx: map[string]context.Context{},
		work: map[int64]*workExecution{}, steerBox: map[int64][]string{},
		runtimes: map[string]*taskRuntime{}}
}

// registerWork records the cancel for the work currently running intentID.
func (e *Engine) registerWork(intentID int64, taskID string, cancel context.CancelCauseFunc) {
	e.workMu.Lock()
	e.work[intentID] = &workExecution{cancel: cancel, done: make(chan error, 1), taskID: taskID}
	e.workMu.Unlock()
}

// SteerTaskWorkers queues msg to every running work of taskID (constraint changes:
// the worker delivers it before its next non-writeback tool call — no restart).
// Returns the number of running works the message was queued to.
func (e *Engine) SteerTaskWorkers(taskID string, msg string) int {
	if strings.TrimSpace(msg) == "" {
		return 0
	}
	e.workMu.Lock()
	var ids []int64
	for iid, wex := range e.work {
		if wex != nil && wex.taskID == taskID {
			ids = append(ids, iid)
		}
	}
	if len(ids) > 0 {
		e.steerMu.Lock()
		for _, iid := range ids {
			e.steerBox[iid] = append(e.steerBox[iid], msg)
		}
		e.steerMu.Unlock()
	}
	e.workMu.Unlock()
	return len(ids)
}

// detachWork removes the live control handle once Execute has returned. complete
// must be called after the final intent state write so a waiting cancel handler can
// safely delete the worker's blackboard output without racing a late write.
func (e *Engine) detachWork(intentID int64) (action string, complete func(error)) {
	e.workMu.Lock()
	run := e.work[intentID]
	if run != nil {
		delete(e.work, intentID)
		action = run.action
		run.cancel(agent.AbortWorkFinished) // release resources (no-op if already cancelled)
	}
	e.workMu.Unlock()
	e.steerMu.Lock()
	delete(e.steerBox, intentID) // drop any undelivered steering for a finished work
	e.steerMu.Unlock()
	if run == nil {
		return action, func(error) {}
	}
	return action, func(err error) { run.done <- err }
}

// ControlWork requests a user-visible pause or cancellation and waits until the
// worker has fully stopped writing. Cancellation cleanup is performed by the API
// handler after this returns; pause state is committed by runWorkerStep itself.
func (e *Engine) ControlWork(ctx context.Context, intentID int64, action string) error {
	if action != "pause" && action != "cancel" {
		return fmt.Errorf("unsupported work action %q", action)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 当前没有运行中的 work（可能已结束或未被领取）", errWorkControlConflict, intentID)
	}
	if run.action != "" {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 正在执行 %s 操作", errWorkControlConflict, intentID, run.action)
	}
	run.action = action
	done := run.done
	cause := error(agent.AbortWorkPausedByUser)
	if action == "cancel" {
		cause = agent.AbortWorkCancelledByUser
	}
	run.cancel(cause)
	e.workMu.Unlock()

	timer := time.NewTimer(workControlWaitTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("等待意图 %d %s 收尾: %w", intentID, action, ctx.Err())
	case <-timer.C:
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("等待意图 %d %s 收尾: %w", intentID, action, context.DeadlineExceeded)
	}
}

// releaseWorkControl drops only this caller's reservation after its wait is
// cancelled. The work context stays cancelled; runWorkerStep recognizes the
// named cancellation cause and settles the intent into the recoverable paused
// state even if the HTTP caller has gone away.
func (e *Engine) releaseWorkControl(intentID int64, run *workExecution, action string) {
	e.workMu.Lock()
	if current := e.work[intentID]; current == run && current.action == action {
		current.action = ""
	}
	e.workMu.Unlock()
}

// truncateStopReason keeps the stored reason short and single-line so the UI can
// show it in a tooltip without a wall of text.
func truncateStopReason(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	const max = 300
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// transitionIntentState atomically moves an intent from expected to state.
// 一次瞬时 PG 错误不能让终态落库变成孤儿：running 行会永远卡住任务收尾
// (HasActiveIntent 恒真、UI 暂停/删除 409、planner 也无法 retire)。重试 3 次，
// 覆盖 failover/连接重置/序列化冲突这类短故障；真正的状态冲突不重试。
func transitionIntentState(store *db.ExplorationStore, intentID int64, expected, state string) error {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		changed, err := store.CompareAndSetIntentState(intentID, expected, state)
		if err == nil {
			if changed {
				return nil
			}
			return fmt.Errorf("%w: 意图 %d 不再是 %s 状态", db.ErrIntentStateConflict, intentID, expected)
		}
		lastErr = err
		time.Sleep(time.Duration(attempt+1) * 100 * time.Millisecond)
	}
	return lastErr
}

// retryIntentTerminalAsync 为终态落库失败兜底：DB 短故障恢复后自动补写，
// 避免意图永久停在 running（HasActiveIntent 恒真、任务无法收尾、UI 也 409）。
// onDone 在补写成功后调用（可为 nil）；收尾判据的消费点靠它被重新唤醒。
func (e *Engine) retryIntentTerminalAsync(store *db.ExplorationStore, intentID int64, state, stopReason string, onDone func()) {
	go func() {
		for attempt := 0; attempt < 12; attempt++ {
			time.Sleep(5 * time.Second)
			err := transitionIntentState(store, intentID, "running", state)
			if err == nil {
				if stopReason != "" {
					_ = store.SetIntentStopReason(intentID, stopReason)
				}
				log.Printf("[worker] 意图 #%d 终态 %s 后台补写成功", intentID, state)
				if onDone != nil {
					onDone()
				}
				return
			}
			if errors.Is(err, db.ErrIntentStateConflict) {
				return // 已被其他路径改过状态，不再覆盖
			}
		}
		log.Printf("[worker] 意图 #%d 终态 %s 后台补写失败（已重试 12 次）", intentID, state)
	}()
}

// canceledByGoalMet 判断一次取消是否来自 planner 的 goal_met 收尾。
func canceledByGoalMet(ctx context.Context) bool {
	if ctx == nil || ctx.Err() == nil {
		return false
	}
	var abort *agent.AbortCause
	return errors.As(context.Cause(ctx), &abort) && abort.Code == "goal_met"
}

func addWriteCounts(dst, src agent.WriteCounts) agent.WriteCounts {
	dst.Facts += src.Facts
	dst.Assets += src.Assets
	dst.Findings += src.Findings
	return dst
}

// SteerWork queues a mid-run course-correction for the work running intentID (the
// planner's steer_work tool). The worker delivers it before its next tool call and
// re-plans — no kill. Errors if no work is currently running that intent.
func (e *Engine) SteerWork(intentID int64, msg string) error {
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("纠偏消息不能为空")
	}
	e.workMu.Lock()
	running := e.work[intentID] != nil
	e.workMu.Unlock()
	if !running {
		return fmt.Errorf("意图 %d 当前没有运行中的 work（可能已结束或未被领取）", intentID)
	}
	e.steerMu.Lock()
	e.steerBox[intentID] = append(e.steerBox[intentID], msg)
	e.steerMu.Unlock()
	return nil
}

// drainSteer pops the oldest queued steering message for intentID (FIFO), if any.
func (e *Engine) drainSteer(intentID int64) (string, bool) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	q := e.steerBox[intentID]
	if len(q) == 0 {
		return "", false
	}
	msg := q[0]
	if len(q) == 1 {
		delete(e.steerBox, intentID)
	} else {
		e.steerBox[intentID] = q[1:]
	}
	return msg, true
}

// steerHooks wraps the guard's hook runner so the planner can steer a running work:
// before each tool call it drains a queued course-correction (if any) and blocks the
// call, handing the message back to the model — which re-plans its next step instead
// of running the tool. No queued message → the guard behaves exactly as before.
// 它同时负责「空转回合」的续跑（Stop）与「重复调用」拦截（PreToolUse，v0.4.28）。
type steerHooks struct {
	inner harness.HookRunner
	drain func() (string, bool)
	// nudges 是本条意图已注入的空转续跑次数，上限 limit。指针:harness 持有的是
	// steerHooks 的值拷贝，计数必须共享同一份。
	nudges *atomic.Int64
	// limit 是空转续跑的次数上限，由 Engine.emptyTurnNudgeLimit() 从「空响应重试
	// 次数」解析而来。<=0 = 不介入(用户显式关掉了这层)。
	limit int
	// label 形如 "worker-1 · #42"，只用于日志。
	label string
	// repeats 是重复调用检测器（v0.4.28，PentAGI 机制自研）：同名工具+完全相同入参
	// 连续 ≥3 次即拦截回喂纠正提示；同一串最多拦 2 次后放行兜底。nil = 不介入。
	repeats *repeatTracker
	// budgetHard 是意图预算 hard 模式（v0.4.92）的置位标志：超预算后对非收尾工具
	// 一律拦截，只留 wrapup/写回类动作。nil = soft 模式或预算关闭。
	budgetHard    *atomic.Bool
	budgetLimit   int64
	budgetMinutes int
	// 任务收尾闸门（批七 A1，见 engine_settle.go）：settleHard 置位后只放行写回/
	// 落盘/只读工具；settleBlocked/settleTools 统计收尾期被拦与全部工具调用，越界
	// （模型无视指令）时经 abortSettle 取消本 work。nil = 未接入闸门。
	settleHard    *atomic.Bool
	settleBlocked *atomic.Int64
	settleTools   *atomic.Int64
	settleAborted *atomic.Bool
	abortSettle   func(error)
}

// 空转回合(只有思考、既无正文也无工具调用)续跑次数的默认值，与 SDK 空响应重试的
// 内置默认(norma/llm/openai.go 的 emptyResponseRetries)保持一致——两层共用同一个
// 旋钮，不配置时的行为也该对齐。解析见 Engine.emptyTurnNudgeLimit。
//
// 注意这个数是「一条意图的总量」，不是「连续几次」:harness 自身的 stopHookActive
// 已经限死了连续空转只推一次——推完那一轮若还是空转，Stop 钩子不会再被调到，run 直接
// 收场;只有真正发生过一次工具回合，配额才刷新(norma/harness/query.go:534)。所以这个
// 闸挡的是「工具 → 空转 → 推 → 工具 → 空转」这种病态循环，别让它把意图预算耗光。
const defaultEmptyTurnNudges = 2

// emptyTurnNudge 是空转回合注入的续跑指令。
//
// 这种回合在 harness 眼里是一次自然结束(stop_reason=end_turn 且无 tool_use)，五层
// LLM 重试一层都不适用——它不是错误，是模型「想完了但没动手」。SDK 的空响应重试也
// 够不着:它以「有没有 yield 过事件」判空，而思考增量本身就是事件(norma/llm/openai.go
// 的 SEThinkingDelta)，所以 thinking-only 不算空。何况那层是原样重发整个 prompt，
// 对这种由上下文形状决定的空转，重发只会让模型再想一遍。这里换成追加一条指令，让它
// 带着已经产出的思考继续，输入变了才有理由给出不同的行为。
const emptyTurnNudge = "【空转提醒】你上一轮只输出了思考过程，既没有给出正文回复，也没有调用任何工具，" +
	"这一轮等于没有产出。请直接执行你刚才想好的下一步：要么调用工具，要么给出结论文字。不要重复思考。"

// isThinkingOnlyTurn reports whether the latest assistant turn produced neither
// text nor a tool call — i.e. the model spent the whole round thinking.
func isThinkingOnlyTurn(messages []llm.Message) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		return strings.TrimSpace(m.Text()) == "" && len(m.ToolUses()) == 0
	}
	return false
}

func (h steerHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	// 重复调用检测（v0.4.28）：拦截优先级低于 steer 纠偏——先让排队的人类/规划者
	// 指令说话，再查重复。
	// 预算 hard 模式（v0.4.92）：置位后拦截一切非收尾工具，逼模型立即写回收尾。
	if h.budgetHard != nil && h.budgetHard.Load() && !agent.IsSettlementAllowedTool(name) {
		log.Printf("[work %s] 预算 hard 拦截：%s（非收尾工具）", h.label, name)
		return true, budgetHardBlockText(h.budgetLimit, h.budgetMinutes), nil
	}
	if h.repeats != nil {
		if streak, block := h.repeats.observe(name, input); block {
			log.Printf("[work %s] 重复调用拦截：%s 连续第 %d 次完全相同入参", h.label, name, streak)
			return true, repeatBlockText(streak), nil
		}
	}
	if msg, ok := h.drain(); ok {
		return true, "【规划者实时纠偏】" + msg +
			"\n（这是规划者对本意图的即时指令；本次工具调用未执行，请据此调整下一步。若与你当前打算冲突，以此为准。）", nil
	}
	// 任务收尾闸门（批七 A1，见 engine_settle.go）：排在纠偏投递之后——收尾开始时
	// 入队的收尾指令先随下一次非写回工具调用送达；之后命令/探测类工具一律拦截，
	// 写回/落盘/只读放行。模型无视指令（反复试探或一直读不写回）时有界取消。
	if h.settleHard != nil && h.settleHard.Load() {
		return h.settleGate(name, name)
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h steerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

// Stop 在 guard 原有语义之上补一层「空转回合」续跑:模型只输出了思考、既没给正文
// 也没调工具时，harness 会把它当成自然结束并以空 summary 收场(query.go 的
// ReasonCompleted + asst.Text())，一条本来还没做完的意图就这样断在半路。此时注入
// 一条续跑指令，让模型带着已有思考接着走。
func (h steerHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var (
		prevent  bool
		blocking []string
		msg      string
	)
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	// inner 已经决定硬停、或已经要注入自己的续跑消息 → 尊重它，不再叠加。
	// limit<=0 = 用户把「空响应重试次数」配成了 -1，即显式关掉这层。
	if prevent || len(blocking) > 0 || h.nudges == nil || h.limit <= 0 || !isThinkingOnlyTurn(messages) {
		return prevent, blocking, msg
	}
	// 任务收尾中（批七 A1）：模型想停就让它停——续跑会把「已经写完、准备结束」的
	// worker 再推回去调工具，白烧收尾窗口。
	if h.settleHard != nil && h.settleHard.Load() {
		return prevent, blocking, msg
	}
	n := h.nudges.Add(1)
	if n > int64(h.limit) {
		log.Printf("[work %s] 空转回合(仅思考、无正文无工具)已达续跑上限 %d，放行收场", h.label, h.limit)
		return prevent, blocking, msg
	}
	log.Printf("[work %s] 空转回合(仅思考、无正文无工具)，注入续跑指令 (%d/%d)", h.label, n, h.limit)
	return false, []string{emptyTurnNudge}, ""
}

// KillWork cancels the in-flight work running intentID (planner's kill_work tool).
// The work's agent-core session honors ctx cancellation and aborts promptly.
func (e *Engine) KillWork(intentID int64) error {
	e.workMu.Lock()
	run := e.work[intentID]
	e.workMu.Unlock()
	if run == nil {
		return fmt.Errorf("意图 %d 当前没有运行中的 work（可能已结束或未被领取）", intentID)
	}
	run.cancel(agent.AbortKilledByPlanner)
	return nil
}

// Broadcaster exposes the engine's live activity pub/sub (used by the SSE handler).
func (e *Engine) Broadcaster() *Broadcaster { return e.bc }

// emitActivity persists one captured step AND fans it out to live subscribers,
// from a single point so storage and the SSE stream never diverge.
func (e *Engine) emitActivity(t *Task, r db.Activity) db.Activity {
	id, err := e.appendActivity(t, r)
	if err != nil {
		// NO LONGER SILENT: dropping a record breaks command↔result pairing in the
		// trace — a tool_use whose tool_result was lost shows as "执行中" forever, and
		// a lost 'result'/'round' record leaves the session with no summary ("无总结").
		// Everything needed to分析根因 goes into ONE error-level line: reason class,
		// summary preview, running drop count for this task, and — on the FK case — a
		// live probe of WHY the parent exploration is unreachable.
		n := e.bumpDrop(t.ID)
		diag := ""
		// On the FK-parent failure (23503) probe the live DB so the log records WHY the
		// exploration is unreachable (row gone / wrong expID) instead of just that it is.
		if isFKViolation(err) {
			storeID := t.Store.ID()
			if exists, refs, maxID, dErr := e.m.pg.ExplorationDiag(storeID); dErr != nil {
				diag = fmt.Sprintf(" | FK诊断查询失败(store.expID=%d task.ExpID=%d): %v", storeID, t.ExpID, dErr)
			} else {
				diag = fmt.Sprintf(" | FK诊断: store.expID=%d task.ExpID=%d exploration存在=%v 引用它的task数=%d MAX(exploration.id)=%d",
					storeID, t.ExpID, exists, refs, maxID)
			}
		}
		log.Printf("[activity] task %s 丢弃活动记录(该任务累计第 %d 条) worker=%s kind=%s tool=%s tuid=%s reason=%s summary=%q: %v%s",
			t.ID, n, r.Worker, r.Kind, r.Tool, r.ToolUseID, dropReason(err), preview(r.Summary, 80), err, diag)
		e.touch(t.ID)
		return r
	}
	r.ID = id
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	e.bc.Publish(t.ID, r)
	e.touch(t.ID)
	// 目标连续不可达熔断（v0.12.18 下放 v0.4.137）：活动落库后观察窗口。
	e.observeEgress(t, r)
	return r
}

// observeEgress 在活动落库后运行「目标连续不可达」熔断（v0.12.18）：
// 连续连接失败且窗口内无成功请求时，先写红色告警，再自动暂停任务（保留产出）。
// 只消费 tool_use/tool_result，自己写出的 system/error 活动不会再次触发。
func (e *Engine) observeEgress(t *Task, r db.Activity) {
	if e == nil || e.egress == nil || t == nil {
		return
	}
	warn, pause := e.egress.observe(t.ID, r)
	if warn != nil {
		e.emitActivity(t, *warn)
	}
	if !pause || e.IsPaused(t.ID) {
		return
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "error", IsError: true,
		Summary: "近 15 分钟全部目标请求连接失败且没有任何成功请求：已暂时暂停任务以避免继续消耗 token；将按 5/15/30/60/120 分钟退避自动恢复重试。已写入的事实、资产、漏洞与证据全部保留，也可在任务页手动「继续」。"})
	if e.autoPause != nil {
		go e.autoPause(t, agent.AbortPausedEgressUnreachable)
		return
	}
	e.Pause(t.ID, agent.AbortPausedEgressUnreachable)
}

// SetAutoPause 装配「平台自动暂停」的落地回调：server 侧负责 DB 持久化、
// 取消在跑会话与补偿；engine 只在判定命中时调用。
func (e *Engine) SetAutoPause(fn func(*Task, error)) { e.autoPause = fn }

// ForgetEgress 清零指定任务的「连续不可达」窗口（自动恢复重试前调用）。
func (e *Engine) ForgetEgress(taskID string) {
	if e != nil && e.egress != nil {
		e.egress.forget(taskID)
	}
}

// EmitSystemActivity 供 server 侧写入一条系统活动（例如自动恢复说明）。
func (e *Engine) EmitSystemActivity(t *Task, summary string) {
	if e == nil || t == nil || strings.TrimSpace(summary) == "" {
		return
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
}

// appendActivity persists one activity row, retrying briefly on write failure.
// Concurrent planner + worker inserts into the same exploration's activity log
// occasionally fail; a couple of quick retries recover most. Crucially, every
// failure is now LOGGED (it used to be swallowed by an `if err == nil`), so the
// underlying DB error is finally visible for diagnosis.
func (e *Engine) appendActivity(t *Task, r db.Activity) (int64, error) {
	// 未装配存储的 Engine（单测里的规划收尾断言等）没有可写的 exploration。
	// 不在这里兜底会空指针 panic：emitActivity 的调用方假定任务一定来自 DB。
	if t == nil || t.Store == nil {
		return 0, errors.New("activity store 未就绪")
	}
	var id int64
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if id, err = t.Store.AppendActivity(r); err == nil {
			if attempt > 1 {
				log.Printf("[activity] task %s 写入第 %d 次重试成功 (worker=%s kind=%s tool=%s)",
					t.ID, attempt, r.Worker, r.Kind, r.Tool)
			}
			return id, nil
		}
		log.Printf("[activity] task %s 写入失败 (第 %d/3 次, worker=%s kind=%s tool=%s expID=%d): %v",
			t.ID, attempt, r.Worker, r.Kind, r.Tool, t.Store.ID(), err)
		time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
	}
	return 0, err
}

// SetReadiness wires the global "an LLM provider is configured" predicate (read by
// Ready() / the llm_configured indicator). Called once at startup.
func (e *Engine) SetReadiness(fn func() bool) { e.readiness = fn }

// SetAgentResolver installs a per-task planner/worker resolver (wired by the server).
// Called once at startup before any task loop runs, so no lock is needed on reads.
func (e *Engine) SetAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = false
}

// SetAuthoritativeAgentResolver installs a resolver whose nil result must not
// fall through to the global provider. Task-level failover chains use this so a
// fully exhausted chain cannot silently bypass its configured boundary.
func (e *Engine) SetAuthoritativeAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = true
}

// snapshotFor returns the planner/worker a task should run on, from the task-router
// resolver. nil,nil means the task is deliberately unavailable (e.g. an exhausted
// failover chain); there is no global-pair fallback.
func (e *Engine) snapshotFor(t *Task) (*agent.Planner, *agent.Worker) {
	if e.resolve != nil {
		p, w := e.resolve(t)
		if (p != nil && w != nil) || e.resolveAuthoritative {
			return p, w
		}
	}
	return nil, nil
}

// Ready reports whether a global LLM provider is configured (via the readiness
// predicate wired at startup).
func (e *Engine) Ready() bool {
	return e.readiness != nil && e.readiness()
}

// ReadyFor reports whether a specific task can resolve a planner/worker pair.
// An explicit task profile chain can be runnable even when no global default
// provider is configured, so task status must not rely on Ready alone.
func (e *Engine) ReadyFor(t *Task) bool {
	p, w := e.snapshotFor(t)
	return p != nil && w != nil
}

// Run starts the planner loop + N worker loops for a task. The loops always run
// but no-op until an LLM is configured (so a task created while idle picks up
// automatically once LLM is set from the UI).
func (e *Engine) Run(ctx context.Context, t *Task) {
	if e.stopped.Load() {
		return
	}
	workers := e.m.Workers()
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.started.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		t.Notify() // already running — just nudge a planning round
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1+workers)
	e.deleteMu.RUnlock()
	if rt == nil {
		e.started.Delete(t.ID)
		return
	}
	// created→running：任务真正开跑后状态列必须与事实一致（此前 bootstrap 准入不写
	// running，线上任务跑了数小时 DB 里仍是 created）。仅 created 时写，避免覆盖
	// paused/done 等状态。
	if t.Status == "created" {
		if err := e.m.SetTaskStatus(t.ID, "running"); err == nil {
			t.Status = "running"
		}
		// 任务归属公司（v0.4.40）：范围内资产 100% 属于同一家公司且公司资产规模同
		// 量级时，自动写 company scope 并快照资产；否则只在活动流里给出建议。
		e.autoAttributeCompany(t)
		// 开局窄面提示（v0.4.57 复盘）：范围内资产 <10 时提醒操作者预期。
		e.warnNarrowScope(t)
	}
	// 自主推进看门狗：全进程一个，跟随引擎 ctx 退出（每 60s 扫一次）。
	startAutopilotLoopOnce.Do(func() {
		e.bg.Add(1)
		go func() {
			defer e.bg.Done()
			e.startAutopilotLoop(ctx)
		}()
	})
	e.touch(t.ID)
	runTaskRoutine(rt, func(loopCtx context.Context) { e.plannerLoop(loopCtx, t) })
	for i := 0; i < workers; i++ {
		name := fmt.Sprintf("work#%d", i+1)
		runTaskRoutine(rt, func(loopCtx context.Context) { e.workerLoop(loopCtx, t, name) })
	}
	e.startDeadlineCoordinator(ctx, t) // 任务级超时定时器(仅 timeout>0;去重)
	// 仅在「完全没有活动意图(open+running)」时才 kick 首轮规划。带种子意图的任务:种子已
	// 是 open,或已被上面刚起的 worker 抢先 claim 成 running——两种都算「有活干」,一律跳过
	// 首轮 planner,worker 直接领种子意图开跑,跑完由 NotifyDone/心跳唤醒 planner。
	// ⚠️ 不能用 Frontier(只数 open):worker 领取(open→running)与本检查存在竞态,会误 kick。
	// 重启自动恢复时也可能只剩 running 意图,同样应跳过。
	if has, _ := t.Store.HasActiveIntent(); !has {
		t.Notify() // kick the first planning round (acted on once LLM is ready)
	}
}

// startAutopilotLoopOnce 保证全进程只有一个看门狗协程（首个任务 Run 时启动）。
var startAutopilotLoopOnce sync.Once

// StopAll stops every task-scoped loop and waits for it to return, and rejects
// any later Run. The parent context handed to Run must be canceled first —
// Server.Shutdown does — because the autopilot watchdog selects on it.
//
// Callers use this before removing the data directory: planner/worker loops
// write activity and evidence under it, so joining them is what makes shutdown
// race-free.
func (e *Engine) StopAll() {
	if e == nil {
		return
	}
	e.stopped.Store(true)
	e.runtimeMu.Lock()
	rts := make([]*taskRuntime, 0, len(e.runtimes))
	for _, rt := range e.runtimes {
		rt.cancel()
		rts = append(rts, rt)
	}
	e.runtimeMu.Unlock()
	for _, rt := range rts {
		rt.wg.Wait()
	}
	e.bg.Wait()
}

// plannerRoundTimeout 是**一轮规划**自身的墙钟上限（与任务 deadline 无关）。
//
// 为什么必须有（实测事故 2026-10-20 线上）：
//
//	planner 的 MaxDuration = clampMaxDuration(deadline, 0)，任务没有 deadline 时
//	就是 0 = 不限时；而 SDK 的 MaxDuration 只在轮边界检查、且只约束**工具执行**
//	（LLM 调用用的是无 deadline 的 l.ctx）。于是一次上游半开连接（连上了但
//	永不返回）就让 Plan() 永不返回。
//
//	而 runRound 是**串行**的：它没返回，后续所有唤醒（边沿 + 10 分钟心跳）就
//	全堵在里面出不来 → planner 永久哑火。
//
//	实测症状：14:30 启动后 planner 跑到 14:42（任务3）/ 15:45（任务4）就没再出
//	规划轮；worker 自己把剩余意图跑完（最后一个 exhausted 在 16:53）；此后 6
//	小时零规划轮、零新意图——「运行中 Worker」恒为 0，任务状态仍是 running
//	却什么都不干。重启服务立即恢复。
//
//	20 分钟的由来（v0.12.17 同步公开版）：实测一轮规划（1M 上下文 + 几十次工具
//	调用）3–5 分钟，20 分钟给四倍冗余；同时保证「上游卡死」最多浪费 20 分钟就
//	自愈，不会无限期哑火。15 分钟实测会被大上下文 + 慢网关的长尾规划轮误杀。
const plannerRoundTimeout = 20 * time.Minute

// plannerRoundTimeoutOverride 让测试能用秒级上限验证「规划轮卡住也不拖死
// planner 循环」。生产路径不设置它（保持 plannerRoundTimeout）。
var plannerRoundTimeoutOverride time.Duration

// plannerRoundLimit 返回本轮规划生效的墙钟上限。
func plannerRoundLimit() time.Duration {
	if plannerRoundTimeoutOverride > 0 {
		return plannerRoundTimeoutOverride
	}
	return plannerRoundTimeout
}

// plannerRoundOutcome 是一轮规划的结果。
type plannerRoundOutcome struct {
	met    bool
	reason string
	err    error
}

// runPlannerRound 在独立 goroutine 里跑一轮规划，并在 ctx 结束时**放弃这一轮**
// 而不是等它。
//
// 为什么不能直接调 Plan：Plan 可能卡在**任何**不响应 ctx 的地方——最隐蔽的是
// 死锁（死锁的 goroutine 永远不返回，ctx 取消对它无效）。而 planner 的
// runRound 是串行的：它不返回，后续所有唤醒（边沿 + 心跳）都堵在里面，
// planner 就永久哑火——服务还活着、任务状态还是 running、什么日志都没有。
//
// 实测（2026-10-21）：planner 哑火 1 小时 5 分钟，goroutine dump 显示它卡在
// agent/compaction.go 的自死锁上。当时给规划轮加的 15 分钟墙钟上限对它**完全
// 无效**（ctx 取消管不到死锁）。
//
// 放弃一轮的代价是那个 goroutine 泄漏（Go 无法杀死 goroutine）。相比「planner
// 永久失声」，泄漏一个 goroutine 是小得多的代价。
func runPlannerRound(ctx context.Context, plan func(context.Context) (bool, string, error)) plannerRoundOutcome {
	type result struct {
		met    bool
		reason string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		met, reason, err := plan(ctx)
		done <- result{met: met, reason: reason, err: err}
	}()
	select {
	case r := <-done:
		return plannerRoundOutcome{met: r.met, reason: r.reason, err: r.err}
	case <-ctx.Done():
		return plannerRoundOutcome{err: ctx.Err()}
	}
}

// plannerHeartbeatInterval 解析任务的 planner 心跳间隔。db.CreateTask 已归一
// (低于 600 一律抬到 600);这里再兜一次底,防内存态异常值。
func plannerHeartbeatInterval(t *Task) time.Duration {
	sec := t.PlanHeartbeatSeconds
	if sec < db.MinPlanHeartbeatSeconds { // 下限=默认=600(10min)
		sec = db.MinPlanHeartbeatSeconds
	}
	return time.Duration(sec) * time.Second
}

// resetPlannerTimer 安全重臂一个可能已触发的 Timer(标准 Stop→drain→Reset 模式)。
func resetPlannerTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

// warnNarrowScope 任务开局提示资产面宽窄（v0.4.57 复盘：任务 16/17 类薄面站点
// 完整跑完流程但产出有限——提前让操作者知道预期，好调整目标/预算/超时）。
// 只在 created→running 的首次启动时随 autoAttributeCompany 一起发一次。
func (e *Engine) warnNarrowScope(t *Task) {
	if e.m == nil || e.m.pg == nil || e.m.assets == nil {
		return
	}
	tid, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || tid <= 0 {
		return
	}
	cov, err := e.m.assets.TaskCoverageWithSources(tid)
	if err != nil || cov == nil || !cov.Enabled {
		return
	}
	if cov.Denominator == 0 || cov.Denominator >= 10 {
		return
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("开局提示：当前范围内仅 %d 个资产——资产面较窄，预期产出有限；可考虑扩大范围或调低该任务的预算/超时", cov.Denominator)})
}

// warnFindingsWithoutReport 在任务落终态前检查「已上报但详细报告为空」的漏洞。
// 终局之后不再派 worker，这些缺口只能提示人在漏洞页补齐——报告导出时一条
// 空报告漏洞会直接拉低交付质量（v0.4.56 复盘：12 个任务累计 7 条无报告漏洞）。
func (e *Engine) warnFindingsWithoutReport(t *Task) {
	if e.m == nil || e.m.pg == nil {
		return
	}
	// 注意：列表查询（findingSelectCols）为了性能不 SELECT report，
	// 所以列表结果里的 f.Report 恒为 ""。这里若继续用 ListFindingsPage 判空，
	// 已写好报告的漏洞也会被判成缺失 → 每个任务收尾都误报一条「缺少详细报告」
	//（实测 v0.4.123：8 条漏洞报告齐全仍报 5 条缺失）。改用专用查询判定。
	missing, err := e.m.pg.FindingsMissingReport(t.ID, 5)
	if err != nil {
		return
	}
	if len(missing) == 0 {
		return
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("收尾检查：%d 条漏洞缺少详细报告（%s…），可在漏洞页补齐后再导出", len(missing), strings.Join(missing, "、"))})
}

func (e *Engine) plannerLoop(ctx context.Context, t *Task) {
	interval := plannerHeartbeatInterval(t)
	// 心跳定时器在 loop 入口臂 = 从任务 start 计时:即使是跳过首轮 planner 的 seed 任务
	// (Run 里 frontier 非空不 kick 首轮)、这里一直阻塞,心跳也会在「任务 start + interval」
	// 触发第一轮规划。之后每次唤醒(边沿/心跳)都重臂 = 距上次任意规划触发的时长。
	heartbeat := time.NewTimer(interval)
	defer heartbeat.Stop()

	// runRound 跑一轮规划(含 debounce 合并 + 各 guard)。src 仅用于日志区分触发来源。
	runRound := func(src string) {
		// 有挂起收尾：先尝试收尾；未满足（goal_met 仍在跑意图）就等下一次唤醒，
		// 不再跑规划——否则 goal_met 之后又派新意图，任务永远停不下来。
		// 例外：用户刚新增目标/提示 → 撤销非硬上限的收尾并继续规划（max_rounds 是硬上限）。
		if reason, _ := t.peekSettle(); reason != "" {
			if suppressAutopilotSettle(t, reason) {
				// 自主推进：清掉挂起原因后**继续本轮规划**。这里绝不能 return——
				// 否则原因一直在、每次唤醒都走这个分支，planner 被永久卡死。
				t.clearSettle()
				log.Printf("[autopilot] task %s 忽略收尾判据 %s，继续规划", t.ID, reason)
				_ = e.m.pg.InsertAutopilotEvent(t.ID, "settle_suppressed", "自主推进：忽略 "+reason+" 收尾判据")
			} else if reason != "auto_rounds" && reason != "manual_finish" && t.hasPendingFreshDirection() {
				// manual_finish 是人工显式收口（批四 P1）：不允许被新方向重置，否则
				// 人工结束后任务又被 fresh direction 拉回规划、autopilot 无限循环重现。
				t.clearSettle()
				if err := e.m.pg.ResetTaskProgress(t.ID); err != nil {
					log.Printf("[auto-finish] task %s 新目标重置进度失败: %v", t.ID, err)
				}
			} else {
				e.maybePendingSettle(ctx, t)
				return
			}
		}
		// debounce: coalesce a burst of changes into one planning round
		timer := time.NewTimer(e.debounce)
	drain:
		for {
			select {
			case <-t.notify:
			case <-timer.C:
				break drain
			}
		}
		planner, _ := e.snapshotFor(t)
		if planner == nil {
			return // idle until LLM configured
		}
		if e.IsPaused(t.ID) {
			return // user-paused: don't plan
		}
		if e.IsDeleting(t.ID) {
			return
		}
		// terminal task (goals all met → done, or failed): the run is over. A
		// resume/nudge — e.g. auto-resume of the active task on restart — must NOT
		// re-plan (it would burn an LLM round and re-confirm a settled result).
		if isTerminalStatus(t.lifecycleSnapshot().Status) {
			return
		}
		// 任务级超时收尾中:丢弃普通唤醒——worker 收尾写回、Resume 的 Notify 都不再
		// 触发常规规划轮;终局那一轮由协调器(settleTask)直接驱动,不走这里。
		if e.isSettling(t.ID) {
			return
		}
		// 任务级预算（v0.4.101）：80% 注入收敛提醒；100% 直接收尾（不再跑终局 planner）。
		if e.enforceTaskBudget(t) {
			return
		}
		// goalless（人工直投）分支：任务已无 open 目标时 planner 不跑——跑了会重判
		// met→cancelExec 杀掉用户经主 agent 直投的意图。是否结束改由 frontier 决定：
		// 还有 open/running 意图 → 保持 running、静默等待；意图已全部跑干 → 落 done。
		// 整段纯 Go、不触发任何 LLM 调用，也不打规划轮 marker。
		if open, err := t.Store.HasOpenGoal(); err == nil && !open {
			// 自主推进：目标虽然全达成，但只要还有可干的事（未测资产/高危未闭环/上一波有
			// 新增事实），就先续杯加下一层目标、回到 planner——否则会走 goalless 分支直接
			// 落 done。
			if t.AutopilotEnabled() && e.maybeExtendAutopilot(t) {
				log.Printf("[autopilot] task %s 目标全达成但仍有活可干，自动续杯而非收工", t.ID)
				return
			}
			t.drainTriggers() // 丢弃累积的 done/finding 触发，避免 goalless 长会话里无界增长
			if active, err := t.Store.HasActiveIntent(); err == nil && !active {
				// 落 done 前点名缺报告的漏洞（见 warnFindingsWithoutReport）。
				e.warnFindingsWithoutReport(t)
				// 这条路径不走 settleTaskWithReason，此前只有 activity、没有进程日志：
				// 事后无法区分「任务为什么结束」。补一条，与 [settle] 日志对齐。
				log.Printf("[goalless] task %s 目标全达成且 frontier 已抽干，收尾落 done", t.ID)
				// frontier 抽干且无在跑意图 → 收尾。用 Guarded 版做 CAS，避免踩到并发的
				// pause/delete/超时收尾的状态转换。原因码 goal_met（批七 A10）。
				if won, err := e.m.SetTaskStatusGuardedReason(t.ID, "done", "goal_met"); err != nil {
					log.Printf("[goalless] task %s 收尾落 done 失败: %v", t.ID, err)
				} else if won {
					// 落 done 也是终态：后台作业（job_start 起的长扫描）不该在授权窗口
					// 外继续打目标。goalless 分支不走 settleTaskWithReason，必须单独清理。
					if n := agent.KillJobsForTaskDir(filepath.Join(e.m.dir, "tasks", t.ID)); n > 0 {
						log.Printf("[goalless] task %s 落 done 时清理后台作业 %d 个", t.ID, n)
					}
					e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
						Summary: "目标已全部达成，直投意图已执行完毕，任务结束"})
				}
			}
			return // goalless 分支永不进入 planner.Plan
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		defer e.decInflight(t.ID)
		e.stampFirstRun(t) // 首次真正规划 → 盖 first_run_at + 算 deadline(仅带 timeout 的任务)
		e.touch(t.ID)
		emit := func(r db.Activity) { e.emitActivity(t, r) }
		ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false, "") // cancellable by Pause; 带任务 deadline
		if ectx.Err() != nil || e.IsDeleting(t.ID) {
			return
		}
		// 规划轮自身的墙钟上限（与任务 deadline 无关）。
		//
		// 为什么必须有：planner 的 MaxDuration 来自 clampMaxDuration(deadline, 0)，
		// 任务没有 deadline 时它就是 0 = **不限时**；而 SDK 的 MaxDuration 只在
		// **轮边界**检查、且只约束**工具执行**——LLM 调用用的是无 deadline 的
		// l.ctx。一次上游半开连接（连接建立但永不返回）就会让 Plan() 永不返回，
		// runRound 永不结束，而 runRound 是**串行**的：后续所有唤醒（边沿 + 心跳）
		// 都堵在同一个 runRound 里出不来。
		//
		// 实测后果（线上 2026-10-20）：14:30 启动后 planner 跑到 14:42/15:45 就
		// 不再出规划轮，worker 自己把剩余意图跑完（最后一个 exhausted 在 16:53），
		// 此后 6 小时零规划轮、零新意图——「运行中 Worker」恒为 0，任务看着还在
		// running 却什么都不干。重启服务即恢复。
		//
		// 15 分钟的由来：实测一轮规划（1M 上下文 + 几十次工具调用）3–5 分钟；
		// 15 分钟给它三倍冗余，同时保证「上游卡死」最多浪费 15 分钟就能自愈，
		// 不会像之前那样无限期哑火。
		roundCtx, roundCancel := context.WithTimeout(ectx, plannerRoundLimit())
		defer roundCancel()
		log.Printf("[planner] task %s 规划中…(%s 触发)", t.ID, src)
		// round marker: each Plan() is one planner round; emit a boundary so the
		// UI can separate rounds in the transcript (kind='round').
		round := e.nextPlannerRound(t.ID)
		e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
			Summary: fmt.Sprintf("第 %d 轮规划", round)})
		// what fired this round (worker done / finding; may be several — debounce
		// coalesces a burst; empty for time/heartbeat wakes).
		triggers := t.drainTriggers()
		taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
		e.BeginLLMCall(t.ID)
		// Plan runs on its own goroutine so that NOTHING it can get stuck on can
		// stop the planner loop.
		//
		// Why this matters (2026-10-21 real incident): the planner went silent
		// for over an hour while the service kept running. The goroutine dump
		// showed it blocked on a self-deadlock inside the compactor
		// (agent/compaction.go: tryStart held c.mu and called a lock-taking
		// cooldownFor). A deadlocked goroutine never returns, so **ctx
		// cancellation cannot break it** — the wall-clock deadline below was
		// powerless against it, and the planner's serial runRound kept every
		// later wake-up (edge + heartbeat) stuck behind it.
		//
		// Selecting on the result channel means the loop gives up on a stuck
		// round after plannerRoundTimeout and keeps serving wake-ups. The stuck
		// goroutine leaks (Go cannot kill one), which is the lesser evil: one
		// leaked goroutine per stuck round versus a permanently mute planner.
		res := runPlannerRound(roundCtx, func(ctx context.Context) (bool, string, error) {
			return planner.Plan(ctx, taskIDInt, e.m.assets, t.Store, t.Goal, triggers, emit)
		})
		e.EndLLMCall(t.ID)
		e.handlePlannerRoundOutcome(t, int64(round), triggers, res, roundCtx, ectx)
		// 覆盖矩阵 / 纵深缺口提醒（v0.4.63）：提示词约束不住弱模型时，
		// 引擎侧确定性补一层。不要求本轮 res.err==nil——超时/模型故障时同样要提醒。
		if ectx.Err() == nil && !e.isSettling(t.ID) {
			e.nudgeCoverageGaps(t)
			e.nudgeDepthGaps(t)
		}
		e.touch(t.ID)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.notify:
			runRound("edge") // worker 结束 / finding / kill / resume / seed 首轮
			e.maybePendingSettle(ctx, t)
		case <-heartbeat.C:
			// 周期兜底:死锁兜底 + 唤醒去监督飞行中的 worker(steer/kill) + 周期复查。
			// 积压满时跳过纯心跳规划轮：再规划也只会被 add_intent 拒绝、白烧 token。
			// 边沿触发（worker 结束/finding）不受影响。
			if !e.intentBacklogFull(t) {
				runRound("heartbeat")
			}
			e.maybePendingSettle(ctx, t)
		}
		// 每次唤醒(边沿或心跳)后重臂心跳:任意规划触发都重算这段静置计时。
		resetPlannerTimer(heartbeat, interval)
	}
}

// handlePlannerRoundOutcome 处理一轮规划的结果：记录判定 → 登记收尾判据 →
// 取消在跑 worker。
//
// 这里的**顺序**是行为的一部分：cancelExec 取消的正是本轮 ectx（execContextFor
// 缓存的 per-task ctx），若先取消再检查 ectx.Err()，goal_met 分支的收尾判据对
// 本轮恒不可达——登记永远不成立，任务只能等心跳/超时才结束。提取成方法是为了
// 让这个顺序能被单测钉住（engine_settle_test.go）。
func (e *Engine) handlePlannerRoundOutcome(t *Task, round int64, triggers []agent.TriggerEvent, res plannerRoundOutcome, roundCtx, ectx context.Context) {
	switch {
	case res.err != nil && roundCtx.Err() != nil && ectx.Err() == nil:
		// 规划轮超时（本轮自身的墙钟上限到了，不是任务 deadline）。
		//
		// 这一支必须能走到：超时时本轮作废，runRound 正常结束，
		// planner 恢复响应——下次唤醒再规划一轮。**不能**让它走进下面的
		// "规划出错"分支后被静默吞掉，否则会退回「永久哑火」的旧症状。
		log.Printf("[planner] task %s 规划轮超时(%s)，本轮作废，等下次唤醒重试", t.ID, plannerRoundLimit())
		// 只写服务端日志时，用户只能看到「任务不动了」；把失败落到任务活动流，
		// 任务页能直接看到原因（v0.12.14 审计：规划失败不可见）。
		e.emitActivity(t, db.Activity{Worker: "planner", Kind: "error", IsError: true,
			Summary: fmt.Sprintf("规划轮超时（%s），本轮作废，等待下次唤醒重试", plannerRoundLimit())})
	case res.err != nil && ectx.Err() == nil:
		log.Printf("[planner] task %s 规划出错: %v", t.ID, res.err)
		e.emitActivity(t, db.Activity{Worker: "planner", Kind: "error", IsError: true,
			Summary: fmt.Sprintf("规划出错：%s", truncateRunes(res.err.Error(), 300))})
	case res.met:
		// 自主推进续杯：目标全部达成时先问一句「还有没有活可干」。有未测资产/
		// 高危漏洞且波次没用完 → 自动追加下一层目标，本轮不取消 worker、不
		// settle，当作「未完成」继续规划。
		if e.maybeExtendAutopilot(t) {
			res.met = false
			break
		}
		log.Printf("[planner] task %s 判定目标达成: %s", t.ID, res.reason)
	default:
		log.Printf("[planner] task %s 规划完成", t.ID)
	}
	// 自动收尾判定（v0.5.0）：只登记原因，真正 settle 由 plannerLoop 在本轮
	// inflight 释放后执行（避免 drain 等自己）。
	if res.err == nil && ectx.Err() == nil && !e.isSettling(t.ID) {
		if res.met {
			t.requestSettle("goal_met", "planner 判定目标达成")
		} else {
			e.recordAndEvaluateAutoFinish(t, round, triggers)
		}
	}
	// 任务已判完成 → 立刻取消在跑的 worker：它们手头的意图跑出来也没意义了。
	// 下一轮 worker 循环撞终态门就不再领新意图;被取消的这批走下方"任务已完成"分支
	// 归为 stopped(而非 blocked)。
	//
	// 必须排在 requestSettle 之后（见函数注释）。res.err==nil 沿用原 switch 的
	// 可达性条件：半成功的轮（prove_goal 已置位 GoalMet、随后 LLM/传输出错）
	// 不能拿来杀 worker。
	if res.met && res.err == nil {
		e.cancelExec(t.ID, agent.AbortGoalMet)
	}
}

func (e *Engine) workerLoop(ctx context.Context, t *Task, name string) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_, worker := e.snapshotFor(t)
		if worker == nil {
			if sleepCtx(ctx, 1500*time.Millisecond) {
				return
			}
			continue
		}
		if e.IsPaused(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // user-paused: don't claim/execute intents
		}
		if e.IsDeleting(t.ID) {
			return
		}
		if e.isSettling(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 任务超时收尾中:不再领新意图(在跑的自行收尾,协调器等其 drain)
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 任务已终态(done/failed/timeout):停止领取遗留意图,别在完成后空跑 frontier
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		claimed := e.runWorkerStep(ctx, t, name, worker)
		e.decInflight(t.ID)
		if !claimed && sleepCtx(ctx, 800*time.Millisecond) {
			return
		}
	}
}

// runWorkerStep claims one intent from the frontier and fully settles it via
// runIntent. Returns false when nothing was claimable. The pool worker loop is its
// only caller.
func (e *Engine) runWorkerStep(ctx context.Context, t *Task, name string, worker *agent.Worker) bool {
	intent := e.claimNext(t, name)
	if intent == nil {
		return false
	}
	log.Printf("[worker %s] task %s 领取意图 #%d", name, t.ID, intent.ID)
	return e.runIntent(ctx, t, name, worker, intent, "", "")
}

// runIntent executes and fully settles one already-claimed (state=running) intent.
// Both the pool worker loop (via runWorkerStep) and the human-message handler (via
// runDetachedIntent, a dedicated goroutine outside the worker pool) call it, so the
// execute/retry/state-write logic lives in exactly one place. A non-empty message
// is injected as this turn's input through ExecuteWithMessage; requestID keys the
// transcript marker that dedups re-injection across model_error retries. The caller
// must already hold one task-operation admission for the whole sequence so a delete
// cannot observe quiescence between the LLM return and the final DB writes.
func (e *Engine) runIntent(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, requestID, message string) bool {
	hasChatMessage := message != ""
	e.stampFirstRun(t) // 首次真正执行 → 盖 first_run_at + 算 deadline(仅带 timeout 的任务)
	e.touch(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false, "") // cancellable by Pause; 带任务 deadline
	if ectx.Err() != nil || e.IsDeleting(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 领取后回退失败: %v", name, t.ID, intent.ID, err)
			e.retryIntentTerminalAsync(t.Store, intent.ID, "open", "", t.Notify)
		}
		return true
	}
	// per-work child context so the planner's kill_work can stop just this work.
	workCtx, workCancel := context.WithCancelCause(ectx)
	e.registerWork(intent.ID, t.ID, workCancel)
	// wrap the guard hooks so steer_work can inject a mid-run course-correction
	// for THIS intent (drained before the worker's next tool call).
	iid := intent.ID
	taskEmit := func(a db.Activity) {
		nid := iid
		a.NodeID, a.Worker = &nid, name
		emit(a)
	}
	label := fmt.Sprintf("%s · #%d", name, iid)
	workCtx = intercept.WithTaskContext(workCtx, t.ID, label, taskEmit)
	workCtx = intercept.WithAutopilot(workCtx, t.AutopilotEnabled) // 自主推进提示词尾巴（worker）
	// 意图级软预算（v0.4.28）：usage 活动的累计 token 到顶 → steer 注入收尾提醒（软的，
	// 不杀进程，一次为准）；重复调用检测器挂进 steerHooks。两者都可经 settings 关闭/调整。
	runStart := time.Now()                  // 意图墙钟起点（跨 model_error 重试累计，结算时落 payload）
	budgetCfg := intentBudgetFromPG(e.m.pg) // 每意图读一次（v0.4.28 口径，settings 即时生效）
	budgetHard := &atomic.Bool{}            // hard 模式置位（v0.4.92）：watcher 与 steerHooks 共享
	if bw := intentBudgetWatcher(budgetCfg, func(msg string) error {
		return e.SteerWork(iid, msg)
	}, label, runStart, func() { budgetHard.Store(true) }); bw != nil {
		inner := emit
		emit = func(a db.Activity) {
			bw(a)
			inner(a)
		}
	}
	// 回合提醒（内部版 v0.12.71 取长，批七 A2）：即使 relentless 关了 token/分钟软预算，
	// maxTurns 仍是 SDK 的硬收尾边界——中途连续零写回 → 提醒「先写回再继续」，
	// 临近上限（约 92%）才提醒收尾。详见 turnBudgetWatcher。
	if worker != nil {
		if tw := turnBudgetWatcher(worker.MaxTurns(), func(msg string) error {
			return e.SteerWork(iid, msg)
		}, label); tw != nil {
			inner := emit
			emit = func(a db.Activity) {
				tw(a)
				inner(a)
			}
		}
	}
	// 证据回验台账 + 注入告警（v0.4.29，P0b #2/#4）：tool_result 的 Detail 就是模型
	// 实际看到的回显文本（已过 SDK 落盘截断）——台账收集它供 report_finding 逐字核对；
	// 命中高精度注入特征时经 steer 通道在下一次工具调用前提醒「当数据不当指令」。
	ledger := agent.NewToolOutputLedger()
	workCtx = agent.WithToolOutputs(workCtx, ledger, evidenceVerifyModeFromPG(e.m.pg))
	if injectionGuardFromPG(e.m.pg) {
		var injAlerts atomic.Int64
		inner := emit
		emit = func(a db.Activity) {
			if a.Kind == "tool_result" && a.Detail != "" {
				ledger.Add(a.Detail)
				if pat := scanInjection(a.Detail); pat != "" && injAlerts.Add(1) <= 3 {
					if err := e.SteerWork(iid, injectionAlertText(pat)); err != nil {
						log.Printf("[injection %s] 告警入队失败: %v", label, err)
					} else {
						log.Printf("[injection %s] 工具输出命中注入特征 %q，已提醒模型按数据处理", label, pat)
					}
				}
			}
			inner(a)
		}
	} else {
		inner := emit
		emit = func(a db.Activity) {
			if a.Kind == "tool_result" && a.Detail != "" {
				ledger.Add(a.Detail)
			}
			inner(a)
		}
	}
	// nudges 有意建在 model_error 重跑循环之外:空转续跑的上限是「这条意图」的总量，
	// 重跑一轮不该把额度清零重来。
	hooks := steerHooks{
		inner:   t.Guard.Hooks(),
		drain:   func() (string, bool) { return e.drainSteer(iid) },
		nudges:  &atomic.Int64{},
		limit:   e.emptyTurnNudgeLimit(),
		label:   label,
		repeats: newRepeatTracker(),
	}
	if budgetCfg.HardMode {
		hooks.budgetHard, hooks.budgetLimit, hooks.budgetMinutes = budgetHard, budgetCfg.Tokens, budgetCfg.Minutes
	}
	// 任务收尾闸门（批七 A1，见 engine_settle.go）：登记到本 work。本 work 晚于收尾
	// 启动时（收尾的 beginWorkerWrapUp 还登记不到它）立即置位，否则它会带着完整能力
	// 跑完整段 drain 宽限。
	settleHard := &atomic.Bool{}
	hooks.settleHard, hooks.settleBlocked, hooks.settleTools = settleHard, &atomic.Int64{}, &atomic.Int64{}
	hooks.settleAborted, hooks.abortSettle = &atomic.Bool{}, workCancel
	e.armWorkWrapUp(iid, settleHard, e.isSettling(t.ID) && wrapsRunningWorkers(e.settleReason(t.ID)))
	wTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	e.BeginLLMCall(t.ID)
	var reason harness.TerminalReason
	var wrote agent.WriteCounts
	var err error
	// 每次 Execute 都是一个新 ToolSet，返回值只反映那一次；跨重试必须累加，
	// 否则首轮写回 4 条 fact、重试轮 0 条时最终记成「零写回」，日志/复盘全错。
	accWrote := func(w agent.WriteCounts) { wrote = addWriteCounts(wrote, w) }
	var w agent.WriteCounts
	if hasChatMessage {
		reason, w, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message, workCancel)
	} else {
		reason, w, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, workCancel)
	}
	accWrote(w)
	e.EndLLMCall(t.ID)
	// model_error 收场 → 额外重跑几次（退避后再试）。仅在意图仍属本 work、任务
	// 未暂停/未终止/未取消【且未进入收尾】时重试；否则让位给对应分支处理(收尾期不
	// 再重试,避免退避挤占其他 worker 的优雅收尾窗口)。
	maxRetries, retryBackoff := e.modelErrorRetryPolicy()
	for attempt := 1; attempt <= maxRetries &&
		(retryableWorkerModelError(reason, err) || isTransientContextCanceled(err)) &&
		workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID); attempt++ {
		log.Printf("[worker %s] task %s 意图 #%d 瞬时故障收场(%v)，%v 后重试 (%d/%d)",
			name, t.ID, intent.ID, preview(fmt.Sprint(err), 80), retryBackoff, attempt, maxRetries)
		if sleepCtx(workCtx, retryBackoff) {
			break // 退避期间被取消（终止/暂停）→ 交给下方分支处理
		}
		e.BeginLLMCall(t.ID)
		var rw agent.WriteCounts
		if hasChatMessage {
			reason, rw, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message, workCancel)
		} else {
			reason, rw, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, workCancel)
		}
		accWrote(rw)
		e.EndLLMCall(t.ID)
	}
	// Capture kill state before detachWork cancels workCtx. kill = this work's
	// ctx was cancelled (planner kill_work) while the TASK ctx kept running; a
	// pause cancels the task ctx (ectx) instead. Checking workCtx.Err() AFTER
	// unregister would always be true (unregister cancels it) → every completed
	// work would be wrongly marked stopped.
	workCause := context.Cause(workCtx)
	// idle-stop 是自己收场，不是 planner 终止——排除后走下方 exhausted 分流。
	killed := workCtx.Err() != nil && ectx.Err() == nil && !errors.Is(workCause, agent.AbortIdleStop)
	action, completeWork := e.detachWork(intent.ID)
	// A caller may stop waiting and release its in-memory reservation before the
	// agent honors cancellation. The named context cause remains authoritative and
	// still settles the stopped run into a recoverable state.
	if action == "" {
		switch {
		case errors.Is(workCause, agent.AbortWorkPausedByUser):
			action = "pause"
		case errors.Is(workCause, agent.AbortWorkCancelledByUser):
			action = "cancel"
		}
	}
	var controlErr error
	defer func() { completeWork(controlErr) }()
	if action == "pause" {
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 暂停状态落库失败: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s 意图 #%d 已暂停", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	if action == "cancel" {
		// Park the stopped run in paused before handing cleanup to the API. If the
		// request disconnects after cancellation, the intent remains recoverable and
		// a later cancel can finish cleanup instead of leaving a phantom running row.
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 取消栅栏落库失败: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s 意图 #%d 已停止，等待取消清理", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// if a pause cancelled this run mid-flight, return the intent to the frontier
	// so it is re-claimed on resume — the worker will resume the prior LLM
	// conversation from its transcript instead of restarting from scratch.
	if ectx.Err() != nil && taskExecutionPaused(context.Cause(ectx)) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 任务暂停回退失败: %v", name, t.ID, intent.ID, err)
			e.retryIntentTerminalAsync(t.Store, intent.ID, "open", "", t.Notify)
		}
		return true
	}
	// 任务收尾闸门取消了本 run（批七 A1：收尾窗口内仍不结束，反复试探或一直读不
	// 写回）→ exhausted(task_settled)。不是 killed（规划者主动终止）、也不是 blocked：
	// 方向是被任务收尾截断的，已写回内容保留。
	var settledAbort *agent.AbortCause
	if ectx.Err() != nil && errors.As(context.Cause(ectx), &settledAbort) && settledAbort.Code == agent.AbortTaskSettled.Code {
		if err := transitionIntentState(t.Store, intent.ID, "running", "exhausted"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 收尾取消状态落库失败（安排后台重试）: %v", name, t.ID, intent.ID, err)
			e.retryIntentTerminalAsync(t.Store, intent.ID, "exhausted", db.IntentStopTaskSettled, t.Notify)
		} else {
			_ = t.Store.SetIntentStopReason(intent.ID, db.IntentStopTaskSettled)
		}
		log.Printf("[worker %s] task %s 意图 #%d 收尾窗口内未自行结束，已取消(exhausted/task_settled)，写回 %s", name, t.ID, intent.ID, wrote)
		e.touch(t.ID)
		t.Notify()
		return true
	}
	// 任务收尾的硬兜底 cancel(非 pause、非 kill)取消了本 run → 归为 exhausted(已收尾),
	// 不要误标 blocked。此时 worker 通常已在 settlement 阶段把结果写回。原因码按收尾
	// 原因区分：超时收尾是 task_timeout，轮数/预算/人工收尾是 task_settled（批七 A1）。
	if ectx.Err() != nil && e.isSettling(t.ID) {
		stopReason := settleStopReason(e.settleReason(t.ID))
		if err := transitionIntentState(t.Store, intent.ID, "running", "exhausted"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 收尾状态落库失败: %v", name, t.ID, intent.ID, err)
		} else {
			_ = t.Store.SetIntentStopReason(intent.ID, stopReason)
		}
		log.Printf("[worker %s] task %s 意图 #%d 因任务收尾结束(exhausted/%s)，写回 %s", name, t.ID, intent.ID, stopReason, wrote)
		e.touch(t.ID)
		return true
	}
	// goal_met：planner 判定目标达成后取消在跑 worker。任务 status 可能还没切到终态
	// (settling 也未置位)，若不单独识别会落到下面的「服务停止」分支被退回 open，
	// worker 立刻重领、整段重跑，而挂起的 goal_met 收尾永远等不到 HasActiveIntent=false。
	if canceledByGoalMet(ectx) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d goal_met 停止落库失败（安排后台重试）: %v", name, t.ID, intent.ID, err)
			// 写回失败的意图会一直停在 running → HasActiveIntent 恒真 → 挂起的
			// goal_met 收尾永远等不到「frontier 抽干」。复用终态补写，并在补写
			// 成功后唤醒 planner（收尾判据的消费点）。
			e.retryIntentTerminalAsync(t.Store, intent.ID, "stopped", db.IntentStopTaskDone, t.Notify)
		} else {
			_ = t.Store.SetIntentStopReason(intent.ID, db.IntentStopTaskDone)
		}
		log.Printf("[worker %s] task %s 意图 #%d 因目标达成取消(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		// 边沿唤醒：planner 判定 goal_met 时若还有 worker 在跑，挂起的收尾会被
		// HasActiveIntent 挡住；最后一个 worker 写回后必须有人叫醒 planner 去消费
		// 那个判据，否则只能等一个心跳周期（默认 600s）。
		t.Notify()
		return true
	}
	// 任务已判完成(done via 常规路径)→ 上面 cancelExec 取消了本 run。意图结果已无意义,
	// 标 stopped(不是 blocked),别污染已完成任务的意图状态。
	if ectx.Err() != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 终态停止落库失败: %v", name, t.ID, intent.ID, err)
		} else {
			_ = t.Store.SetIntentStopReason(intent.ID, db.IntentStopTaskDone)
		}
		log.Printf("[worker %s] task %s 意图 #%d 因任务已完成而取消(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// 服务停止 / 任务范围取消（非 pause、非收尾、非终态、非 kill）：本 run 是被
	// 进程级 ctx 取消的，不是 worker 的错。把意图放回 open，服务恢复后重新领取——
	// 否则每次部署重启都会烧掉若干意图（实测 5 个任务累计 29 条 blocked=context canceled）。
	if ectx.Err() != nil && !e.isSettling(t.ID) && !isTerminalStatus(e.m.TaskStatus(t.ID)) && !killed {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 服务停止回退失败: %v", name, t.ID, intent.ID, err)
			e.retryIntentTerminalAsync(t.Store, intent.ID, "open", "", t.Notify)
		} else {
			_ = t.Store.SetIntentStopReason(intent.ID, db.IntentStopShutdown)
		}
		log.Printf("[worker %s] task %s 意图 #%d 因服务停止回到 open（恢复后重新领取）", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// killed by the planner: mark stopped (don't write back results, don't auto-reclaim).
	if killed {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d planner 停止落库失败: %v", name, t.ID, intent.ID, err)
		} else {
			_ = t.Store.SetIntentStopReason(intent.ID, db.IntentStopKilled)
		}
		log.Printf("[worker %s] task %s 意图 #%d 被终止(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		t.Notify()
		return true
	}
	if err != nil {
		log.Printf("[worker %s] intent %d: %v", name, intent.ID, err)
	}
	// terminal分流：撞步数上限 ≠ 完成。max_turns→exhausted（规划者据此知道这个方向
	// 试过但没真正做完、需换角度，而非当成已覆盖永久跳过）；出错→blocked；正常→done。
	//
	// 每条路径都落一个原因码到 blocked_reason：之前 exhausted/blocked/stopped 的
	// 原因**完全没落库**，界面上只看到一个空状态——用户看到「一堆子任务异常中断」
	// 却不知道为什么是中断的。规划者也能据此判断该不该重试。
	state := "done"
	stopReason := ""
	switch {
	case errors.Is(workCause, agent.AbortIdleStop) || errors.Is(err, agent.AbortIdleStop):
		// 无增量自动收场（issue #2）：方向探到边界，不是失败也不是完成。
		state = "exhausted"
		stopReason = db.IntentStopIdleStop
		log.Printf("[worker %s] intent %d 无增量自动收场(exhausted/idle_stop)，本次写回 %s", name, intent.ID, wrote)
	case reason == harness.ReasonStopHookPrevented:
		// Stop hook 路径的收场（模型不再调工具后触发）——同样记 idle_stop。
		state = "exhausted"
		stopReason = db.IntentStopIdleStop
		log.Printf("[worker %s] intent %d 无增量自动收场(exhausted/idle_stop，Stop hook)，本次写回 %s", name, intent.ID, wrote)
	case err != nil:
		state = "blocked"
		stopReason = db.IntentStopError
		// 批七 A5：只有「真实的额度/鉴权耗尽」才写 llm_quota_exhausted——链耗尽
		// 也可能是本轮传输/流超时把链恰好走完，写真实原因码不再误导排查方向。
		if isTaskLLMQuotaExhausted(err) {
			stopReason = db.IntentBlockedLLMQuota
		}
		stopReason = stopReason + ": " + truncateStopReason(err.Error())
	case reason == harness.ReasonMaxTurns:
		state = "exhausted"
		stopReason = db.IntentStopMaxTurns
		log.Printf("[worker %s] intent %d 撞步数上限(exhausted)，本次写回 %s", name, intent.ID, wrote)
	case reason == harness.ReasonTimeout:
		state = "exhausted"
		stopReason = db.IntentStopTimeout
		log.Printf("[worker %s] intent %d 运行超时(exhausted)，收尾后写回 %s", name, intent.ID, wrote)
	}
	if state == "blocked" && isTaskLLMQuotaExhausted(err) {
		_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedLLMQuota)
	} else {
		if stateErr := transitionIntentState(t.Store, intent.ID, "running", state); stateErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 终态 %s 落库失败（安排后台重试）: %v", name, t.ID, intent.ID, state, stateErr)
			e.retryIntentTerminalAsync(t.Store, intent.ID, state, stopReason, t.Notify)
		} else if stopReason != "" {
			if err := t.Store.SetIntentStopReason(intent.ID, stopReason); err != nil {
				log.Printf("[worker %s] task %s 意图 #%d 终态原因落库失败: %v", name, t.ID, intent.ID, err)
			}
		}
	}
	log.Printf("[worker %s] task %s 意图 #%d 结束: %s (写回 %s)", name, t.ID, intent.ID, state, wrote)
	// v0.4.100：终态经验确定性落库（不调 LLM）。planner/worker 下一轮直接可见，
	// 避免重复同一种失败打法；写失败只记日志，不影响终态。
	e.recordIntentReflection(t, intent, state, stopReason, wrote)
	// 意图墙钟遥测（v0.4.27）：wall_ms 落 intent payload，planner 的 compactIntents
	// 会带上它——「这条方向烧了多久」在图上可审计，不再只活在 activity 里。
	if err := t.Store.MergeIntentPayload(intent.ID, map[string]any{
		"wall_ms":  time.Since(runStart).Milliseconds(),
		"terminal": state,
	}); err != nil {
		log.Printf("[worker %s] task %s 意图 #%d 墙钟遥测落库失败: %v", name, t.ID, intent.ID, err)
	}
	// B2:exhausted 且零写回 = 「烧了一整轮、没留下任何事实/资产/漏报」。这不是普通
	// 收场——把该方向的最近几步摘要随 review 触发发给 planner,让他复盘落 fact
	// (血缘 derived_from 指向该意图),而不是让这段尝试就此蒸发。放在终态落库之后:
	// ActivityTraceTailTerminalIntent 只对终态意图可见。
	if state == "exhausted" && wrote.Total() == 0 {
		var tail string
		if acts, aErr := t.Store.ActivityTraceTailTerminalIntent(intent.ID, 3); aErr == nil && len(acts) > 0 {
			parts := make([]string, 0, len(acts))
			for _, a := range acts {
				s := strings.TrimSpace(a.Summary)
				if s == "" {
					s = strings.TrimSpace(a.Tool)
				}
				if s == "" {
					s = strings.TrimSpace(a.Kind)
				}
				// 单步摘要截到 ~200 字节,3 步也不至于把触发块撑爆。
				if len(s) > 200 {
					s = s[:200]
				}
				parts = append(parts, s)
			}
			tail = strings.Join(parts, "；")
		}
		t.NotifyReview(intent.ID, tail)
		log.Printf("[worker %s] task %s 意图 #%d exhausted 零写回,已请求复盘 review", name, t.ID, intent.ID)
	}
	e.touch(t.ID)
	t.NotifyDone(intent.ID) // results changed the graph -> wake the planner (with the just-finished intent id)
	return true
}

// runDetachedIntent runs one paused intent OUTSIDE the worker pool in its own
// goroutine — the human-message path. It transitions the intent paused->running
// itself (never through 'open'), so the pool, which only claims 'open', can never
// race it; the "at most one run per intent" invariant still holds because winning
// the CAS is the sole entry and work[intentID] was cleared when the pause settled.
// Because it does not compete for a frontier slot, a user message continues the
// worker immediately even when all pool slots are busy (mirroring how the
// main-agent chat handler starts its run directly). The spawned goroutine owns one
// task-operation admission for the whole run and roots its context at ctx (pass the
// server root, never the HTTP request, so a disconnect cannot strand the run while
// task pause/delete/shutdown still stops it). Returns an error if the run could not
// be started; the intent is left untouched in that case.
func (e *Engine) runDetachedIntent(ctx context.Context, t *Task, intentID int64, requestID, message, agentMessage string) error {
	if !e.beginTaskOperation(t.ID) {
		return fmt.Errorf("task is being deleted")
	}
	release := true
	defer func() {
		if release {
			e.decInflight(t.ID)
		}
	}()
	_, worker := e.snapshotFor(t)
	if worker == nil {
		return fmt.Errorf("worker 尚未就绪")
	}
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		return err
	}
	if node == nil || node.Kind != db.KindIntent {
		return fmt.Errorf("intent not found")
	}
	changed, err := t.Store.CompareAndSetIntentState(intentID, "paused", "running")
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: 意图不再是 paused 状态", db.ErrIntentStateConflict)
	}
	node.State, node.Owner = "running", "chat"
	// Record the human turn as a visible activity BEFORE the run starts, so it is
	// ordered ahead of any worker step and never appears without the run happening.
	// Keep the UI copy concise; ExecuteWithMessage writes the server-resolved
	// reference snapshot into the intent transcript as the LLM input.
	uid := intentID
	e.emitActivity(t, db.Activity{NodeID: &uid, Worker: "user", Kind: "user", Summary: message, Detail: message})
	release = false // ownership of the admission passes to the goroutine
	go func() {
		defer e.decInflight(t.ID)
		e.runIntent(ctx, t, "chat", worker, node, requestID, agentMessage)
	}()
	return nil
}

func taskExecutionPaused(cause error) bool {
	var abort *agent.AbortCause
	if !errors.As(cause, &abort) {
		return false
	}
	switch abort.Code {
	case "paused_by_user", "paused_by_orchestrator", "paused_on_reload", "paused_race_guard",
		"queued_for_admission", "llm_unavailable_queued", "task_deleted", "paused_egress_unreachable":
		// paused_egress_unreachable 归入任务暂停类取消（内部版 v0.12.69 取长，批六 A10）：
		// 熔断自动暂停时在跑意图回退 open，而不是记成服务停止。
		return true
	default:
		return false
	}
}

func sleepCtx(ctx context.Context, d time.Duration) (done bool) {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(d):
		return false
	}
}

func (e *Engine) claimNext(t *Task, name string) *db.Node {
	fr, _ := t.Store.Frontier(20)
	// 串行前置闸门（默认关）：带 requires_intents 的意图须等全部前置进入终态。
	gate := intentRequiresGateFromPG(e.m.pg)
	for _, in := range fr {
		if gate && e.intentRequiresPending(t, in) {
			continue
		}
		if ok, _ := t.Store.ClaimIntent(in.ID, name); ok {
			return in
		}
	}
	return nil
}

// intentRequiresPending 判断意图的 requires_intents 里是否还有未进入终态的前置。
func (e *Engine) intentRequiresPending(t *Task, in *db.Node) bool {
	var p struct {
		Requires []int64 `json:"requires_intents"`
	}
	if len(in.Payload) == 0 {
		return false
	}
	if err := json.Unmarshal(in.Payload, &p); err != nil || len(p.Requires) == 0 {
		return false
	}
	states, err := t.Store.NodeStates(p.Requires)
	if err != nil {
		return false // 查询失败不阻塞领取（闸门是可选优化）
	}
	for _, id := range p.Requires {
		st, ok := states[id]
		if !ok {
			return true // 前置不存在（被删）→ 视为未终结，避免在断链上跑
		}
		if st != "done" && st != "failed" && st != "deleted" && st != "met" {
			return true
		}
	}
	return false
}
