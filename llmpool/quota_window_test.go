package llmpool

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// 套餐用量窗口（5 小时/周/月）的正文带重置时间。熔断应当保持到那时，而不是按
// 1/5/30 分钟的阶梯到点又去撞：窗口没恢复之前每次探测都是一次必然失败的请求。

func TestQuotaResetAt(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		msg  string
		want time.Duration // 相对 now 的重置时间；0 = 解析不出来
	}{
		{"5-hour window", `OpenCode Go usage limit reached (5-hour, resets in 3h 12m).`, 3*time.Hour + 12*time.Minute},
		{"monthly window", `OpenCode Go usage limit reached (monthly, resets in 4d 8h).`, 4*24*time.Hour + 8*time.Hour},
		{"minutes only", `resets in 30m`, 30 * time.Minute},
		{"minutes and seconds", `resets in 2m 30s`, 2*time.Minute + 30*time.Second},
		{"written units", `resets in 3 hours 12 minutes`, 3*time.Hour + 12*time.Minute},
		{"absolute timestamp", `Your limit resets at 2026-12-22T15:32:45.000Z.`, 3*time.Hour + 32*time.Minute + 45*time.Second},
		{"no hint", `rate limit exceeded`, 0},
		{"empty", ``, 0},
		// 荒谬的时长（> 32 天）与已经过去的时间点都不可信，按未知处理。
		{"absurd duration", `resets in 400d 1h`, 0},
		{"timestamp in the past", `Your limit resets at 2020-01-01T00:00:00Z.`, 0},
	}
	for _, tc := range cases {
		got := QuotaResetAt(tc.msg, now)
		if tc.want == 0 {
			if !got.IsZero() {
				t.Errorf("%s: want no reset time, got %v", tc.name, got)
			}
			continue
		}
		if got.IsZero() {
			t.Errorf("%s: reset time not parsed", tc.name)
			continue
		}
		if d := got.Sub(now); d != tc.want {
			t.Errorf("%s: reset in %v, want %v", tc.name, d, tc.want)
		}
	}
}

func TestTripUntilKeepsBreakerOpenUntilQuotaResets(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reset := time.Now().Add(3 * time.Hour)
	// 瞬时阈值（429）在带重置时间时也立即熔断：等第三次失败只是多撞两次墙。
	if !reg.TripUntil(1, "usage limit reached", false, reset) {
		t.Fatal("带重置时间的失败应立即熔断")
	}
	if d := time.Until(reg.Get(1).OpenUntil); d < 3*time.Hour || d > 3*time.Hour+2*time.Minute {
		t.Fatalf("熔断应保持到重置时间（加少量余量），实际 %v", d)
	}
	// 没有可用的重置时间 → 与 Trip 相同的软/硬语义。
	if reg.TripUntil(2, "status 429", false, time.Time{}) {
		t.Fatal("无重置时间的瞬时失败不应第一次就熔断")
	}
	if !reg.TripUntil(2, "status 402", true, time.Time{}) {
		t.Fatal("无重置时间的确定性失败应立即熔断")
	}
	if d := time.Until(reg.Get(2).OpenUntil); d > time.Minute {
		t.Fatalf("无重置时间时应沿用冷却阶梯，实际 %v", d)
	}
	// 重置时间已经过去：提示不可信，按普通失败处理（瞬时失败不因它熔断）。
	if reg.TripUntil(3, "usage limit reached", false, time.Now().Add(-time.Second)) {
		t.Fatal("重置时间已过的提示不应把瞬时失败变成熔断")
	}
}

// 端到端：成员报套餐用量窗口 → 请求转移到下一个成员，且该成员熔断到重置时间。
func TestPlanUsageWindowTripsMemberUntilReset(t *testing.T) {
	a := &fakeProv{name: "a", errs: []error{fmt.Errorf(
		`anthropic: status 402: {"type":"error","error":{"type":"GoUsageLimitError","message":"OpenCode Go usage limit reached (5-hour, resets in 3h 12m)."}}`)}}
	b := okProv("b", "hello")
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

	got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil || got != "hello" {
		t.Fatalf("expected failover to succeed, got %q err=%v", got, err)
	}
	if d := time.Until(reg.Get(1).OpenUntil); d < 3*time.Hour+10*time.Minute || d > 3*time.Hour+15*time.Minute {
		t.Fatalf("用量窗口内的成员应熔断到重置时间，实际 %v", d)
	}
}

// 仍是 429 的用量窗口（未经传输层归一）同样按重置时间熔断，不按 3 次软阈值。
func TestPlanUsageWindowOn429TripsUntilReset(t *testing.T) {
	a := &fakeProv{name: "a", errs: []error{fmt.Errorf(
		`openai: status 429: {"error":{"message":"You've reached your weekly usage limit for your plan. Your limit resets in 1d 2h."}}`)}}
	b := okProv("b", "hello")
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

	if _, err := drain(p.Stream(context.Background(), llm.CompletionRequest{})); err != nil {
		t.Fatal(err)
	}
	if d := time.Until(reg.Get(1).OpenUntil); d < 26*time.Hour || d > 26*time.Hour+2*time.Minute {
		t.Fatalf("周额度成员应熔断到重置时间，实际 %v", d)
	}
}

// 普通限流的「几秒后重置」提示不改变软熔断语义：短窗口等一会就恢复。
func TestShortResetHintKeepsSoftTripSemantics(t *testing.T) {
	a := &fakeProv{name: "a", errs: []error{fmt.Errorf(`status 429: rate limit exceeded, resets in 20s`)}}
	b := okProv("b", "hello")
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

	if _, err := drain(p.Stream(context.Background(), llm.CompletionRequest{})); err != nil {
		t.Fatal(err)
	}
	if reg.IsOpen(1) {
		t.Fatal("带几秒重置提示的普通限流不应第一次就熔断")
	}
}

// 耗尽错误要能被调用方按「池已耗尽」识别，并保留最后一个成员的原始错误。
func TestExhaustedErrorKeepsLastCause(t *testing.T) {
	last := errors.New(`anthropic: status 402: {"type":"error","error":{"type":"GoUsageLimitError","message":"OpenCode Go usage limit reached (5-hour, resets in 3h 12m)."}}`)
	a := &fakeProv{name: "a", errs: []error{last}}
	p := New([]*Member{member(1, "a", 10, a)}, NewRegistry(nil, nil))
	_, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if !errors.Is(err, ErrExhausted) {
		t.Fatalf("expected ErrExhausted, got %v", err)
	}
	if !errors.Is(err, last) {
		t.Fatalf("last member error should stay unwrappable, got %v", err)
	}
	// 零值（没保留末位错误）也要能安全格式化：它是导出类型，调用方可能直接构造。
	var zero ExhaustedError
	if msg := zero.Error(); msg != ErrExhausted.Error() {
		t.Fatalf("zero ExhaustedError text=%q, want %q", msg, ErrExhausted.Error())
	}
	if !errors.Is(&zero, ErrExhausted) {
		t.Fatal("zero ExhaustedError should still match ErrExhausted")
	}
}
