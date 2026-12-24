package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// fakeLoopTool 用 actool.Build 构造最小假工具，避免手写 CoreTool 全接口。
func fakeLoopTool(name string, fail bool) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if fail {
				return actool.Errorf("该 key 已存在: demo"), nil
			}
			return actool.Text("ok " + string(in)), nil
		},
	})
}

func loopTestTools() []actool.CoreTool {
	return []actool.CoreTool{fakeLoopTool("create_custom_tool", false)}
}

func TestChatLoopGuardSoftNoticeOnRepeatedIdenticalCalls(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	wrapped := wrapChatLoopGuard(loopTestTools(), cancel)
	tool := wrapped[0]
	in := []byte(`{"key":"demo","kind":"command"}`)
	var last string
	for i := 0; i < chatLoopSoft; i++ {
		res, err := tool.Call(context.Background(), in, nil)
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		last = res.Flatten()
	}
	if !strings.Contains(last, "循环提醒") {
		t.Fatalf("第 %d 次调用结果应附带循环提醒，得到: %s", chatLoopSoft, last)
	}
	if ctx.Err() != nil {
		t.Fatal("软阈值不应中止运行")
	}
}

func TestChatLoopGuardHardAbortsRun(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	wrapped := wrapChatLoopGuard(loopTestTools(), cancel)
	tool := wrapped[0]
	in := []byte(`{"key":"demo","kind":"command"}`)
	var last string
	for i := 0; i < chatLoopHard; i++ {
		res, err := tool.Call(ctx, in, nil)
		if err != nil {
			t.Fatalf("call %d unexpected error: %v", i, err)
		}
		last = res.Flatten()
	}
	if !strings.Contains(last, "被平台中止") {
		t.Fatalf("硬阈值结果应说明中止，得到: %s", last)
	}
	code, _, _, ok := AbortReason(ctx)
	if !ok || code != "chat_loop_guard" {
		t.Fatalf("ctx 应带 chat_loop_guard 取消原因，得到 ok=%v code=%s", ok, code)
	}
}

func TestChatLoopGuardDifferentParamsReset(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	wrapped := wrapChatLoopGuard(loopTestTools(), cancel)
	tool := wrapped[0]
	for i := 0; i < chatLoopSoft-1; i++ {
		_, _ = tool.Call(ctx, []byte(`{"key":"a"}`), nil)
	}
	res, _ := tool.Call(ctx, []byte(`{"key":"b"}`), nil)
	if strings.Contains(res.Flatten(), "循环提醒") {
		t.Fatal("换参数后不应触发提醒")
	}
	if ctx.Err() != nil {
		t.Fatal("换参数后不应中止运行")
	}
}

func TestChatLoopGuardSameErrorCountsEvenWithVaryingParams(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	wrapped := wrapChatLoopGuard([]actool.CoreTool{fakeLoopTool("create_custom_tool", true)}, cancel)
	tool := wrapped[0]
	var last string
	for i := 0; i < chatLoopHard; i++ {
		// 每次参数都不同——错误循环按「同工具同错误文本」计数，仍应触发硬中止。
		res, _ := tool.Call(ctx, []byte(`{"key":"v`+string(rune('a'+i))+`"}`), nil)
		last = res.Flatten()
	}
	if !strings.Contains(last, "被平台中止") {
		t.Fatalf("同错误硬阈值应中止，得到: %s", last)
	}
	if ctx.Err() == nil {
		t.Fatal("应取消 ctx")
	}
}

func TestChatLoopGuardExemptToolsNeverTrigger(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	wrapped := wrapChatLoopGuard([]actool.CoreTool{fakeLoopTool("TodoWrite", false)}, cancel)
	tool := wrapped[0]
	for i := 0; i < chatLoopHard+3; i++ {
		res, _ := tool.Call(ctx, []byte(`{"todos":[]}`), nil)
		if strings.Contains(res.Flatten(), "循环提醒") {
			t.Fatal("豁免工具不应触发循环提醒")
		}
	}
	if ctx.Err() != nil {
		t.Fatal("豁免工具不应中止运行")
	}
}

func TestNormalizeLoopInputIgnoresKeyOrder(t *testing.T) {
	a := normalizeLoopInput([]byte(`{"key":"demo","kind":"command"}`))
	b := normalizeLoopInput([]byte(`{"kind":"command","key":"demo"}`))
	if a != b {
		t.Fatalf("字段顺序不同应视为相同输入:\n%s\n%s", a, b)
	}
}

var _ = permission.Allowed // 保持 import 与真实用法一致
