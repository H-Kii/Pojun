package agent

// 聊天会话循环守卫（v0.12.74）。任务车道有 loop_nudge（意图收尾注入纠偏），
// 聊天车道此前没有任何保护——任务 #111 的主 Agent（auto）在会话里反复
// create_custom_tool 同一个 key（创建成功后本轮工具清单已固定，模型调用不到，
// 误判失败重建 30+ 次），41 轮烧掉 113.8 万 input token，直到用户手动停止。
//
// 这里按「本轮会话」粒度补两层保护：
//   - 软阈值（连续第 3 次同 key 调用 / 同工具同错误）：在工具结果后追加强引导，
//     告诉模型停止重复、换方法或向用户说明；
//   - 硬阈值（连续第 8 次）：返回终态错误并取消本轮会话运行（terminalreason 渲染
//     「平台检测到重复循环」），用户重新发消息即可继续（会话历史保留）。
//
// 语义是「连续」：一旦模型换了参数/换了工具，计数清零，正常的迭代重试不受影响。

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	chatLoopSoft = 3
	chatLoopHard = 8
)

// chatLoopExempt 列出 SDK 元工具：它们被模型以相同参数反复调用是正常工作流
// （TodoWrite 保存同一份清单、TaskOutput 轮询），不该触发守卫。
func chatLoopExempt(tool string) bool {
	switch tool {
	case "TodoWrite", "TodoRead", "TaskList", "TaskOutput", "TaskStop":
		return true
	}
	return false
}

// normalizeLoopInput 把入参 JSON 规整成 key 有序的文本：模型重试时常会打乱字段
// 顺序或增删空白，逐字节比较会漏判。
func normalizeLoopInput(in json.RawMessage) string {
	var v any
	if err := json.Unmarshal(in, &v); err != nil {
		return strings.TrimSpace(string(in))
	}
	b, err := json.Marshal(v)
	if err != nil {
		return strings.TrimSpace(string(in))
	}
	return string(b)
}

type chatLoopState struct {
	mu         sync.Mutex
	lastKey    string
	keyRepeat  int
	lastErrKey string
	errRepeat  int
	aborted    bool
}

func (st *chatLoopState) recordCall(key string) int {
	st.mu.Lock()
	defer st.mu.Unlock()
	if key == st.lastKey {
		st.keyRepeat++
	} else {
		st.lastKey, st.keyRepeat = key, 1
	}
	return st.keyRepeat
}

func (st *chatLoopState) recordError(key string) int {
	st.mu.Lock()
	defer st.mu.Unlock()
	if key == st.lastErrKey {
		st.errRepeat++
	} else {
		st.lastErrKey, st.errRepeat = key, 1
	}
	return st.errRepeat
}

// wrapChatLoopGuard 给本轮会话的每个工具套循环检测。abort 用于硬阈值时取消
// 本轮运行（传 context.CancelCauseFunc，cause 固定 AbortChatLoopGuard）。
func wrapChatLoopGuard(tools []actool.CoreTool, abort context.CancelCauseFunc) []actool.CoreTool {
	if abort == nil {
		return tools
	}
	st := &chatLoopState{}
	for i, t := range tools {
		tools[i] = &chatLoopGuardTool{CoreTool: t, st: st, abort: abort}
	}
	return tools
}

type chatLoopGuardTool struct {
	actool.CoreTool
	st    *chatLoopState
	abort context.CancelCauseFunc
}

// AcceptsRawInput forwards the wrapped tool's opt-out (see untrustedTool).
func (g *chatLoopGuardTool) AcceptsRawInput() bool {
	if r, ok := g.CoreTool.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

func (g *chatLoopGuardTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	name := g.Name()
	exempt := chatLoopExempt(name)
	callKey := name + "\x00" + normalizeLoopInput(in)
	res, err := g.CoreTool.Call(ctx, in, tc)
	if exempt {
		return res, err
	}
	repeat := g.st.recordCall(callKey)
	errRepeat := 0
	if err == nil && res.IsError {
		errRepeat = g.st.recordError(name + "\x00" + res.Flatten())
	} else if err != nil {
		errRepeat = g.st.recordError(name + "\x00" + err.Error())
	}
	if repeat >= chatLoopHard || errRepeat >= chatLoopHard {
		g.st.mu.Lock()
		already := g.st.aborted
		g.st.aborted = true
		g.st.mu.Unlock()
		if !already {
			g.abort(AbortChatLoopGuard)
		}
		return actool.Errorf(fmt.Sprintf(
			"本轮对话被平台中止：%s 已被以几乎相同的参数连续调用 %d 次（或同一错误连续出现 %d 次）。"+
				"继续重试不会改变结果。请停止重试，向用户总结当前进展与卡点，等待新的指示。",
			name, repeat, errRepeat)), nil
	}
	if repeat >= chatLoopSoft {
		res = appendLoopNotice(res, fmt.Sprintf(
			"【平台循环提醒】这是本轮连续第 %d 次以相同参数调用 %s，结果不会变化。停止重复该调用：换参数、换方法、换工具，或直接向用户说明卡点。",
			repeat, name))
	}
	if errRepeat >= chatLoopSoft {
		res = appendLoopNotice(res, fmt.Sprintf(
			"【平台循环提醒】%s 已连续 %d 次返回相同错误——这条路走不通，重试无意义。换一种方法，或向用户说明这个卡点。",
			name, errRepeat))
	}
	return res, err
}

func appendLoopNotice(res actool.Result, notice string) actool.Result {
	res.Content = append(res.Content, llm.TextBlock("\n\n"+notice))
	return res
}
