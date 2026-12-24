package server

import (
	"context"
	"errors"
	"testing"
	"time"
)

// 目标拆解必须自带墙钟：任务未配 timeout_seconds 时 execContextFor 无
// deadline，上游挂起曾让任务永久卡在 created（2026-10-30 Kali 实测）。
// v0.12.75 取长（批七 A13）：总窗 8 分钟、单次尝试 2 分钟——上游慢响应
// （#114 实测 MiMo 晚高峰 latency 299998ms 吃满整窗）在 2 分钟内判死，
// 窗口剩余足够时再试一次，平均比「一次 5 分钟干等」快 3 分钟进可运行态。
// 本测试验证常量口径与 DeadlineExceeded 的向上可见性（startTaskEngine 的
// 回退判定依赖 errors.Is(DeadlineExceeded)）。
func TestGoalsDecomposeTimeoutConstant(t *testing.T) {
	if goalsDecomposeTimeout != 8*time.Minute {
		t.Fatalf("goalsDecomposeTimeout=%v，应为 8 分钟总窗（含一次重试）",
			goalsDecomposeTimeout)
	}
	if goalsDecomposeAttemptTimeout != 2*time.Minute {
		t.Fatalf("goalsDecomposeAttemptTimeout=%v，应为 2 分钟单次尝试",
			goalsDecomposeAttemptTimeout)
	}
	if goalsDecomposeAttemptTimeout >= goalsDecomposeTimeout {
		t.Fatal("单次尝试必须小于总窗，否则重试永远没有机会触发")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Millisecond)
	defer cancel()
	deadline := time.Now().Add(100 * time.Millisecond)
	for errors.Is(ctx.Err(), context.Canceled) || ctx.Err() == nil {
		if time.Now().After(deadline) {
			t.Fatal("超时 ctx 应能被 errors.Is(DeadlineExceeded) 识别（100ms 内未触发）")
		}
		time.Sleep(2 * time.Millisecond)
	}
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("ctx.Err()=%v，应为 DeadlineExceeded", ctx.Err())
	}
}
