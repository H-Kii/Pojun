package llmpool

import (
	"regexp"
	"strconv"
	"time"
)

// 套餐用量窗口（v0.12.71）：订阅类网关的 5 小时 / 周 / 月用量上限会在 429（经
// 传输层归一后是 402）正文里给出重置时间，例如：
//
//	OpenCode Go usage limit reached (5-hour, resets in 3h 12m).
//	You've reached your weekly usage limit for your plan. Your limit resets at 2025-12-25T13:32:45.000Z.
//
// 窗口恢复之前每次探测都是一次必然失败的请求，所以熔断直接保持到重置时间，而不是
// 按 1/5/30 分钟的阶梯到点又去撞。
const (
	// quotaResetMargin 是熔断窗口比重置时间多留的余量（时钟偏差、网关取整）。
	quotaResetMargin = time.Minute
	// quotaWindowMin：重置时间至少这么远，才把这次失败当成「窗口额度」跳过软阈值
	// 立即熔断。普通限流也会带「resets in 20s」这类提示，那仍是瞬时失败。
	quotaWindowMin = 5 * time.Minute
	// quotaResetMax：超过它的重置时间不可信（解析错位或单位异常），按未知处理。
	quotaResetMax = 32 * 24 * time.Hour
)

var (
	// resetInRe 匹配 "resets in 3h 12m" / "resets in 4d 8h" / "resets in 30m" /
	// "resets in 2m 30s"，也接受写全的 "3 hours 12 minutes"。
	resetInRe = regexp.MustCompile(`(?i)resets?\s+in\s+(?:(\d+)\s*d(?:ay)?s?\s*)?(?:(\d+)\s*h(?:our|r)?s?\s*)?(?:(\d+)\s*m(?:in(?:ute)?)?s?\s*)?(?:(\d+)\s*s(?:ec(?:ond)?)?s?\b)?`)
	// resetAtRe 匹配 "resets at <ISO-8601 时间>"。
	resetAtRe = regexp.MustCompile(`(?i)resets?\s+at\s+(\d{4}-\d{2}-\d{2}T[0-9:.]+(?:Z|[+-]\d{2}:?\d{2}))`)
)

// QuotaResetAt 从错误正文里解析额度的重置时间（绝对时间，以 now 为基准换算
// 「多久之后」）。解析不出来、时间已过去或长得不可信时返回零值。
func QuotaResetAt(msg string, now time.Time) time.Time {
	if m := resetAtRe.FindStringSubmatch(msg); m != nil {
		if ts, err := time.Parse(time.RFC3339, m[1]); err == nil && ts.Sub(now) > 0 && ts.Sub(now) <= quotaResetMax {
			return ts
		}
		return time.Time{}
	}
	m := resetInRe.FindStringSubmatch(msg)
	if m == nil {
		return time.Time{}
	}
	d := time.Duration(0)
	for i, unit := range []time.Duration{24 * time.Hour, time.Hour, time.Minute, time.Second} {
		if m[i+1] == "" {
			continue
		}
		n, _ := strconv.Atoi(m[i+1])
		d += time.Duration(n) * unit
	}
	if d <= 0 || d > quotaResetMax {
		return time.Time{}
	}
	return now.Add(d)
}

// isPlanUsageWindow 报告这次失败是否带「至少 quotaWindowMin 之后才重置」的提示：
// 是窗口额度，不必等软阈值。
func isPlanUsageWindow(err error, now time.Time) bool {
	if err == nil {
		return false
	}
	return QuotaResetAt(err.Error(), now).Sub(now) >= quotaWindowMin
}
