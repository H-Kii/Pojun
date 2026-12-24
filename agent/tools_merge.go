package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/chu0119/pojun/db"

	actool "github.com/Autumn-27/norma/tool"
)

// MergeFindingsFn is wired by the server to db.MergeFindings. Kept as a callback
// so the agent package never holds a *db.DB directly (same pattern as the
// capability ledger callbacks).
var MergeFindingsFn func(ctx context.Context, taskID, targetID int64, sourceIDs []int64, reason string) (*db.DBFinding, error)

// mergeFindings lets the planner consolidate duplicate findings after the
// workers finished (report_finding's merge_into_finding_id only applies to a
// NEW report; an already-recorded duplicate otherwise had no agent-side path to
// merge and stayed as a separate finding/report).
func (t *ToolSet) mergeFindings() actool.CoreTool {
	return t.writeExpTool("merge_findings",
		"合并同任务内的重复漏洞记录：把 source_ids 合并进 target_id（保留 target，source 记为 duplicate/merged_into_id；证据、资产、严重度取并集/升级，流量绑定与探索节点按平台合并逻辑迁移）。"+
			"收到 report_finding 的疑似重复候选或 report 计数前核对重复时调用；只能合并同任务活跃漏洞，跨任务/终态会被拒绝。目标与来源必须确认是同一根因。",
		obj(map[string]any{
			"target_id":  idp("保留的目标漏洞记录 ID（report_finding 返回的 finding_id）"),
			"source_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "要并入 target 的重复漏洞记录 ID 列表"},
			"reason":     str("合并理由（如：同一 Laravel APP_DEBUG/Ignition 根因，不同 worker 重复上报）"),
		}, "target_id", "source_ids", "reason"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.taskID <= 0 {
				return actool.Errorf("merge_findings 需要任务上下文"), nil
			}
			if MergeFindingsFn == nil {
				return actool.Errorf("漏洞合并未启用"), nil
			}
			var a struct {
				TargetID  json.RawMessage   `json:"target_id"`
				SourceIDs []json.RawMessage `json:"source_ids"`
				Reason    string            `json:"reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("merge_findings 入参无法解析：" + err.Error()), nil
			}
			target := pid(a.TargetID)
			sources := pidList(a.SourceIDs)
			if target <= 0 {
				return actool.Errorf("target_id 必填且必须为正整数漏洞记录 ID"), nil
			}
			if len(sources) == 0 {
				return actool.Errorf("source_ids 必填且至少包含一个要合并的漏洞记录 ID"), nil
			}
			reason := strings.TrimSpace(a.Reason)
			if reason == "" {
				return actool.Errorf("reason 必填：写明合并理由便于审计"), nil
			}
			f, err := MergeFindingsFn(ctx, t.taskID, target, sources, "planner 合并："+reason)
			if err != nil {
				return actool.Errorf("合并漏洞失败: " + err.Error()), nil
			}
			out := map[string]any{
				"ok": true, "target_id": target, "source_ids": sources, "reason": reason,
			}
			if f != nil {
				out["finding_id"] = f.ID
				out["name"] = f.Name
				out["severity"] = f.Severity
					out["evidence_version"] = f.EvidenceVersion
			}
			return jsonResult(out)
		})
}

// formatMergeCandidateHint is shared by report_finding receipts/notifications.
func formatMergeCandidateHint(ids []int64) string {
	if len(ids) == 0 {
		return ""
	}
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, fmt.Sprintf("#%d", id))
	}
	return strings.Join(parts, ",")
}
