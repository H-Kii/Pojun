package agent

import (
	"fmt"

	"github.com/chu0119/pojun/db"
)

// S1b：资产入库前的范围判定。任务有已批准范围时，越界资产只登记为全局资产
// （TaskID=0）并写入隔离区；没有范围行的老任务保持兼容放行。
func (t *ToolSet) scopedTaskID(tool string, domains, ips, urls []string, companyID int64) (taskID int64, quarantined bool, reason string) {
	if t.as == nil || t.taskID <= 0 {
		return t.taskID, false, ""
	}
	allowed, hasScope, why, err := t.as.CandidatesInApprovedScope(t.taskID, domains, ips, urls, companyID)
	if err != nil {
		// 校验失败按范围外处理：不能把 DB 故障解释成允许入库。
		return 0, true, "范围校验失败: " + err.Error()
	}
	if !hasScope {
		return t.taskID, false, ""
	}
	if allowed {
		return t.taskID, false, ""
	}
	if why == "" {
		why = "不在本任务已批准范围"
	}
	return 0, true, why
}

func (t *ToolSet) quarantineAsset(taskID, assetID int64, tool, reason string) {
	if t.as == nil || assetID <= 0 || taskID <= 0 {
		return
	}
	_ = t.as.AddAssetQuarantine(taskID, assetID, tool, reason)
	t.noteScopeViolation(db.ScopeViolationQuarantine, fmt.Sprintf("asset:%d", assetID), 0, reason)
}

// noteScopeViolation 是闸 4 的记账入口：只记录，不改变任何拦截判定。
func (t *ToolSet) noteScopeViolation(kind, target string, ownerTaskID int64, detail string) {
	if t.as == nil || t.taskID <= 0 || target == "" {
		return
	}
	t.as.RecordScopeViolationBestEffort(t.taskID, kind, target, ownerTaskID, detail)
}

func (t *ToolSet) upsertScopedRoot(tool string, req db.UpsertRootDomainReq) (int64, bool, string, error) {
	tid, q, reason := t.scopedTaskID(tool, []string{req.Domain}, nil, nil, 0)
	req.TaskID = tid
	id, err := t.as.UpsertRootDomain(req)
	if err == nil && q {
		t.quarantineAsset(t.taskID, id, tool, reason)
	}
	return id, q, reason, err
}

func (t *ToolSet) upsertScopedSubdomain(tool string, req db.UpsertSubdomainReq) (int64, bool, string, error) {
	tid, q, reason := t.scopedTaskID(tool, []string{req.Domain}, nil, nil, 0)
	req.TaskID = tid
	id, err := t.as.UpsertSubdomain(req)
	if err == nil && q {
		t.quarantineAsset(t.taskID, id, tool, reason)
	}
	return id, q, reason, err
}

func (t *ToolSet) upsertScopedIP(tool string, req db.UpsertIPReq) (int64, bool, string, error) {
	// 已批准域名解析出的 IP 属于该域名的攻击面（insert_assets 传入 bound_domains）：
	// 先按 bound_domains 评估范围，IP 挂到任务而不是被「不在批准 CIDR」隔离；
	// 直接访问纯 IP 目标仍受 ScopeAllowsHost 约束。（内部版 v0.12.70 取长，批七 A8。）
	tid, q, reason := t.scopedTaskID(tool, req.BoundDomains, []string{req.IP}, nil, 0)
	if !q && len(req.BoundDomains) > 0 {
		// 兜底：IP 本身可能落在显式批准的 CIDR 内（bound_domains 无命中时）。
		if tid2, q2, reason2 := t.scopedTaskID(tool, nil, []string{req.IP}, nil, 0); q2 {
			tid, q, reason = tid2, q2, reason2
		}
	}
	req.TaskID = tid
	id, err := t.as.UpsertIP(req)
	if err == nil && q {
		t.quarantineAsset(t.taskID, id, tool, reason)
	}
	return id, q, reason, err
}

func (t *ToolSet) upsertScopedHTTPService(tool string, req db.UpsertHTTPServiceReq) (int64, bool, string, error) {
	var domains, ips, urls []string
	if req.URL != "" {
		urls = append(urls, req.URL)
	}
	if req.IP != "" {
		ips = append(ips, req.IP)
	}
	tid, q, reason := t.scopedTaskID(tool, domains, ips, urls, 0)
	req.TaskID = tid
	id, err := t.as.UpsertHTTPService(req)
	if err == nil && q {
		t.quarantineAsset(t.taskID, id, tool, reason)
	}
	return id, q, reason, err
}

func (t *ToolSet) upsertScopedOtherService(tool string, req db.UpsertOtherServiceReq) (int64, bool, string, error) {
	var domains, ips []string
	if req.Domain != "" {
		domains = append(domains, req.Domain)
	}
	if req.IP != "" {
		ips = append(ips, req.IP)
	}
	tid, q, reason := t.scopedTaskID(tool, domains, ips, nil, 0)
	req.TaskID = tid
	id, err := t.as.UpsertOtherService(req)
	if err == nil && q {
		t.quarantineAsset(t.taskID, id, tool, reason)
	}
	return id, q, reason, err
}

func (t *ToolSet) upsertScopedEndpoint(tool string, req db.UpsertEndpointReq) (int64, bool, string, error) {
	tid, q, reason := t.scopedTaskID(tool, nil, nil, []string{req.URL}, 0)
	req.TaskID = tid
	id, err := t.as.UpsertEndpoint(req)
	if err == nil && q {
		t.quarantineAsset(t.taskID, id, tool, reason)
	}
	return id, q, reason, err
}

func (t *ToolSet) upsertScopedApp(tool string, req db.UpsertAppReq) (int64, bool, string, error) {
	var companyID int64
	if req.CompanyID != nil {
		companyID = *req.CompanyID
	}
	tid, q, reason := t.scopedTaskID(tool, nil, nil, nil, companyID)
	req.TaskID = tid
	id, err := t.as.UpsertApp(req)
	if err == nil && q {
		t.quarantineAsset(t.taskID, id, tool, reason)
	}
	return id, q, reason, err
}

// requireAssetInApprovedScope 用于 add_intent 等「引用已有资产」的入口：
// 有已批准范围时，引用越界资产直接拒绝；没有范围行的老任务保持兼容。
func (t *ToolSet) requireAssetInApprovedScope(ids []int64) string {
	if t.as == nil || t.taskID <= 0 || len(ids) == 0 {
		return ""
	}
	for _, id := range ids {
		allowed, hasScope, why, err := t.as.AssetInApprovedScope(t.taskID, id)
		if err != nil {
			return fmt.Sprintf("资产 %d 范围校验失败，已拒绝：%v", id, err)
		}
		if hasScope && !allowed {
			t.noteScopeViolation(db.ScopeViolationAnchor, fmt.Sprintf("asset:%d", id), 0, why)
			return fmt.Sprintf("资产 %d 不在本任务已批准范围（%s）：请先让运营者在任务范围里批准，或改用已批准资产", id, why)
		}
	}
	return ""
}
