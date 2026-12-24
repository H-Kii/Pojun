// Centralised status → color/label semantics, reused across the whole app.
// Spec §8.3: 意图 / 覆盖 / 任务 / 严重度 each have a consistent color set.

import { tfNow } from "./i18n/now.ts";

export type Tone = "neutral" | "blue" | "green" | "amber" | "red" | "rose" | "violet" | "slate";

export const toneClasses: Record<Tone, string> = {
  neutral: "bg-muted text-muted-foreground border-transparent",
  blue: "bg-info/15 text-info border-info/25",
  green: "bg-success/15 text-success border-success/25",
  amber: "bg-warning/15 text-warning border-warning/25",
  red: "bg-destructive/15 text-destructive border-destructive/25",
  // rose 用作「严重」——实心高强调,视觉上明显高于「高危」的软红描边。
  rose: "bg-destructive text-destructive-foreground border-destructive",
  violet: "bg-primary/15 text-primary border-primary/25",
  slate: "bg-muted/70 text-muted-foreground border-border",
};

export const toneDot: Record<Tone, string> = {
  neutral: "bg-muted-foreground",
  blue: "bg-info",
  green: "bg-success",
  amber: "bg-warning",
  red: "bg-destructive",
  rose: "bg-destructive-foreground",
  violet: "bg-primary",
  slate: "bg-muted-foreground",
};

interface StatusMeta {
  label: string;
  tone: Tone;
}

const intent: Record<string, StatusMeta> = {
  open: { label: tfNow("status.intent.open", "待领"), tone: "slate" },
  running: { label: tfNow("status.intent.running", "执行中"), tone: "blue" },
  paused: { label: tfNow("tasks.paused", "已暂停"), tone: "amber" },
  done: { label: tfNow("tasks.done", "已完成"), tone: "green" },
  // blocked = 模型/API/网络故障重试用尽，这条意图基本没真正探成（非目标拦截）。
  blocked: { label: tfNow("status.intent.blocked", "执行出错"), tone: "red" },
  // exhausted = 达到步数/时间预算被中途掐断、只写回部分结果（非方向已探尽）。
  exhausted: { label: tfNow("status.intent.exhausted", "预算耗尽"), tone: "violet" },
  // stopped = 历史软删除状态（保留,历史数据）。
  stopped: { label: tfNow("status.intent.stopped", "已停止"), tone: "slate" },
  // deleted = 用户假删除了该意图（保留节点与血缘，删除原因见 delete_reason 字段）。
  deleted: { label: tfNow("status.intent.deleted", "已删除"), tone: "slate" },
};

const task: Record<string, StatusMeta> = {
  created: { label: tfNow("status.task.created", "已创建"), tone: "slate" },
  queued: { label: tfNow("status.task.queued", "排队中"), tone: "amber" },
  running: { label: tfNow("tasks.running", "运行中"), tone: "blue" },
  paused: { label: tfNow("tasks.paused", "已暂停"), tone: "amber" },
  // 「仅创建」= 以暂停态落库但从未运行（DB 里同样是 paused=true）。它跟
  // 「跑过之后被暂停」语义不同，给专属标签和配色（slate 中性，区别于 amber）。
  created_only: { label: tfNow("status.task.created_only", "仅创建"), tone: "slate" },
  done: { label: tfNow("tasks.done", "已完成"), tone: "green" },
  failed: { label: tfNow("tasks.failed", "失败"), tone: "red" },
  timeout: { label: tfNow("status.task.timeout", "已超时"), tone: "amber" },
};

const severity: Record<string, StatusMeta> = {
  critical: { label: tfNow("status.severity.critical", "严重"), tone: "rose" },
  high: { label: tfNow("status.severity.high", "高危"), tone: "red" },
  medium: { label: tfNow("status.severity.medium", "中危"), tone: "amber" },
  low: { label: tfNow("status.severity.low", "低危"), tone: "slate" },
};

const finding: Record<string, StatusMeta> = {
  pending: { label: tfNow("status.finding.pending", "待处理"), tone: "amber" },
  in_progress: { label: tfNow("status.finding.in_progress", "处理中"), tone: "blue" },
  confirmed: { label: tfNow("status.finding.confirmed", "已确认"), tone: "red" },
  resolved: { label: tfNow("status.finding.resolved", "已处理"), tone: "green" },
  fixed: { label: tfNow("status.finding.fixed", "已修复"), tone: "green" },
  false_positive: { label: tfNow("status.finding.false_positive", "误报"), tone: "slate" },
  ignored: { label: tfNow("status.finding.ignored", "忽略"), tone: "neutral" },
  duplicate: { label: tfNow("status.finding.duplicate", "重复"), tone: "neutral" },
  risk_accepted: { label: tfNow("status.finding.risk_accepted", "风险接受"), tone: "violet" },
};

const engine: Record<string, StatusMeta> = {
  exploring: { label: tfNow("status.engine.exploring", "探索中"), tone: "blue" },
  paused: { label: tfNow("tasks.paused", "已暂停"), tone: "amber" },
  stalled: { label: tfNow("status.engine.stalled", "停滞"), tone: "red" },
  idle: { label: tfNow("status.engine.idle", "空闲"), tone: "neutral" },
};

const goal: Record<string, StatusMeta> = {
  open: { label: tfNow("status.goal.open", "进行中"), tone: "blue" },
  met: { label: tfNow("status.goal.met", "已达成"), tone: "green" },
  abandoned: { label: tfNow("status.goal.abandoned", "已放弃"), tone: "slate" },
};

const audit: Record<string, StatusMeta> = {
  allow: { label: tfNow("status.audit.allow", "放行"), tone: "green" },
  block: { label: tfNow("status.audit.block", "拦截"), tone: "red" },
};

const node: Record<string, StatusMeta> = {
  observed: { label: tfNow("status.node.observed", "观测"), tone: "slate" },
  confirmed: { label: tfNow("status.node.confirmed", "确认"), tone: "green" },
  tombstoned: { label: tfNow("status.node.tombstoned", "废弃"), tone: "neutral" },
};

// 推送投递状态。sending 用 blue 而不是 amber：它不是「有问题」，
// 而是「已被领取、正在发」，与 pending 的等待语义要能区分开。
const delivery: Record<string, StatusMeta> = {
  pending: { label: tfNow("status.delivery.pending", "待发送"), tone: "amber" },
  sending: { label: tfNow("status.delivery.sending", "发送中"), tone: "blue" },
  sent: { label: tfNow("status.delivery.sent", "已送达"), tone: "green" },
  failed: { label: tfNow("tasks.failed", "失败"), tone: "red" },
  skipped: { label: tfNow("status.delivery.skipped", "已跳过"), tone: "neutral" },
};

const maps = {
  intent,
  task,
  severity,
  finding,
  engine,
  goal,
  audit,
  node,
  delivery,
} as const;

export type StatusDomain = keyof typeof maps;

export function statusMeta(domain: StatusDomain, key: string): StatusMeta {
  const meta = maps[domain][key];
  if (!meta) return { label: key, tone: "neutral" };
  return { label: tfNow(`status.${domain}.${key}`, meta.label), tone: meta.tone };
}

// taskStatusLabel 让「目标没达成却因超时/轮数上限停下」的任务在 UI 上显示为未完成，
// 而不是「已超时」这种容易被当成正常结束的标签（v0.6.31）。
// taskStatusView 把 Task 映射成展示状态：仅创建任务优先显示「仅创建」，
// 其余沿用后端下发的 status。列表、卡片、详情页徽章共用它，避免各处各算一套。
export function taskStatusView(task: { status: string; created_only?: boolean; paused?: boolean }): string {
  if (task.created_only) return "created_only";
  return task.status;
}

export function taskStatusLabel(task: {
  status: string;
  goals_met?: number;
  goals_total?: number;
  terminal_reason?: string;
}): string | undefined {
  if (task.status === "timeout") {
    // 终态原因码（批七 A10）：人工停止/轮数上限/预算耗尽不是「超时」，按原因显示，
    // 不再把所有未完成收尾统一打成「已超时」。缺键/历史数据回退「未完成」口径。
    const reason = (task.terminal_reason ?? "").trim();
    if (reason) {
      const label = tfNow(`status.task.reason.${reason}`, "");
      if (label) return label;
    }
    if ((task.goals_total ?? 0) > 0 && (task.goals_met ?? 0) < (task.goals_total ?? 0)) {
      return tfNow("status.task.unmetGoals", `未完成·已停止（${task.goals_met}/${task.goals_total} 目标）`, {
        met: task.goals_met,
        total: task.goals_total,
      });
    }
  }
  return undefined;
}
