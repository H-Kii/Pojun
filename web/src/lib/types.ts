// POJUN domain model — types used across the UI.
// Derived from the functional spec (section 7: 关键数据形状).

export type TaskStatus = "created" | "queued" | "running" | "paused" | "done" | "failed" | "timeout";
export type EngineMode = "exploring" | "paused" | "stalled" | "idle";

export interface Task {
  id: string;
  name?: string; // 可选任务名称;空/缺省=未命名,展示时回退到描述
  category_id?: number;
  category_name?: string;
  pinned?: boolean;
  pinned_at?: string | null;
  description: string;
  goal: string;
  status: TaskStatus;
  created_at: string;
  created_unix?: number; // created_at as unix seconds (run-duration calc)
  completed_at?: string; // RFC3339 finish time (done/failed); "" if unfinished
  completed_unix?: number; // completed_at as unix seconds (0/undef if unfinished)
  last_activity_unix?: number; // unix seconds of the last activity (0/undef if none)
  paused?: boolean;
  autopilot?: boolean;
  // created_only=true 表示「仅创建」：暂停态落库但从未运行过（v0.4.136 重跑语义）。
  created_only?: boolean;
  // terminal_reason 是收尾原因码（manual_finish/auto_rounds/budget/timeout…，批七 A10）：
  // timeout 状态按它区分「人工停止/轮数上限/预算耗尽/到达截止」；空=历史数据。
  terminal_reason?: string;
  // reopen_count 从终态恢复续跑的次数（仅观测，批七 A11）。
  reopen_count?: number;
  queued?: boolean;
  active?: boolean;
  in_flight?: number;
  open_intents?: number; // 排队中的意图数（state=open）
  findings?: { critical: number; high: number; medium: number; low: number }; // 已登记漏洞数(按严重度分档)
  last_activity?: string;
  stalled?: boolean;
  goals_total?: number;
  goals_met?: number;
  engine_mode?: EngineMode;
  tokens?: TokenTotal; // whole-task token consumption
  llm_profile_id?: number; // LLM profile used; absent = default profile
  llm_profile_ids?: number[]; // ordered task-level failover chain
  active_llm_profile_id?: number; // profile used by the next LLM call
  llm_failover_state?: "default" | "ready" | "chain_exhausted" | string;
  llm_failover_reason?: string;
  source_task_ids?: string[]; // directly related tasks inherited as read-only context
  archive_blocked_by_task_id?: string; // live direct dependent that must be archived first
  company_ids?: number[]; // associated company scopes; current company assets join the task at creation
  coverage_enabled?: boolean; // 资产覆盖度功能开关(创建时定,默认开)；false=不计算/不展示覆盖度
  // 任务级登录凭据（脱敏视图；未配置为省略）
  auth_config?: TaskAuthConfigView;
}

// ---- 任务出口回执（issue #39，只读快照） ----
export type TaskEgressKind =
  | "recording_proxy"
  | "proxy_pool"
  | "global_proxy"
  | "direct"
  | "strict_block";

export interface TaskEgressEndpoint {
  scheme?: string;
  host?: string;
  port?: string;
  address?: string; // 已脱敏展示串：scheme://host[:port]
  has_auth: boolean;
  parse_ok: boolean;
}

export interface TaskEgressRoute extends TaskEgressEndpoint {
  kind: TaskEgressKind;
}

export interface TaskEgressRole extends TaskEgressRoute {
  role: string; // worker / planner / mainagent
}

export interface TaskEgressUpstream extends TaskEgressEndpoint {
  kind: TaskEgressKind;
  note?: string;
}

export interface TaskEgressCapture {
  enabled: boolean; // settings.traffic_capture（构建时）
  injected: boolean; // Agent 是否真的被注入记录代理地址
  effective: boolean; // 记录代理是否在监听（running）
  ca_present: boolean;
  note?: string; // capture 边界说明（passthrough 不录制等）
}

export interface TaskEgressPool {
  configured: boolean;
  available: number;
  strategy?: string;
}

export interface TaskEgressObserved {
  known: boolean; // 构建期恒为 false
  reason?: string;
}

export interface TaskEgressUASurface {
  id: string;
  scope: string; // native / shell / platform / external
  class: "platform_fixed" | "runtime_default" | "tool_own" | string;
  value?: string;
  note?: string;
  override?: string[];
}

export interface TaskEgressUA {
  task_level_override: string; // none
  observation: string; // declaration_only
  note: string;
  surfaces: TaskEgressUASurface[];
}

export interface TaskEgressPlatformSurface {
  id: string;
  scope: string; // platform / external
  egress: string; // live_proxy_addr：每次调用实时解析
  override?: string[];
  note?: string;
}

export interface TaskEgressPlatform {
  surfaces: TaskEgressPlatformSurface[];
  note: string;
}

export interface TaskEgressSnapshot {
  schema_version: number;
  source: string;
  captured_at: string;
  build_version?: string;
  capture: TaskEgressCapture;
  strict_egress: boolean;
  pool: TaskEgressPool;
  upstream?: TaskEgressUpstream; // 仅捕获开：MITM 上游策略（声明，非实际 IP）
  egress: TaskEgressRoute; // worker 的实际出口
  roles: TaskEgressRole[];
  roles_uniform: boolean;
  observed: TaskEgressObserved;
  platform_surfaces?: TaskEgressPlatform; // 旁路执行面：每次调用实时解析出口
  ua: TaskEgressUA;
}

export interface TaskEgressResponse {
  task_id: string;
  built: boolean;
  reason?: string;
  compatible?: boolean; // false = 快照格式本端无法理解（不解包）
  schema_version?: number;
  snapshot?: TaskEgressSnapshot;
}

// ---- SRC/众测 program profile（v0.4.112，任务级） ----
export interface ProgramProfile {
  platform?: string; // hackerone/bugcrowd/intigriti/yeswehack/other
  handle?: string;
  scope?: string[];
  excluded?: string[];
  scanners_allowed?: string[];
  allow_race?: boolean;
  dry_run?: boolean;
  rps?: number; // 0/缺省 = 不限速
  allowed_hosts?: string[]; // 原生 HTTP allowlist；空=不限
  denied_hosts?: string[]; // deny 优先
  window_start?: string; // HH:MM
  window_end?: string;
  timezone?: string; // IANA
  max_concurrent?: number; // 0=不限
}

export interface TaskProgramProfileResponse {
  task_id: string;
  profile: ProgramProfile | null;
}

export interface TaskCategory {
  id: number;
  name: string;
  task_count: number;
  created_at: string;
  updated_at: string;
}

export interface TaskTemplate {
  id: number;
  name: string;
  description: string;
  goal: string;
  category_id?: number | null; // 预设分类；null/缺省=无
  intercept_rules?: AssetInterceptRuleInput[]; // 预设的任务级拦截/允许规则
  created_at: string;
  updated_at: string;
}

export interface DeleteTaskOptions {
  delete_assets: boolean;
  delete_traffic: boolean;
  delete_files: boolean;
  delete_findings: boolean;
  delete_llm_records: boolean;
}

export interface DeleteTaskResult {
  deleted: string;
  assets_deleted: number;
  assets_detached: number;
  traffic_deleted: number;
  files_deleted: boolean;
  findings_deleted: number;
  llm_records_deleted: number;
  /** 流量/LLM/文件清理已转入后台队列；对应计数保持 0。 */
  cleanup_queued?: boolean;
  cleanup_warning?: string;
}

/** 任务删除后的后台清理作业。 */
export interface CleanupJob {
  id: number;
  task_id?: number;
  kind: "traffic" | "llm" | "files" | string;
  state: "pending" | "running" | "done" | "failed";
  attempts: number;
  total: number;
  done: number;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export type TaskArchiveState =
  | "archive_queued"
  | "archiving"
  | "archive_failed"
  | "ready"
  | "restore_queued"
  | "restoring"
  | "restore_failed"
  | "delete_queued"
  | "deleting"
  | "delete_failed";

export interface TaskArchiveTokenStats {
  calls?: number;
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface TaskArchive {
  id: number;
  task_id: number;
  state: TaskArchiveState;
  phase: string;
  progress: number;
  error?: string;
  warnings?: string[];
  format_version: number;
  sha256?: string;
  original_size: number;
  compressed_size: number;
  task_name: string;
  task_description: string;
  task_goal: string;
  original_status: TaskStatus;
  category_id?: number;
  category_name?: string;
  source_task_ids: number[];
  remaining_timeout_seconds: number;
  data_counts: Record<string, number>;
  aggregate_stats: {
    tokens?: TaskArchiveTokenStats;
    skills?: Record<string, number>;
    tools?: Record<string, number>;
    findings?: Record<string, number>;
  };
  archived_at?: string;
  requested_at: string;
  created_at: string;
  updated_at: string;
}

export interface TaskArchivePage {
  items: TaskArchive[];
  total: number;
  page: number;
  size: number;
}

export interface ArchiveBatchItem {
  id: string;
  archive_id?: number;
  ok: boolean;
  queued: boolean;
  error?: string;
}

// ---- Asset graph (global, shared across tasks) ----
export type AssetType =
  | "company"
  | "domain"
  | "ip"
  | "port"
  | "service"
  | "site"
  | "endpoint"
  | "parameter"
  | "tech"
  | "credential"
  | "data";

export type NodeState = "observed" | "confirmed" | "tombstoned";

export interface AssetNode {
  id: string;
  type: AssetType;
  name: string;
  key: string; // nkey
  value?: string;
  company_id?: string; // 归属公司资产 id；空=未归属
  state: NodeState;
  confidence: number; // 0..1
  attrs?: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export type AssetRel =
  | "owns"
  | "resolves"
  | "exposes"
  | "runs"
  | "serves"
  | "has_endpoint"
  | "has_param"
  | "fingerprinted"
  | "authenticates_as"
  | "reachable"
  | "has_subdomain";

export interface Edge {
  src: string;
  dst: string;
  rel: AssetRel | ExploreRel;
}

// Task asset view — server-side enriched, paginated.
export interface TaskAssetRef {
  id: string;
  name?: string;
  key: string;
  attrs?: Record<string, unknown>;
}

export interface TaskAssetItem extends AssetNode {
  techs?: TaskAssetRef[];
  auth?: TaskAssetRef[];
  params?: TaskAssetRef[];
}

export interface TaskAssetView {
  counts: Record<string, number>;
  total: number;
  items: TaskAssetItem[];
}

// ---- New unified asset model (new backend) ----
export type NewAssetType = "root_domain" | "ip" | "subdomain" | "app" | "service" | "endpoint";

export interface Asset {
  id: number;
  type: NewAssetType;
  company_id?: number;
  task_ids: number[];
  domain?: string;
  root_domain?: string;
  ip?: string;
  c_segment?: string;
  port?: number;
  icp?: string;
  bound_domains?: string[];
  open_ports?: { port: number; service?: string }[];
  record_type?: string;
  record_value?: string[] | string;
  bundle_id?: string;
  app_name?: string;
  category?: string;
  app_description?: string;
  app_icp?: string;
  url?: string;
  service_type?: string;
  service_name?: string;
  favicon_mmh3?: string;
  status_code?: number;
  content_length?: number;
  page_title?: string;
  technologies?: string[];
  auth?: Record<string, unknown>[];
  method?: string;
  params?: Record<string, unknown>[];
  extra?: Record<string, unknown>;
  last_seen: string;
  task_source?: string;
  task_source_summary?: string;
  task_source_node_id?: number;
}

export interface IntentAsset {
  intent_id: number | string;
  asset_id: number;
  type: NewAssetType;
  label: string;
  source: string;
  source_summary: string;
  source_node_id?: number;
  source_task_id: number;
  inherited: boolean;
}

export interface TaskAssetMutation {
  requested: number;
  attached: number;
  existing: number;
}

export interface TaskAssetScopeMutation {
  requested: number;
  assets_linked: number;
  assets_existing: number;
  scopes_added: number;
  scopes_existing: number;
}

// ---- Asset coverage graph (per task) ----
// 力导向「资产覆盖图」的一个节点。key 唯一：资产="a:<id>"、公司="c:<id>"、
// 无资产行的根域名="r:<domain>"。in_scope=false 的是仅用于连线的灰色上下文节点。
export interface CoverageGraphNode {
  key: string;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint";
  label: string;
  tested: boolean;
  in_scope: boolean;
  asset_id?: number;
  company_id?: number;
  domain?: string;
  root_domain?: string;
  ip?: string;
  url?: string;
  port?: number;
  service_type?: string;
  app_name?: string;
  page_title?: string;
  status_code?: number;
}

export interface CoverageGraphEdge {
  src: string;
  dst: string;
}

export interface CoverageGraphData {
  nodes: CoverageGraphNode[];
  edges: CoverageGraphEdge[];
}

// 某资产在本任务探索图里关联到的意图/事实/发现（覆盖图节点抽屉用）。
export interface CoverageAssetRef {
  id: number;
  kind: string;
  state: string;
  summary: string;
  source_task_id?: string;
  inherited?: boolean;
}
export interface CoverageAssetRefs {
  intents: CoverageAssetRef[];
  facts: CoverageAssetRef[];
  findings: CoverageAssetRef[];
}

// ---- Workspace file manager (workDir) ----
export interface WorkspaceEntry {
  name: string;
  path: string; // workspace-relative, forward slashes
  dir: boolean;
  size: number;
  mtime: number; // unix millis
}
export interface WorkspaceListing {
  path: string;
  entries: WorkspaceEntry[];
}
export interface WorkspaceFile {
  path: string;
  size: number;
  binary: boolean;
  too_large?: boolean;
  content?: string;
}

// 任务测试范围的一条（覆盖度分母 + 授权边界）。
export interface TaskScopeRow {
  id: number;
  task_id: number;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "cidr" | "icp" | "keyword";
  company_id?: number;
  company_name?: string; // 后端 JOIN companies 解析，仅 kind=company 有值
  domain?: string;
  net?: string;
  value?: string;
  source: "auto" | "agent" | "manual";
  /** S1：approved 才进入授权白名单；pending 等待运营者处理；coverage 只做统计。 */
  state?: "approved" | "pending" | "coverage" | "rejected";
  reason?: string;
}

export type CompanyScopeKind = "domain" | "ip" | "cidr" | "icp" | "keyword";

/** S1b：越界资产隔离区条目（资产只登记为全局，不挂到任务）。 */
export interface TaskQuarantineRow {
  id: number;
  task_id: number;
  asset_id: number;
  asset_type: string;
  asset_label: string;
  tool: string;
  reason: string;
  created_at: string;
}

/** S2 闸 4：范围越界记录的一条（被范围闸门拦下的尝试，只用于展示/纠偏）。 */
export interface TaskScopeViolation {
  id: number;
  task_id: number;
  kind: string; // egress_gate | http_scope | asset_quarantine | intent_anchor
  target: string;
  owner_task_id?: number; // 命中其他任务归属时的原属任务
  detail: string;
  created_at: string;
}

/** 自主推进（autopilot）的一条决策留痕（停滞重规划 / deadline 延长等）。 */
export interface AutopilotEvent {
  id: number;
  task_id: string;
  kind: string; // stall_nudge | deadline_extended | extend_goals | settle_suppressed | ...
  detail: string;
  created_at: string;
}

// 新增企业时提交的结构化资产范围规则。
export interface CompanyScopeRule {
  kind: CompanyScopeKind;
  value: string;
}

// 资产范围写入的结果。errors 是本次提交里不合法的行；warnings 是与本次提交无关、
// 但会让归属结果不符合预期的既有数据问题（如 ip 字段存了主机名的资产）。
export interface CompanyScopeMutation {
  added: number;
  skipped: number;
  invalid: number;
  errors?: string[];
  warnings?: string[];
}

// 公司资产范围规则的一条（归属唯一真值来源）。
export interface ScopeRow {
  id: number;
  company_id: number;
  kind: CompanyScopeKind;
  domain?: string; // kind=domain 时有值
  net?: string; // kind=ip|cidr 时有值
  value?: string; // kind=icp|keyword 时可能由后端直接返回
  raw: string; // 原始用户输入，用于显示和回填
  state?: "approved" | "pending" | "rejected";
  reason?: string;
}

// 企业：type=company 的资产节点 + 图标 + 资产计数 + 资产范围规则。
export interface Company {
  id: number;
  name: string;
  logo?: string; // 远程图标 URL；空则前端用名称首字母
  asset_count: number;
  scope?: ScopeRow[];
}

// ---- Exploration graph (per task) ----
export type ExploreKind = "task" | "begin" | "goal" | "intent" | "fact" | "finding" | "hint" | "digest";
export type GoalState = "open" | "met" | "abandoned";
export type IntentState = "open" | "running" | "paused" | "done" | "blocked" | "exhausted" | "stopped";
export type FindingState = "confirmed" | "dismissed";
export type HintState = "active" | "consumed";
export type ExploreRel = "spawns" | "derived_from" | "yields" | "proves" | "covers";

export interface TaskNode {
  id: string;
  type: ExploreKind;
  payload?: string;
  priority: number; // 0..10
  state: string; // GoalState | IntentState | FindingState | HintState
  origin: string;
  ts: string;
  source_task_id?: string;
  inherited?: boolean;
  delete_reason?: string; // 意图假删除(state='deleted')时的删除原因
  blocked_reason?: string; // 意图为什么停（撞步数上限/运行超时/任务收尾/被终止/出错）
}

// 播报板一页:按创建顺序分页的节点 + 这一页涉及的边 + 边另一端的节点(refs,按 id 索引),
// 这样每条播报都能说清「从哪来、产出了什么」,而不用把整张图拉下来。
export interface ExplorationNodePage {
  items: TaskNode[];
  total: number;
  page: number;
  size: number;
  edges: Edge[];
  refs: Record<string, TaskNode>;
  // 节点 id → 该节点锚定的资产(播报板展开时顺带展示,含本页节点与其邻居)。
  assets: Record<string, FindingAsset[]>;
}

export interface ExplorationNodeQuery {
  page?: number;
  size?: number;
  kinds?: ExploreKind[];
  states?: string[];
  q?: string;
  order?: "asc" | "desc";
}

// 目标管理卡片用的目标(后端已把 payload 拆成 text/vulnclass)。
export interface TaskGoal {
  id: string;
  text: string;
  vulnclass?: string;
  state: string; // GoalState
  origin?: string;
  ts: string;
}

// 约束管理卡片用的操作约束(allow=允许 / deny=禁止)。
export type ConstraintKind = "allow" | "deny";
export interface TaskConstraint {
  id: string;
  kind: ConstraintKind;
  text: string;
  origin?: string;
  ts?: string;
}

// ---- Findings ----
export type Severity = "critical" | "high" | "medium" | "low";

// 漏洞处置状态:待处理 / 处理中 / 已确认 / 已处理 / 已修复 / 误报 / 忽略 / 重复 / 风险接受。
export type FindingStatus =
  | "pending"
  | "in_progress"
  | "confirmed"
  | "resolved"
  | "fixed"
  | "false_positive"
  | "ignored"
  | "duplicate"
  | "risk_accepted";

// FindingAsset 是一个漏洞绑定的资产(已在后端预渲染 label)。
export interface FindingAsset {
  id: string;
  type: string;
  label: string;
}

export interface Finding {
  traffic_count?: number;
  evidence_version?: number;
  report_evidence_version?: number;
  report_stale?: boolean;
  id: string;
  finding_id?: string; // 独立 findings 表的行 id,状态更新的句柄(任务内旧节点可能缺失)
  vulnclass: string;
  name?: string; // 漏洞名称;为空时展示回退到 vulnclass
  severity: Severity;
  status: FindingStatus;
  summary: string;
  evidence: string;
  report?: string; // 详细报告(Markdown);仅详情接口返回,列表为空
  intent_id?: string;
  param_id?: string;
  task_id?: string;
  task_description?: string;
  source_task_id?: string;
  inherited?: boolean;
  assets?: FindingAsset[];
  ts: string;
}

// FindingsPage 是发现列表的服务端分页响应。
export interface FindingsPage {
  items: Finding[];
  total: number;
  page: number;
  page_size: number;
}

export interface FindingGroup {
  task_id: string | number | null;
  task_name?: string; // 可选任务名称;空/缺省=未命名
  task_description: string;
  task_status: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingGroupsPage {
  items: FindingGroup[];
  total: number;
  finding_total: number;
  page: number;
  page_size: number;
}

export interface FindingDeepenResponse {
  task_id: string;
  intent_id: string;
  state: IntentState;
  queued: boolean;
}

// FindingStats 是发现全表聚合(统计卡 + 漏洞类型下拉),服务端计算,不受分页影响。
export interface FindingStats {
  total: number;
  pending: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  vulnclasses: string[];
  tasks: FindingTaskOption[];
}

// FindingTaskOption 是发现页「按任务」筛选下拉的一项:有漏洞的任务(描述为空表示任务已删除,
// 前端回退展示 id)及其漏洞条数。
export interface FindingTaskOption {
  id: string | number;
  name?: string; // 可选任务名称;空/缺省=未命名
  description: string;
  count: number;
}

// FindingQuery 是发现列表分页/筛选/排序参数。
export interface FindingQuery {
  page: number;
  pageSize: number;
  severity?: "all" | Severity;
  status?: "all" | FindingStatus;
  vulnclass?: string;
  task?: string; // 任务 id;"all"/空 = 不按任务筛选
  query?: string;
  sort?: "severity" | "time";
  // 资产树节点 key;选中一个节点 = 选中它的整棵子树。空 = 不按资产筛选。
  assetScope?: string;
}

// ---- Findings by asset (资产视图) ----
export type FindingAssetKind = "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint" | "none";

// FindingAssetNode 是资产树的一个节点。key 形如 a:<id>(资产)、c:<id>(企业)、
// r:<domain>(库里没有资产行的根域名)、__none__(未关联资产)。
export interface FindingAssetNode {
  key: string;
  parent?: string;
  kind: FindingAssetKind;
  label: string;
  asset_id?: number;
  company_id?: number;
  self: number; // 直接挂在该资产上的发现数
  total: number; // 含子孙、按发现去重
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingAssetTree {
  nodes: FindingAssetNode[];
  finding_total: number;
  truncated: boolean;
  dropped_kinds?: string[];
}

// FINDING_UNASSIGNED_ASSET 与后端 db.FindingUnassignedAsset 对应。
export const FINDING_UNASSIGNED_ASSET = "__none__";

// ---- Activity / sessions ----
export type ActivityKind =
  | "tool_use"
  | "tool_result"
  | "text"
  | "thinking"
  | "result"
  | "user"
  | "intent" // LLM-generated exploration objective leading a worker session (UI-synthesized)
  | "round" // planner round boundary marker (engine-emitted)
  | "usage" // live cumulative token usage (per model turn); not rendered
  | "llm_switch" // automatic/manual task-level LLM switch
  | "llm_failover" // task-level provider switch / chain exhaustion audit event
  | "intercept_request" // user-approval request from the intercept layer
  | "plan_change"; // plan-review control action (priority/pause/resume) on the task timeline

// ChatAttachment 是一次上传的文件:path 相对该会话/任务工作目录(即 agent 的 CWD)。
export interface ChatAttachment {
  name: string;
  path: string;
  size: number;
  abs?: string; // 绝对路径(scope=staging 暂存上传时返回;建任务前把它写进描述)
}

export interface Activity {
  seq: number;
  intent_id?: string;
  worker: string; // session owner: planner | mainagent | work#1 ...
  ts: string;
  kind: ActivityKind;
  tool?: string;
  tool_use_id?: string;
  is_error?: boolean;
  summary: string;
  detail?: string;
  metadata?: {
    llm_transition?: LLMTransition;
  };
  source_task_id?: string;
  inherited?: boolean;
  main_seg?: number; // main-agent conversation segment (present only on worker="mainagent" rows)
  // token usage (present only on kind='result')
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface LLMAuditProfile {
  id: number;
  name: string;
  format: string;
  model: string;
  /** 生效强度与该角色维度上的来源（未记录时缺省，禁止用当前覆盖回填历史）。 */
  effort?: string;
  effort_source?: "override" | "profile" | "unset";
}

export interface LLMTransition {
  mode: "automatic" | "manual" | "exhausted";
  reason: string;
  previous?: LLMAuditProfile;
  next?: LLMAuditProfile;
}

export interface TaskLLMResolution {
  profile_id?: number;
  name: string;
  format: string;
  model: string;
  source: "task_chain" | "agent_binding" | "global_profile" | "environment" | "global";
  available: boolean;
  reason?: string;
  effort?: string;
  effort_source?: "override" | "profile" | "unset";
}

export interface TaskLLMResolutions {
  mainagent: TaskLLMResolution;
  planner: TaskLLMResolution;
  worker: TaskLLMResolution;
}

// ---- Agent triggers (P3 调度，仅自定义 agent) ----
export interface AgentTrigger {
  id: number;
  agent_key: string;
  enabled: boolean;
  interval_sec: number; // 定时:每 N 秒(0=不定时)
  on_finding: boolean; // 任意任务发现 finding 时触发
  on_goal_met: boolean; // 任意任务达成目标时触发
  on_task_timeout: boolean; // 任意任务超时时触发
  on_tool_call: boolean; // 选中工具被调用(执行完成)时触发
  on_task_create: boolean; // 任意任务被创建时触发
  interval_message: string; // 各触发条件的独立用户消息
  finding_message: string;
  goal_message: string;
  task_timeout_message: string;
  tool_call_message: string;
  task_create_message: string;
  tool_names: string[]; // on_tool_call 选中的工具 key(至少一个)
  last_fire?: string;
}

// ---- Conversations (chat page) ----
export interface ActiveFindingRetest {
  id: number;
  finding_id: string;
  conversation_id: number;
  status: "pending" | "running";
}

export interface FindingRetest {
  id: number;
  finding_id: number;
  conversation_id: number | null;
  status: "pending" | "running" | "completed" | "failed" | "stopped";
  verdict: "" | "reproduced" | "fixed" | "inconclusive";
  notes: string;
  summary: string;
  evidence: string;
  error: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

// 批量复测（v0.4.27）：候选清单条目 + 漏洞最新复测状态。
export interface RetestCandidate {
  id: number;
  vulnclass: string;
  name: string;
  severity: Severity;
  summary: string;
}

// 数据文件在线预览（v0.4.41）：后端按扩展名解析 JSON/JSONL/CSV/TSV/文本。
export interface DataPreviewPayload {
  type: "json" | "jsonl" | "csv" | "text";
  name: string;
  kind: string;
  bound_finding: number;
  total_rows: number;
  truncated: boolean;
  columns?: string[];
  rows?: unknown[][];
  text?: string;
  total_size: number;
}

export interface RetestState {
  finding_id: number;
  status: "pending" | "running" | "completed" | "failed" | "stopped";
  verdict: "" | "reproduced" | "fixed" | "inconclusive";
}

export interface Conversation {
  id: number;
  running?: boolean; // live server state, returned with the conversation list
  agent_key: string;
  title: string;
  llm_profile_id?: number;
  pinned?: boolean;
  pinned_at?: string | null;
  created_at: string;
  updated_at: string;
  task_id?: number; // 非 nil = 任务绑定会话（规划纠偏等）
  origin?: string; // 发起来源（plan_review / expert_manual / …）
}

// 规划纠偏（S2）：任务绑定的规划会话 + 当前计划快照。
export interface PlanReviewIntent {
  id: number;
  summary: string;
  state: string;
  priority: number;
  origin?: string;
}
export interface PlanReviewGoal {
  id: number;
  text: string;
  state: string;
  priority: number;
}
export interface PlanReviewSnapshot {
  task_id: number;
  goal?: string;
  goals: PlanReviewGoal[];
  intents: PlanReviewIntent[];
}
export interface PlanReviewState {
  conversation: Conversation | null;
  snapshot: PlanReviewSnapshot;
  busy?: boolean;
}

/** AI 环境修复（/api/hostenv/fix）：全局 hostfix 会话的幂等状态。 */
export interface HostFixState {
  conversation: Conversation | null;
  busy?: boolean;
  /** 仅 POST 返回：组装好的首条消息（前端发到会话消息链路）。 */
  first_message?: string;
}

// ---- Backend logs (/logs page) ----
export interface LogLine {
  seq: number;
  db_id?: number; // server_logs.id; present for DB-persisted lines
  ts: string;
  level: "info" | "warn" | "error";
  tag: string;
  text: string;
}

export type SessionRole = "mainagent" | "planner" | "worker" | "system";
export type SessionStatus = "running" | "paused" | "done" | "blocked" | "exhausted" | "pending" | "stopped" | "deleted";

// Daily token aggregate bucket (GET /api/tokens/daily).
export interface DailyTokenBucket {
  date: string; // "YYYY-MM-DD"
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Per-worker token usage (GET /api/exploration/tokens).
export interface TokenUsage {
  worker: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface SessionTokenUsage {
  session: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface BatchControlItem {
  id: string;
  ok: boolean;
  status?: string;
  queued?: boolean;
  error?: string;
}

// 批量改分类的逐任务结果。失败只可能是任务已被删除，分类本身的写入是原子的。
export interface BatchCategoryItem {
  id: string;
  ok: boolean;
  error?: string;
}

// Whole-task (all agents) token aggregate.
export interface TokenTotal {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// 任务级证据附件（v0.4.9）：截图/数据样本/日志，随报告导出证据包。
export interface TaskArtifact {
  id: number;
  task_id: string;
  finding_id?: number;
  name: string;
  kind: string; // image|document|spreadsheet|presentation|pdf|data|log|html|other
  mime?: string;
  size_bytes: number;
  sha256?: string;
  source_url?: string;
  note?: string;
  // 文档预览（v0.4.21）：Office/PDF 取样转图片的状态与页数。
  preview_state?: "pending" | "ready" | "failed" | "skipped" | "";
  preview_pages?: number;
  preview_error?: string;
  created_at: string;
}

// 任务级目标登录凭据（创建时输入；API 只回传视图，密码/TOTP 永不返回）。
export interface TaskAuthConfigInput {
  enabled: boolean;
  login_url: string;
  method: "POST" | "GET";
  content_type: "json" | "form";
  username_field?: string;
  password_field?: string;
  username?: string;
  password?: string;
  totp_secret?: string;
  extra_fields?: Record<string, string>;
  headers?: Record<string, string>;
  success_status?: number;
  success_contains?: string;
}

// API 返回的脱敏视图：has_password / has_totp 表示"配过"，不暴露内容。
export interface TaskAuthConfigView {
  enabled: boolean;
  login_url: string;
  method: string;
  content_type: string;
  username_field?: string;
  password_field?: string;
  username?: string;
  auth_mode?: string;
  has_password?: boolean;
  has_token?: boolean;
  has_totp?: boolean;
  extra_fields?: Record<string, string>;
  headers?: Record<string, string>;
  success_status?: number;
  success_contains?: string;
}

// 登录自检结果（POST /api/tasks/{id}/auth-check）。
export interface AuthCheckResult {
  ok: boolean;
  status_code?: number;
  matched: boolean;
  detail: string;
  elapsed_ms: number;
  used_totp?: boolean;
  checked_at: string;
}

// 任务级多角色凭据（#24）的只读视图：秘密字段永不返回，只回 has_* 标记。
export interface TaskCredential {
  id: number;
  role: string;
  enabled: boolean;
  login_url: string;
  method: string;
  auth_mode: string;
  content_type: string;
  username_field?: string;
  password_field?: string;
  username?: string;
  has_password: boolean;
  has_token: boolean;
  has_totp: boolean;
  extra_fields?: Record<string, string>;
  headers?: Record<string, string>;
  success_status?: number;
  success_contains?: string;
  status: "pending" | "ok" | "failed" | "locked" | string;
  last_checked_at?: string;
  last_error?: string;
  failure_count: number;
  locked_until?: string;
}

export interface TaskCredentialCheck {
  result: AuthCheckResult;
  credential: TaskCredential;
}

// 创建/编辑多角色凭据的输入；password/token/totp_secret 只写不读。
export interface TaskCredentialInput {
  role: string;
  config: TaskAuthConfigView & {
    password?: string;
    token?: string;
    totp_secret?: string;
  };
}

// 单任务成本估算（GET /api/tokens/cost?task=）。金额按内置参考价换算，
// 仅用于相对对比；unpriced_models 非空说明有模型不在定价表，成本被低估。
export interface TaskCostEstimate {
  task: { task_id: string; calls: number; input_tokens: number; output_tokens: number };
  cost_usd: number;
  unpriced_models: string[];
  pricing_note: string;
}

// Global per-profile token spend from the llm_usage ledger (GET /api/tokens/usage).
export interface ProfileUsage {
  profile_name: string;
  calls: number;
  tasks: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// One (profile, UTC day) token bucket for the dashboard's daily chart (new source).
export interface ProfileDayUsage {
  profile_name: string;
  date: string; // YYYY-MM-DD
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
}

// Response of GET /api/tokens/usage — the dashboard's "new" (llm_usage) token view.
export interface UsageStats {
  by_profile: ProfileUsage[];
  daily: ProfileDayUsage[];
}

// Per-model token usage for one task (GET /api/llm/records/by-model), from the
// always-on llm_usage metering ledger. calls = number of LLM calls on this model.
export interface ModelTokenStat {
  model: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface Session {
  id: string;
  role: SessionRole;
  title: string;
  status: SessionStatus;
  live: boolean;
  last_activity: string;
  intent_id?: string;
  source_task_id?: string;
  inherited?: boolean;
  seg?: number; // main-agent session: which conversation segment (0 = original)
}

// ---- Security ----
export interface AuditEntry {
  ts: string;
  tool: string;
  action: "allow" | "block";
  reason?: string;
  command?: string;
}

export interface Audit {
  entries?: AuditEntry[];
  attributions?: Record<string, number>;
}

// ---- Traffic ----
export interface TrafficExchange {
  id: string;
  ts: string;
  host: string;
  method: string;
  url: string;
  status: number;
  content_type: string;
  resp_len: number;
}

export interface TrafficResp {
  enabled: boolean;
  proxy?: string;
  count?: number; // global total (unfiltered)
  total?: number; // rows matching the current filter (for pagination)
  page?: number;
  size?: number;
  exchanges?: TrafficExchange[];
}

// Full raw request/response of one exchange (lazy-loaded on row select).
export interface TrafficDetail {
  req: string;
  resp: string;
}

// One distinct recorded host with its exchange count (target picker).
export interface TrafficHost {
  host: string;
  count: number;
}

// ---- 流量保留策略（未引用流量 TTL） ----
export interface TrafficRetentionStatus {
  days: number;
  enabled: boolean;
  cutoff: number; // unix seconds；0 = 未开启
  total: number;
  candidates: number;
  protected: number;
  deletable: number;
}

export interface TrafficRetentionResult {
  dry_run: boolean;
  days: number;
  cutoff: number;
  candidates: number;
  protected: number;
  deletable: number;
  deleted?: number;
  legacy_dirs?: number;
  blob_reclaimed?: boolean;
}

// ---- App settings (runtime toggles) ----
export interface Settings {
  artifact_max_count?: number; // #45/#50 证据附件每任务件数上限（生效值）
  artifact_max_bytes?: number; // 证据附件每任务总字节上限（生效值）
  traffic_capture: boolean;
  traffic_mode?: "off" | "evidence" | "full"; // 三段式流量留存：关闭/仅证据相关/全量
  traffic_retention_days?: number; // 全量模式未引用流量 TTL；0=关闭
  traffic_evidence_window_hours?: number; // 证据模式未绑定流量保留小时数
  traffic_evidence_max_gb?: number; // 证据模式流量容量上限（GB，0=不限）
  storage_llm_keep_days?: number; // LLM 审计保留天数；0=关闭
  storage_llm_max_rows?: number; // LLM 审计行数上限；0=不限
  peak_valley_enabled?: boolean; // 峰谷价调度（默认关）；高峰期自动暂停任务
  peak_start?: string; // 高峰开始时间 HH:MM（默认 22:00）
  peak_end?: string; // 高峰结束时间 HH:MM（默认 06:00）
  peak_timezone?: string; // IANA 时区（空=系统时区）
  auto_resume_on_restart?: boolean; // 重启后自动恢复运行中任务（默认 true）
  agent_traffic_binding: boolean; // Agent 自动绑定流量证据，默认关闭；不影响人工绑定
  llm_record: boolean; // LLM 录制开关（默认关）；关闭时不记录任何 LLM 调用
  llm_record_body_mode?: "off" | "errors" | "full"; // 正文落库策略；默认 errors
  // Web search. brave_key_set / tavily_key_set reflect whether a key is stored
  // (the values are never returned). On PUT, send the corresponding field to set/clear.
  web_search_enabled: boolean;
  web_search_backend: string; // "ddgs" | "brave-free" | "tavily" | "deepseek"
  brave_key_set: boolean;
  tavily_key_set: boolean;
  // DeepSeek 独立搜索凭据：base_url 明文回显（空=回退激活 LLM 配置）；key 只回显是否已设。
  web_search_base_url?: string;
  // scope_auto_approve：Agent 申请范围的自动批准口径（off/covered/all，默认 all）。
  scope_auto_approve?: string;
  web_search_api_key_set?: boolean;
  web_search_model?: string; // 兼容保留：原生搜索接口不使用模型
  // write-only: only sent on PUT to store/clear the key.
  brave_search_api_key?: string;
  tavily_search_api_key?: string;
  web_search_api_key?: string; // DeepSeek 独立搜索 Key；PUT 写入/清除（GET 不回显）
  // 独立出口代理(http/https/socks5)，用于访问搜索端点；与记录流量的 MITM 代理无关。空=直连。
  web_search_proxy?: string;
  // 全局出口代理(http/https/socks5，可带 user:pass)，所有目标流量走它。开启流量捕获时作为
  // MITM 上游；关闭捕获时直接注入 agent 的 bash/WebFetch。空=直连。
  global_proxy?: string;
  // 装机代理(http/https/socks5)，用于宿主工具安装和程序更新等维护请求。
  // 设置为空时可由 POJUN_INSTALL_PROXY 提供。
  install_proxy?: string;
  // 更新专用代理：只作用于查版本/下载整包/hostd 跟随升级。空=跟随
  // POJUN_UPDATE_PROXY → 装机代理 → 全局代理 → 直连。
  update_proxy?: string;
  // 更新镜像前缀候选（逗号/换行分隔）。空=只用内置探测表；只加速 zip 下载，
  // SHA256SUMS 恒走官方源。
  update_mirrors?: string;
  // 只读：更新链路当前实际生效的代理与来源（update/env/install/global/direct）。
  update_proxy_effective?: string;
  update_proxy_source?: string;
  python_interpreter?: string; // 自定义脚本工具的 python 解释器路径(空=运行时检测)
  workers?: number; // 并发工作 agent 数(默认3)；对之后启动的任务生效
  // 冷节点压缩的输出预算(思考+正文共用)与单次墙钟超时。0=用默认值
  // (32768 token / 1200 秒)。思考型模型的思考长度随这个预算线性膨胀,
  // 预算给小了模型会一直想、正文一个字都吐不出来。
  compaction_max_tokens?: number;
  compaction_timeout_seconds?: number;
  // 单次压缩请求的成员节点数上限。思考型模型能否收尾取决于单次输入规模
  // (实测 9 节点正常、26 节点把 32768 预算烧光也不出正文),所以要切分。
  compaction_max_members?: number;
  // B10:压缩器钉住的 LLM 配置 id。0/未设置=跟随任务链上的规划器配置（历史行为）；
  // >0=压缩调用永远跑在指定配置上，不参与任务链轮转。
  compactor_profile_id?: number;
  // 任务并发上限:同时「运行中」的任务数上限。关闭=不限;开启后新建任务超限则排队,有空位自动启动。
  task_concurrency_enabled?: boolean; // 默认 false
  task_concurrency_limit?: number; // 开启后默认 5
  // 任务自动收尾（v0.5.0）：连续无新增 / 覆盖率达标 / 最大规划轮数。
  auto_finish_enabled?: boolean; // 默认 true
  auto_finish_idle_rounds?: number; // 默认 3，范围 2–20
  auto_finish_min_rounds?: number; // 默认 5，范围 1–50
  auto_finish_coverage_pct?: number; // 默认 0=关闭，1–100
  auto_finish_max_rounds?: number; // 默认 80，0=不限
  autopilot_default?: boolean; // 新任务默认开启自主推进
  autopilot_stall_minutes?: number; // 停滞判定窗口（3–120，默认 8）
  autopilot_max_extensions?: number; // deadline 延长上限（0–10）
  autopilot_extend_waves?: number; // 续杯波次（0–10）
  intent_queue_limit?: number; // 派发节流队列上限（0–200，0=关闭）
  intent_requires_gate?: boolean; // 串行前置闸门
  // 意图级软预算（v0.4.28）：单意图累计 token 到顶注入收尾提醒（不杀进程）。
  intent_budget_enabled?: boolean; // 默认 true
  intent_budget_tokens?: number;
  intent_budget_minutes?: number; // v0.4.92 墙钟预算（0=关）
  intent_budget_mode?: string;    // soft | hard // 默认 3000000，范围 500000–20000000
  // 任务级预算（v0.4.101）：0=不限；80% 预警、100% 收尾。
  task_budget_tokens?: number;
  task_budget_usd?: number;
  task_budget_minutes?: number;
  task_budget_warn_pct?: number; // 默认 80，范围 50–95
  // 证据逐字回验（v0.4.29）：off=关闭 / warn=只提示（默认）/ block=critical/high 无出处打回。
  finding_evidence_verify?: "off" | "warn" | "block";
  // 工具输出注入告警（v0.4.29）：命中高精度注入特征时提醒模型「当数据不当指令」。
  tool_output_injection_guard?: boolean; // 默认 true
  // LLM 轮询(故障转移)。默认关；开启后「未指定模型」的 agent 在当前配置不可用
  // （余额不足/key 失效/限流/服务异常）时自动切到下一个配置。
  llm_pool_enabled?: boolean; // 默认 false
  // 绑定了指定配置的 agent/任务失败时是否也回落到轮询链。默认 false = 绑定即独占。
  llm_pool_bind_fallback?: boolean;
  // 操作约束注入范围(默认都开):把任务的 allow/deny 约束拼进对应 agent 的系统提示。
  constraints_inject_planner?: boolean;
  constraints_inject_worker?: boolean;
  // 实验功能:noa 模型驱动上下文压缩(默认关)。开启后平台接入的四类 agent(planner/
  // worker/主 agent/对话)由 noa 接管上下文压缩,取代内置 compaction;每 run 读一次,对
  // 之后启动的 run 生效。
  noa_compaction?: boolean;
  // ---- 漏洞 IM 推送（渠道本身是独立资源，见 /api/notify/*，这里只有三项全局配置）----
  notify_enabled?: boolean; // 推送总开关，默认开；用于维护期一键止血
  notify_public_base_url?: string; // 漏洞详情回链的外部访问地址；空=消息不带回链
  notify_digest_interval_min?: number; // 汇总模式周期（分钟），默认 30
  // ---- 漏洞情报/回连（net_context 工具读取展示给 agent）----
  egress_hint?: string; // 对外可达地址说明(公网 IP/宿主内网地址等,自由文本)
  egress_port_map?: string; // 端口映射说明(容器端口→宿主端口)
}

// ---- 漏洞 IM 推送 ----

// NotificationFilter 是渠道的过滤条件，字段全部可选，缺省即不过滤。
// 后端对所有字段都不加校验：配置畸形时按「命中」处理（宁可多推不可漏推）。
export interface NotificationFilter {
  min_severity?: string; // "" | low | medium | high | critical
  task_ids?: number[]; // 空=不限；非空则要求与漏洞所属任务有交集
  asset_ids?: number[]; // 空=不限；非空则要求与漏洞锚定资产有交集
  vulnclass_include?: string[]; // 空=全收；非空则要求漏洞类型命中任一关键词（大小写不敏感子串）
  vulnclass_exclude?: string[]; // 命中任一关键词即排除（排除优先于包含）
  on_status_change?: boolean; // 是否也接收漏洞处置状态变更事件
}

// NotificationChannel 是一个渠道实例。config 的字段随 kind 而异，
// 且凭据字段在读取时被替换成 "__masked__" 开头的掩码值——原样回传即表示「不改」。
export interface NotificationChannel {
  id: number;
  name: string;
  kind: string;
  enabled: boolean;
  mode: "realtime" | "digest";
  config: Record<string, unknown>;
  filter: NotificationFilter;
  rate_per_min: number;
  created_at: string;
  updated_at: string;
  // secret_keys 由后端按渠道类型给出，前端据此渲染密码框与「留空即不改」提示，
  // 不硬编码任何渠道知识。
  secret_keys: string[];
}

// NotificationKind 是 /api/notify/meta 返回的渠道类型元数据。
export interface NotificationKind {
  kind: string;
  default_rate_per_min: number;
  secret_keys: string[];
}

export interface NotificationMeta {
  kinds: NotificationKind[];
  enabled: boolean;
  public_base_url: string;
  digest_interval_min: string;
  defaults: { digest_interval_min: number };
  stats: {
    channels: number;
    channels_on: number;
    pending: number;
    failed: number;
    sent_today: number;
    backlog_age_ms: number;
  };
}

// NotificationDelivery 是一条投递记录，用于投递历史与失败重发。
export interface NotificationDelivery {
  id: number;
  finding_id: string;
  event_kind: string; // finding_created | finding_status_changed
  channel_id: number;
  channel_name: string;
  channel_kind: string;
  state: "pending" | "sending" | "sent" | "failed" | "skipped";
  attempts: number;
  last_error: string;
  batch_id?: number;
  created_at: string;
  sent_at?: string;
  next_attempt_at: string;
  title: string;
  severity: string;
}

// ---- LLM config ----
export interface LLMProfile {
  id: string;
  name: string;
  format: "openai" | "anthropic" | "openai-responses";
  base_url?: string;
  proxy?: string;
  model: string;
  api_key_hint?: string;
  rate_per_second: number;
  rate_per_minute: number;
  context_window_k?: number;
  // 思考开关(thinking.type): ""=不发送(默认) | "disabled"=关闭 | "enabled"=开启
  thinking_type?: string;
  // 思考强度: ""=不发送(默认) | "low"/"medium"/"high"/"xhigh"/"max"
  reasoning_effort?: string;
  is_default: boolean;
  // 轮询顺位：越大越先被选中。激活配置恒为链首，与本值无关。
  priority?: number;
  // true = 不作为故障转移目标（仍可被 agent/任务显式绑定使用）。
  pool_exclude?: boolean;
  // true（默认）= 流式(SSE) | false = 真·非流式(stream:false，一次性返回)。
  streaming?: boolean;
  // 单次回复的输出上限(token)。0 = 不发送该字段，由服务端默认值决定。
  // 注意与 context_window_k 区分：后者是模型总容量，只在本地用于压缩阈值。
  max_tokens?: number;
  // 上限用哪个请求字段名，仅 format="openai" 有意义：
  // ""=max_tokens(默认) | "max_completion_tokens"(OpenAI 推理模型只认它)
  max_tokens_field?: string;
  // 自定义会话头名：非空时每次请求带该 HTTP 头，头值=当前会话/意图的 session id。
  // ""=不发送。用于按 session-id 头做提示缓存/粘性路由的网关。
  session_header_key?: string;
  // LLM 请求的 User-Agent：非空时替换每个模型请求的 UA；""=保持 SDK/Go 默认。
  // 用于网关/WAF 直接拦截 Go-http-client 默认 UA 的场景。
  user_agent?: string;
  // 剥离请求历史里的 thinking 块（仅 anthropic 格式；第三方兼容端点省 40%+ 输入）。
  strip_history_thinking?: boolean;
  // 本配置对重试的覆盖（建连/空响应/同 provider 安全窗口）。留空/全 0 = 跟随全局策略。
  retry?: LLMRetryOverride;
  // 厂商预设来源（llmpresets.ID）。空 = 手动配置或旧数据。
  preset_id?: string;
  // 独立提示词的默认层（v0.4.123 起为「配置默认」）：纯文本；只在本配置被显式
  // 绑定到 Agent，或开启 prompt_apply_inherited 后被任务链/全局选路选中时注入。
  // 空 = 未配置。单个 Agent 可用 (Agent × 配置) 覆盖改写或关闭，见 prompt_overrides。
  prompt?: string;
  prompt_mode?: "prepend" | "append" | "replace" | "";
  prompt_apply_inherited?: boolean;
  // 反向引用：哪些 Agent 覆盖了本配置的思考强度（只读）。
  effort_overrides?: { agent_key: string; reasoning_effort: string; updated_at?: string }[];
  // 视觉能力三态：""=自动（探测缓存 > 预设 > 模型名 > 默认关）| "on"=强制支持 | "off"=强制不支持
  vision_mode?: "" | "on" | "off";
  // 解析后的实际能力（只读，后端算好返回）与结论来源：
  // profile=用户指定 | probe=已探测 | preset=厂商预设 | name=模型名推断 | default=默认不支持
  vision?: boolean;
  vision_source?: "profile" | "probe" | "preset" | "name" | "default";
  // 反向引用：哪些 Agent 用 (Agent × 本配置) 覆盖/关闭了本配置的默认提示词（只读）。
  prompt_overrides?: { agent_key: string; prompt_mode: string; prompt_chars: number; updated_at?: string }[];
}

// ─── LLM 厂商知识层（v0.4.91 配置重构）───
export interface LLMModelEntry {
  id: string;
  context_k: number;
  reasoning?: boolean;
  max_tokens?: number;
  max_tokens_field?: string;
  thinking_type?: string;
  reasoning_effort?: string;
  user_agent?: string;
}
export interface LLMPreset {
  id: string;
  name: string;
  category: "official" | "aggregate" | "relay" | "local" | "custom";
  format: "anthropic" | "openai" | "openai-responses";
  base_url: string;
  auth_note: string;
  note: string;
  models: LLMModelEntry[];
  // 差异化 profile 参数预置（v0.4.93/96）：选预设即带入，空=无预置。
  session_header_key?: string;
  user_agent?: string;
  strip_history_thinking?: boolean;
  context_window_k?: number;
  max_tokens_field?: string;
  max_tokens?: number;
  thinking_type?: string;
  reasoning_effort?: string;
}
export interface LLMModelMeta {
  model: string;
  context_k: number;
  max_output_k?: number;
  /** 建议的输出上限（只填空值，不覆盖用户手改）。 */
  max_tokens?: number;
  /** 建议的输出上限字段名（openai 协议的 reasoning 模型用 max_completion_tokens）。 */
  max_tokens_field?: string;
  thinking_type?: string;
  reasoning_effort?: string;
  reasoning: boolean;
  source: "meta" | "preset" | "none";
  // 自动档的真实结论（配置页即时显示）：vision_source 含义同 LLMProfile。
  vision?: boolean;
  vision_source?: "profile" | "probe" | "preset" | "name" | "default";
}

/** POST /api/llm/url-hint —— Base URL 失焦时的本地归一结论（不发网络请求）。 */
export interface LLMURLHint {
  normalized: string;
  changed: boolean;
  /** true=修正无歧义，可直接写回输入框；false=只提示。 */
  confident: boolean;
  note?: string;
  /** 协议建议（空=无强信号）；切换必须由用户确认。 */
  suggested_format?: "" | "anthropic" | "openai" | "openai-responses";
  suggested_base_url?: string;
  protocol_reason?: string;
}

/** POST /api/llm/probe 的一条逐组合结果。 */
export interface LLMProbeAttempt {
  provider: string;
  base_url: string;
  stage: "models" | "chat";
  ok: boolean;
  reachable?: boolean;
  status_code?: number;
  error_class?: string;
  error?: string;
  models_count?: number;
}

/** POST /api/llm/probe 的结论：可用组合 + 逐条结果 + 一键修正建议。 */
export interface LLMProbeResult {
  ok: boolean;
  normalized: string;
  best: { provider: string; base_url: string; latency_ms: number; reply?: string };
  attempts: LLMProbeAttempt[];
  suggestion?: { provider: string; base_url: string; reason: string };
}
export interface LLMCheckResult {
  ok: boolean;
  status_class:
    | "ok"
    | "key_invalid"
    | "path_or_format"
    | "network"
    | "server_error"
    | "empty_list"
    | "missing_key"
    | "unknown";
  error_human?: string;
  error?: string;
  models?: string[];
  latency_ms?: number;
}

// ---- LLM 重试策略 ----
// 一层重试的两个旋钮。两者都是「0 = 未配置」：
//   attempts    0=用默认次数 | -1=关闭该层重试 | >0=重试次数
//   interval_ms 0=用默认的指数退避 | >0=改用这个固定毫秒间隔
export interface LLMRetryRule {
  attempts: number;
  interval_ms: number;
}

// 单个 LLM 配置能覆盖的三层（都是「跟着端点走」的重试）。
export interface LLMRetryOverride {
  connect: LLMRetryRule; // 建连重试：连接重置/超时/429/5xx，流开始前
  empty: LLMRetryRule; // 空响应重试：完成但没有任何内容（仅 openai 格式）
  stream: LLMRetryRule; // 同 provider 安全窗口重试：未交付输出前的断流重放
}

// 全局策略 = 上面三层的默认值 + 两层只有全局的：
//   breaker 轮询熔断（attempts=连续几次瞬时失败熔断，interval_ms=固定冷却时长）
//   intent  意图重跑（worker 以 model_error 收场后整条意图重跑）
export interface LLMRetryPolicy extends LLMRetryOverride {
  breaker: LLMRetryRule;
  intent: LLMRetryRule;
}

// ---- LLM 轮询（故障转移）----
// 一个配置在轮询链中的位置与健康状态。state:
//   ok       正常
//   degraded 有连续失败但未达熔断阈值
//   tripped  已熔断，冷却期内被跳过（cooldown_secs 为剩余秒数）
export interface LLMPoolMember {
  profile_id: string;
  name: string;
  model: string;
  format: string;
  priority: number;
  active: boolean; // 是否为当前激活配置（恒为链首）
  excluded: boolean; // pool_exclude：不参与轮询
  has_key?: boolean;
  in_chain?: boolean; // 有 key 且（激活或未排除）才会被轮询
  state: "ok" | "degraded" | "tripped";
  fails: number;
  trips: number;
  cooldown_secs: number;
  last_error?: string;
  last_at?: string;
}

export interface LLMPoolStatus {
  enabled: boolean;
  bind_fallback: boolean;
  chain: LLMPoolMember[];
}

// ---- Agents ----
export interface Agent {
  id: string;
  key: string; // 内置为 goals/planner/mainagent/worker；自定义为用户自定 key
  name: string;
  description?: string;
  role: string;
  builtin: boolean;
  enabled: boolean;
  llm_profile_id?: number | null; // 绑定的 LLM 配置；null/absent = 跟随任务/会话/全局
  max_turns?: number; // 0 = 无限制
  run_seconds?: number; // worker 单次运行墙钟上限(秒)；0 = 无限制
  web_search?: boolean; // 是否启用网络搜索(受系统全局开关门控)
  interactive_shell?: boolean; // 是否启用交互式 shell(持久 PTY 会话工具族)
  local_exec?: boolean; // 是否可在本机执行命令/写文件(Bash/Write/Edit)；false = 只能经工具操作平台(如派任务)
  // P3 触发后处理策略(仅自定义 agent 有意义)
  trigger_run_mode?: "serial" | "parallel"; // 串行排队 / 每次触发各自并发一个会话
  trigger_merge_mode?: "by_task" | "all" | "none"; // 仅 serial：同任务合并 / 全部合并 / 不合并
  trigger_max_parallel?: number; // 仅 parallel：每 agent 并发上限；0=不限
  // 绑定数量(仅列表接口返回)：可见 MCP / 可见 Skill / 绑定工具
  mcp_count?: number;
  skill_count?: number;
  tool_count?: number;
}

export interface PromptVar {
  name: string;
  description: string;
  example: string;
  source: "exploration" | "runtime" | "distilled";
}

export interface PromptVersion {
  version: number;
  ts: string;
  note: string;
  template_text: string;
}

export interface AgentDetail {
  agent: Agent;
  prompt: string;
  variables: PromptVar[];
  versions: PromptVersion[];
  visibility: { mcp: number[]; skill: string[] };
  // 可绑定的 LLM 配置候选(供「默认模型」下拉)；当前绑定见 agent.llm_profile_id
  llm_profiles?: { id: number; name: string; model: string; is_default: boolean }[];
  wrapup_prompt?: string; // 已保存的收尾提示词(空=用内置默认)
  wrapup_default?: string; // 内置默认收尾提示词(占位/恢复默认)
  wrapup_max_turns?: number; // 已保存的收尾轮数(0=用内置默认)
  wrapup_max_turns_default?: number; // 内置默认收尾轮数(供 "0=默认N" 提示)
  // 任务级超时收尾词(仅 worker/planner，task_timeout_wrapup_supported=true 时才显示该分区)
  task_timeout_wrapup_supported?: boolean;
  task_timeout_wrapup_prompt?: string;
  task_timeout_wrapup_default?: string;
  task_timeout_wrapup_max_turns?: number;
  task_timeout_wrapup_max_turns_default?: number;
}

// ---- Agent 提示词全链路（只读） ----
export interface PromptChainSegment {
  key: string;
  title: string;
  kind: string;
  source: string;
  source_label: string;
  editable: boolean;
  gate?: string;
  present: boolean;
  available: boolean;
  reason?: string;
  order: number;
  chars: number;
  text: string;
}

export interface PromptChainLLM {
  profile_id?: number | null;
  name: string;
  model: string;
  format: string;
  source: string;
  source_label: string;
  /**
   * 生效提示词的作用域：
   * - agent_override：本 Agent 覆盖（覆盖永远生效）
   * - agent_disabled：本 Agent 显式关闭
   * - profile_default：无覆盖，配置默认生效
   * - profile_default_inactive：无覆盖，配置默认存在但未生效
   * - none：无覆盖且配置未设置默认
   */
  prompt_scope?: "agent_override" | "agent_disabled" | "profile_default" | "profile_default_inactive" | "none";
  prompt_mode: string;
  prompt_chars: number;
  prompt_apply_inherited: boolean;
  prompt_active: boolean;
  /** 生效提示词的原文（覆盖或默认），链页覆盖编辑器的起点；空 = 无正文。 */
  prompt_text?: string;
  /** 配置默认层（覆盖编辑器的参照）。 */
  default_prompt_mode?: string;
  default_prompt_chars?: number;
  effort?: string;
  effort_source?: "override" | "profile" | "unset";
}

export interface PromptChainTool {
  key: string;
  description: string;
  deferred: boolean;
  gate?: string;
}

export interface PromptChainExcluded {
  key: string;
  reason: string;
}

export interface PromptChainTools {
  builtin: PromptChainTool[];
  custom: PromptChainTool[];
  traffic: PromptChainTool[];
  shell: PromptChainTool[];
  deferred_names: string[];
  excluded: PromptChainExcluded[];
  total: number;
}

export interface PromptChainMCP {
  id: number;
  name: string;
  transport: string;
  enabled: boolean;
  mode: "global" | "skill_gated" | "excluded";
  skill: string;
  health: "ok" | "failed" | "never_checked";
  last_check_at?: string;
  last_error?: string;
  tool_count: number;
  cache_stale: boolean;
  tools: { name: string; description: string }[];
}

export interface PromptChainSkill {
  name: string;
  /** 完整描述；一句话用途由界面取首个语义单元，单行视觉省略。 */
  description: string;
  in_index: boolean;
  /** 速查块里的实际状态：有描述 / 预算用尽只剩名称 / 不在速查块。 */
  index_state: "described" | "name_only" | "absent";
  mcp_gated: string[];
}

export interface AgentPromptChain {
  agent_key: string;
  agent_kind: "builtin" | "custom";
  llm: PromptChainLLM;
  segments: PromptChainSegment[];
  tools: PromptChainTools;
  mcp: PromptChainMCP[];
  skills: PromptChainSkill[];
  totals: { segments: number; chars: number; est_tokens: number };
  warnings: string[];
  static_only: boolean;
  /** 独立提示词上限，与 LLM 配置列表同源；页面据此渲染计数器与预校验。 */
  prompt_max_runes: number;
}

// ---- MCP ----
export interface MCPServer {
  id: number;
  name: string;
  transport: "stdio" | "http" | "sse";
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  enabled: boolean;
  insecure?: boolean; // http: skip TLS cert verification (self-signed servers)
  tools?: string[]; // mcp_tools_cache (names only, for the count)
  // 健康检查（v0.4.107）：last_ok 为空 = 从未检查；last_error 已脱敏。
  last_check_at?: string;
  last_ok?: boolean | null;
  last_error?: string;
  last_latency_ms?: number;
  tool_count?: number;
  // 工具描述指纹（v0.9.86）：变化=升级或 rug-pull；suspicious=描述命中注入话术数。
  tools_hash?: string;
  tools_hash_at?: string;
  tools_changed?: boolean;
  tools_suspicious?: number;
}

// ---- 确定性回归检查（v0.4.119） ----
export interface FindingRegression {
  id: string;
  finding_id: string;
  task_id?: string;
  vulnclass: string;
  baseline_traffic_id?: string;
  proof_traffic_id: string;
  method: string;
  url: string;
  assertion: "status" | "token" | "diff" | string;
  expected_status: number;
  token?: string;
  created_at: string;
  last_checked_at?: string;
  last_verdict?: string;
  last_note?: string;
}

export interface FindingRegressionResponse {
  finding_id: string;
  regression: FindingRegression | null;
}

export interface FindingRegressionCheck {
  finding_id: string;
  verdict: "pass" | "fail" | "inconclusive" | "not_replayable" | string;
  note: string;
  status: number;
  matched: boolean;
  assertion: string;
  regression?: FindingRegression;
}

export interface MCPTool {
  name: string;
  description: string;
}

// ---- Skills ----
// Fields align with the agentskills.io open specification.
// description covers both "what the skill does" and "when to use it".
// SkillTags 是 skill 的标准化标签（SKILL.md frontmatter 的 tags 块）。
// cwe / attack 是 MITRE 框架编号，class 是平台内部类别。
export interface SkillTags {
  cwe?: string[];
  attack?: string[];
  class?: string[];
}

export interface SkillItem {
  name: string; // unique key = directory name
  description?: string; // required per spec; covers what + when to use
  license?: string; // optional: SPDX identifier or free text
  compatibility?: string; // optional: environment requirements
  mcps?: string[]; // MCP server names this skill unlocks on load
  tags?: SkillTags; // 标准化标签（CWE/ATT&CK/类别）——能力矩阵与按类检索的入口
  files: string[]; // files in the skill directory
  // 调用统计（skill_usage 账本）。从未被调用过的 skill：calls=0、last_used 缺省。
  calls: number;
  tasks: number; // 加载过它的任务数（chat 会话不计入）
  usage_agents: string[]; // 加载过它的 agent key
  last_used?: string;
}

// SkillCall 是一次 Skill() 调用（单个 skill 的最近调用列表）。
export interface SkillCall {
  ts: string;
  agent_key: string;
  task_id: number; // 0 = 非任务场景（对话会话）
  session_id: string;
  args_len: number;
}

// MissingSkill 是被点名但不存在的 skill —— "想用但没有"的缺口。
export interface MissingSkill {
  skill: string;
  calls: number;
  agents: string[];
  last_used?: string;
}

// ---- Tools (内置工具目录) ----
// key + handler live in Go; only these fields are page-editable. system tools lock
// the key and the parameter *structure* (name/type/required) — the per-param
// description/default and the agent binding are what move.
export interface Tool {
  key: string;
  system: boolean;
  description: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  schema: Record<string, any>; // full JSON-Schema (object with properties)
  agents: string[]; // bound agent keys
  enabled: boolean;
  kind?: "builtin" | "shell" | "command" | "script" | "http"; // 自定义工具类型
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  exec?: Record<string, any>; // 自定义工具执行规格(kind!=builtin)
  deferred?: boolean; // schema 延迟(SearchExtraTools/ExecuteExtraTool)
  calls?: number; // persistent runtime invocation count (older APIs may omit it)
}

// ---- Stats ----
export interface Stats {
  assets: number;
  engine_mode: EngineMode;
  llm_configured: boolean;
  roe_enabled: boolean;
  findings_confirmed: number;
  active_task?: Partial<Task>;
}

// ---- Intercept Rules ----
export type InterceptAction = "allow" | "deny" | "ask" | "judge";
export type InterceptMatchTarget = "tool_name" | "tool_input";
export type InterceptMatchType = "string" | "regex";

export interface InterceptRule {
  id: number;
  name: string;
  enabled: boolean;
  priority: number;
  match_target: InterceptMatchTarget;
  match_type: InterceptMatchType;
  // 本规则适用的工具名列表；空数组/缺省 = 不限工具。仅对 match_target=tool_input 有意义。
  tool_scope?: string[];
  pattern: string;
  action: InterceptAction;
  message: string;
  timeout_enabled: boolean;
  timeout_seconds: number;
  timeout_action: "deny" | "allow";
  created_at: string;
  updated_at: string;
}

// ---- Asset Intercept Rules（资产拦截：全局黑名单） ----
export type AssetInterceptKind =
  | "exact_domain"
  | "exact_ip"
  | "exact_url"
  | "fuzzy_domain"
  | "fuzzy_ip"
  | "fuzzy_url"
  | "cidr";

// action 仅用于任务级规则：block=拦截(禁止测试) allow=允许(白名单)。
export type AssetInterceptAction = "block" | "allow";

// 任务级资产拦截/允许规则的录入项（创建任务、任务详情编辑使用）。
export interface AssetInterceptRuleInput {
  action: AssetInterceptAction;
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  enabled: boolean;
}

export interface AssetInterceptRule {
  id: number;
  enabled: boolean;
  action?: AssetInterceptAction; // 全局规则不带此字段（恒为拦截）；任务级规则区分 block/allow
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface InterceptPending {
  decision_source?: "rule" | "model" | "unknown" | "";
  id: number;
  rule_id?: number;
  conversation_id?: number;
  task_id?: string;
  agent_name: string;
  tool_name: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  tool_input: Record<string, any>;
  status: "pending" | "allowed" | "denied" | "timeout";
  reason: string; // 规则 message 或模型判定理由(模型判定带 [模型] 前缀)
  decided_at?: string;
  created_at: string;
}

// JudgeConfig: 模型兜底审批(仅当没有任何拦截规则命中时由模型判断)的全局配置。
export interface JudgeConfig {
  enabled: boolean;
  profile_id: number; // 0 = 跟随激活/默认配置
  prompt: string; // 判定提示词;GET 未设置时后端回填内置模板全文
  timeout_seconds: number; // 模型调用超时
  fail_action: "allow" | "ask" | "deny"; // 模型出错/超时/不可解析时的回退
  ask_timeout_seconds: number; // 模型判 ask 转人工后的审批等待超时
  ask_timeout_action: "allow" | "deny"; // 审批超时后的默认动作
}

// JudgeUsage: 模型兜底审批(judge 通道)的累计 token 用量 + 近 N 天每日序列。
export interface JudgeDayUsage {
  date: string; // YYYY-MM-DD (UTC)
  calls: number;
  input_tokens: number;
  output_tokens: number;
}
export interface JudgeUsage {
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  daily: JudgeDayUsage[];
}

export interface InterceptApprovalFilter {
  status?: InterceptPending["status"];
  decision_source?: "rule" | "model" | "unknown";
}

// InterceptApprovalRow enriches InterceptPending with conversation/task and rule context.
export interface InterceptApprovalRow extends InterceptPending {
  conv_title: string; // "" if no linked conversation
  conv_agent_key: string; // "" if no linked conversation
  rule_name: string; // "" if rule was deleted
}

// ── 资产同步 (ScopeSentry 数据源) ──────────────────────────────────────────────
export interface SSProject {
  id: string; // MongoDB ObjectID — used as filter.project
  name: string;
  logo?: string;
  AssetCount?: number;
  tag?: string;
}

export interface SSTask {
  id: string;
  name: string; // used as filter.task
  status?: number;
  progress?: number;
  creatTime?: string;
  endTime?: string;
}

// ConvTokenSummary — one conversation's token total (+ profile/date) for merging
// chat usage into the dashboard token stats. GET /api/tokens/conversations.
export interface ConvTokenSummary {
  llm_profile_id: number | null;
  created_at: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// ---- Command recording (Bash execution history) ----
export interface CommandRecord {
  id: number;
  exploration_id: number;
  worker: string;
  tool: string;
  command: string; // raw tool input (JSON)
  output: string;
  is_error: boolean;
  created_at: string;
}

// 单个工具的调用统计（/commands/stats）；errors 为其中失败的次数。
export interface ToolStat {
  tool: string;
  total: number;
  errors: number;
}

// ---- LLM recording ----
export interface LLMRecordItem {
  id: number;
  ts: string;
  model: string;
  profile_name: string;
  session_id: string;
  task_id: string;
  worker: string;
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cache_read: number;
  cache_write: number;
  status: string;
  error?: string;
}

export interface LLMRecordDetail extends LLMRecordItem {
  request_body: string;
  response_body: string;
  // provider 实际收发的 HTTP 原文：请求为 buildBody() 发出的完整 body（含工具
  // schema），响应为原始 SSE 帧。上面的 request_body/response_body 是归一化视图，
  // 丢弃了工具 schema 与 tool_use 块。旧记录为空。
  raw_request?: string;
  raw_response?: string;
}

// One distinct task with its LLM-record count (task picker on the records page).
export interface LLMTask {
  task_id: string;
  count: number;
}

// The exact JSON sent to the review model, retained for all model verdicts.
export interface InterceptReviewInput {
  version: number;
  background?: {
    // worker_summary is retained only for immutable v2/v3 snapshots.
    source: "user_message" | "worker_summary";
    text: string;
    truncated?: boolean;
  };
  // Version 1 snapshots are immutable and remain readable in historical audits.
  task?: {
    task_id: number;
    description: string;
    goal: string;
    constraints: { id: number; kind: string; text: string; origin: string; created_at: number }[];
    truncated?: boolean;
  };
  working_directory?: string;
  worker_intent?: string;
  turn_input?: string;
  background_truncated?: boolean;
  // Legacy v1/v2 snapshots only; v3 never sends execution history.
  history?: {
    tool_use_id: string;
    tool: string;
    arguments_preview: string;
    result: string;
    status: "succeeded" | "failed";
    truncated?: boolean;
  }[];
  history_truncated?: boolean;
  correlation?: "exact" | "ambiguous" | "unavailable";
  tool_name: string;
  arguments: Record<string, unknown>;
}

// Immutable review snapshot plus separately recorded execution outcome.
export interface InterceptAudit {
  model_input?: InterceptReviewInput;
  model_input_digest?: string;
  run_id?: string;
  tool_use_id?: string;
  correlation: "exact" | "ambiguous" | "unavailable";
  input_digest: string;
  user_message: string;
  user_truncated?: boolean;
  context:
    | { kind: string; tool?: string; tool_use_id?: string; text: string; is_error?: boolean; truncated?: boolean }[]
    | null;
  context_truncated?: boolean;
  captured_at: string;
  model_fallback?: boolean;
  initial_action: "allow" | "ask" | "deny";
  initial_reason: string;
  effective_action?: "allow" | "deny";
  decision_reason?: string;
  rule_name?: string;
  config_digest?: string;
  profile_id?: number;
  execution_status: "not_started" | "not_executed" | "awaiting_result" | "succeeded" | "failed" | "unknown";
  output?: string;
  output_truncated?: boolean;
  execution_ended_at?: string;
}
export interface InterceptDetail extends InterceptApprovalRow {
  audit: InterceptAudit | null;
}

export type TrafficEvidenceRole = "baseline" | "proof" | "verification" | "supporting";
export interface TrafficEvidenceRef {
  traffic_id: string;
  role?: TrafficEvidenceRole;
  note?: string;
}
export interface TrafficEvidenceSnapshot {
  id: string;
  source_traffic_id: string;
  captured_at: number;
  url: string;
  method: string;
  status: number;
  content_type: string;
  req_head?: string;
  resp_head?: string;
  req_hash: string;
  resp_hash: string;
  req_len: number;
  resp_len: number;
}
export interface FindingTrafficBinding {
  id: string;
  finding_id: string;
  snapshot_id: string;
  role: TrafficEvidenceRole;
  note: string;
  position: number;
  created_at: string;
  snapshot: TrafficEvidenceSnapshot;
}
export interface FindingTraffic {
  finding_id: string;
  version: number;
  report_version: number;
  bindings: FindingTrafficBinding[];
}
export interface EvidenceBodyPreview {
  content: string;
  offset: number;
  total: number;
  next_offset: number;
  truncated: boolean;
  binary: boolean;
}
export interface FindingTrafficDetail {
  binding: FindingTrafficBinding;
  request: EvidenceBodyPreview;
  response: EvidenceBodyPreview;
}

/** GET /api/update/check —— 当前版本与 GitHub 最新正式版的比较结果。 */
export interface UpdateCheck {
  /** 当前运行的版本；开发构建为 "dev" 或 git describe 的带后缀形式。 */
  current: string;
  /** 运行形态。docker 下换装只作用于容器可写层，重建容器会退回镜像版本。 */
  mode: "docker" | "binary";
  os: string;
  arch: string;
  repo: string;
  /** 是否存在可回滚的上一版本（pojun.old）。 */
  has_backup: boolean;
  /** 本次启动时自更新自举的结论（换装失败 / 已回滚等），无事发生时为空。 */
  boot_notice?: string;
  rolled_back?: boolean;
  /** 查询 GitHub 失败时给出原因，此时下面的字段都不会有。 */
  error?: string;
  latest?: string;
  notes?: string;
  html_url?: string;
  published_at?: string;
  /** 当前平台对应的发布包名，以及该 Release 是否真的带了它。 */
  asset?: string;
  asset_available?: boolean;
  size?: number;
  has_update?: boolean;
  /** 双方版本号是否可比较；开发构建为 false，此时禁用一键更新。 */
  comparable?: boolean;
  /** comparable 为 false 时的说明。 */
  reason?: string;
  /** 进行中的更新快照（页面刷新后据此接回 SSE；running=false 时 phase 可能是 staged）。 */
  update?: UpdateProgress & { running: boolean };
  /** 更新专用代理（已保存原值，空=跟随环境变量/装机/全局）。 */
  update_proxy?: string;
  /** 更新链路当前实际生效值（空=直连）。 */
  update_proxy_effective?: string;
  /** 生效值来源：update=专用设置 / env=POJUN_UPDATE_PROXY / install=装机 / global=全局 / direct=直连。 */
  update_proxy_source?: "update" | "env" | "install" | "global" | "direct" | string;
  /** 更新镜像前缀候选（已保存原值，逗号/换行分隔；空=只用内置探测表）。 */
  update_mirrors?: string;
  /** 生效镜像清单（用户配置在前、内置候选补位，去重后最多 8 个）。 */
  update_mirrors_effective?: string[];
  /** 上次更新结果（跨进程重启保留）：running/staged/failed。 */
  last_update?: UpdateLastRun;
}

/** 最近一次更新的跨重启记录（settings.update_last_run）。 */
export interface UpdateLastRun {
  from: string;
  to: string;
  status: "running" | "staged" | "failed";
  error?: string;
  at: string;
}

/** POST /api/update/proxy-test：用指定（或当前生效）代理真实查一次 GitHub Release。 */
export interface UpdateProxyTestResult {
  ok: boolean;
  proxy: string;
  latest?: string;
  latency_ms: number;
  error?: string;
}

/** /api/update/stream 推送的一条更新进度。 */
export interface UpdateProgress {
  phase: "idle" | "downloading" | "verifying" | "extracting" | "staged" | "failed";
  /** 仅下载阶段有意义（0-100）；其余阶段为 -1。 */
  percent: number;
  message: string;
  version?: string;
  error?: string;
}

// Original execution selected from an approval, never submitted to the reviewer.
export interface InterceptExecution {
  conversation_id: number | null;
  task_id: string | null;
  session: string;
  seq: number;
  items: Activity[];
}

// ── 宿主环境:工具体检 + 一键安装 ──────────────────────────────

/** 一条体检结果。installable=false 表示官方只提供交互式安装器（如 msfconsole）。 */
export interface HostTool {
  id: string;
  name: string;
  bin: string;
  available: boolean;
  installable: boolean;
  purpose: string;
  install?: string;
  kind: "apt" | "github" | "pip" | "script" | "manual";
  /** 攻击面分类，页面按它分组。 */
  category: "network" | "dns" | "web" | "cred" | "code" | "pivot" | "oob" | "exploit" | "mobile" | "material" | "runtime" | "middleware" | "";
}

export type InstallSourcePreset = "" | "tencent" | "tuna";

export interface HostInstallSources {
  apt: InstallSourcePreset;
  pypi: InstallSourcePreset;
}

/** 一键安装是否可用，取决于特权助手 pojun-hostd 是否在线（Docker 部署下不在线）。 */
export interface HostenvInstaller {
  available: boolean;
  reason: string;
  /** 助手版本；空串=老版本不支持上报（0.3.22 之前）。 */
  version?: string;
  /** 老助手既不上报版本也无法自我换装，需要重跑一次 install.sh 引导。 */
  upgrade_required?: boolean;
  socket: string;
  proxy: string;
  sources?: HostInstallSources;
  sources_supported?: boolean;
}

export interface HostenvStatus {
  tools: HostTool[];
  deploy_mode: "docker" | "host";
  installer: HostenvInstaller;
}

/**
 * 代理自测结果。ok=false 表示「测了，不通」——不是接口错误。
 * hint 是可执行的修复建议（协议不匹配/认证缺失/超时等）。
 */
export interface ProxyCheckResult {
  ok: boolean;
  proxy: string;
  scheme?: string;
  latency_ms: number;
  status: number;
  /** 出口 IP；用于确认流量确实走了代理。 */
  exit_ip?: string;
  error?: string;
  hint?: string;
}

/** 一次安装任务。log 是累积输出，随轮询增长。 */
export interface InstallJob {
  id: string;
  tool_id: string;
  tool_name: string;
  state: "queued" | "running" | "done" | "failed" | "cancelled";
  exit_code: number;
  error?: string;
  started_at: string;
  ended_at?: string;
  log: string;
}

/** 批量安装结果：started 项已进入助手队列（串行执行），skipped 项带拒绝原因。 */
export interface InstallBatchResult {
  started: { job_id: string; tool_id: string }[];
  skipped: { tool_id: string; reason: string }[];
}

/** 代理池：一个上游代理的持久化条目。 */
export interface ProxyPoolEntry {
  url: string;
  name: string;
  enabled: boolean;
  weight: number;
}

/** 代理池运行态：熔断计数、最近成功/失败时间、熔断剩余秒数。 */
export interface ProxyPoolRunning {
  url: string;
  name: string;
  failures: number;
  weight?: number;
  last_ok?: string;
  last_fail?: string;
  break_remaining?: number;
}

export interface ProxyPoolState {
  entries: ProxyPoolEntry[];
  strategy: string;
  /** 总开关：false 时条目不参与出口选择（回退全局代理/直连）。 */
  enabled: boolean;
  running: ProxyPoolRunning[];
  /** 未被熔断的条目数（0 = 当前全部不可用）。 */
  usable?: number;
  total?: number;
  /** 实际参与出口选择的条目数（socks5 策略过滤后）。 */
  effective_total?: number;
  socks5_blocked?: number;
  socks5_allowed?: boolean;
  capturing: boolean;
  /** 严格出口：池已配置但全部不可用时禁止回退直连（默认开）。 */
  strict?: boolean;
  check_target?: string;
  health_minutes?: number;
  health_cooldown?: number;
  last_check?: { at: string; target: string; count: number; ok_count: number; auto?: boolean } | null;
}

/** 漏洞情报同步配置（读取时凭据已掩码，只回 *_set 布尔）。 */
export interface VulnIntelConfig {
  enabled: boolean;
  nvd_api_key: string;
  nvd_key_set: boolean;
  github_token: string;
  github_token_set: boolean;
  proxy: string;
  poc_enabled: boolean;
  /** FIRST EPSS 每日评分同步（默认关闭）；开启后 search_vulns 按 EPSS 优化排序。 */
  epss_enabled: boolean;
  backfill_days: number;
  max_runtime_minutes: number;
  maintenance_proxy: string;
}

/** 保存漏洞情报配置：凭据字段省略=保持不变，传 "-" 清除。 */
export interface VulnIntelConfigPatch {
  enabled?: boolean;
  nvd_api_key?: string;
  github_token?: string;
  proxy?: string;
  poc_enabled?: boolean;
  epss_enabled?: boolean;
  backfill_days?: number;
  max_runtime_minutes?: number;
}

export interface VulnIntelSource {
  source: string;
  last_sync_at?: string;
  cursor: string;
  total_synced: number;
  last_error: string;
  enabled: boolean;
  error_hint?: string;
  ok?: boolean;
}

export interface VulnIntelStatus {
  enabled: boolean;
  nuclei_templates_dir: string;
  sources: VulnIntelSource[];
  counts: { cves: number; kev: number; pocs: number; epss?: number; ghsa?: number };
  /** 覆盖率：EPSS 只更新库内已有 CVE，scored/total 是唯一可信的进度指标。 */
  coverage?: { epss?: { scored: number; total: number; pct: number } };
  config?: VulnIntelConfig;
  sync_running?: boolean;
  sync_started_at?: number;
  /** 当前轮阶段描述（「漏洞情报同步中（CVE / KEV / GHSA / PoC）」等；空 = 未在跑）。 */
  sync_phase?: string;
  next_tick_hint?: string;
  nuclei?: {
    dir: string;
    exists: boolean;
    is_git: boolean;
    templates: number;
    updated_at?: string;
    hint: string;
  };
}

/** 回连接收器：单条会话捕获（后端 listener.Session）。 */
export interface ListenerSession {
  id: string;
  remote: string;
  connected_at: string;
  last_active: string;
  bytes_in: number;
  /** 捕获的前 64KB（UTF-8 容错解码）——反弹 shell 初始输出 / OOB 请求行 / banner。 */
  preview: string;
  open: boolean;
}

/** 回连接收器视图（GET /api/listeners 行）。 */
export interface ListenerView {
  name: string;
  port: number;
  started_at: string;
  sessions: ListenerSession[];
}

/** 监听器启动响应：connect_back 是 payload 回连地址的唯一可信来源。 */
export interface ListenerStartResp {
  name: string;
  port: number;
  started_at: string;
  connect_back: ConnectBack;
}

/** C2 出口解析结果：目标该连哪里由平台判定（direct/ssh 中继/manual 三形态）。 */
export interface ConnectBack {
  mode: "direct" | "ssh" | "manual" | string;
  lhost: string;
  lport: number;
  via?: string;
}

/** C2 出口配置（GET /api/c2/config，密码脱敏只回 has_pass）。 */
export interface C2Config {
  mode: "direct" | "ssh" | "manual" | string;
  host: string;
  ssh: string;
  key: string;
  iface: string;
  has_pass: boolean;
}

/** C2 配置保存体：字段为 undefined 时后端保持不变；password 传 "" 清空。 */
export interface C2ConfigPatch {
  mode?: string;
  host?: string;
  ssh?: string;
  password?: string;
  key?: string;
  iface?: string;
}

export interface ProxyPoolSubscription {
  format: "uri" | "clash";
  supported: string[];
  text: string;
  unsupported: number;
  invalid: number;
  /** 订阅里混入的非节点信息条数（剩余流量/到期时间/官网等），已忽略。 */
  ignored?: number;
  note?: string;
  /** 仅 format=clash：完整 YAML（含节点凭据，前端只用于启动 mihomo）。 */
  clash_yaml?: string;
  proxies?: number;
  direct_nodes?: number;
  local_ports?: number[];
  proxy_groups?: number;
  group_names?: string[];
  proxy_providers?: number;
  /** Clash 节点：只有名字与类型，不含账号/地址。 */
  nodes?: { name: string; type: string }[];
  /** Clash 分组：名字、类型与成员节点名（供节点管理页展示）。 */
  groups?: { name: string; type: string; members?: string[] }[];
}

export interface LocalProxyCandidate {
  url: string;
  port: number;
  /** 端口在监听；ok 还要求经它真实出网成功。 */
  listening?: boolean;
  ok: boolean;
  latency_ms: number;
  exit_ip?: string;
  error?: string;
  source: string;
}

export interface MihomoStatus {
  running: boolean;
  installed: boolean;
  port: number;
  pid: number;
  binary: string;
  config_path: string;
  log_path: string;
  started_at?: string;
  version?: string;
  last_error?: string;
  /** 配置文件里实际生效的出口（从 rules MATCH 反推）。 */
  outbound?: string;
  /** group/node/load-balance/url-test/fallback */
  mode?: string;
  /** 出口组包含的节点名（直接指定节点时为单个）。 */
  nodes?: string[];
  /** 本次启动的 external-controller 端口（只绑回环，用于节点测速）。 */
  controller_port?: number;
}

export interface SSHProvider {
  id: number;
  name: string;
  host: string;
  port: number;
  user: string;
  credential_id?: number;
  created_at?: string;
  status?: string;
  socks_addr?: string;
  started_at?: string;
}



// ---- Agent × LLM 配置的 effort 覆盖 ----
export interface AgentEffortProfile {
  profile_id: number;
  name: string;
  format: string;
  model: string;
  is_default: boolean;
  has_key: boolean;
  profile_effort: string;
  effort: string;
  source: "override" | "profile" | "unset";
  updated_at?: string;
}

export interface AgentEffortOverrides {
  agent_key: string;
  overrides: { profile_id: number; reasoning_effort: string; updated_at?: string }[];
  profiles: AgentEffortProfile[];
}

// ---- LLM 路由投影（只读） ----
export type LLMRouteAvailability = "ok" | "missing_key" | "invalid_config";

export interface LLMRouteProfile {
  id: number;
  name: string;
  format: string;
  model: string;
  priority: number;
  pool_exclude: boolean;
  has_key: boolean;
  availability: LLMRouteAvailability;
  availability_reason?: string;
  effort?: string;
  effort_source?: "override" | "profile" | "unset";
}

export interface LLMRouteLayer {
  layer: "pin" | "agent_binding" | "task_chain" | "global_profile" | "environment";
  applies_to?: string;
  hit: boolean;
  profile?: LLMRouteProfile;
  reason?: string;
}

export interface LLMRouteChainEntry {
  profile_id: number;
  position: number;
  status: string;
  is_cursor: boolean;
  last_error?: string;
  exhausted_at?: string;
  profile?: LLMRouteProfile;
}

export interface LLMRoutePool {
  enabled: boolean;
  bind_fallback: boolean;
  order: string;
  wraps: string;
  members: LLMPoolMember[];
  note: string;
}

export interface LLMRoutePolicy {
  trigger: string;
  does_not_trigger: string;
  advance_rule: string;
  same_provider_retry: string;
  pool_selection: string;
}

export interface LLMRouteTransition {
  id: number;
  task_id: string;
  created_at: string;
  kind: string;
  mode: "automatic" | "manual" | "exhausted" | string;
  reason?: string;
  summary?: string;
  is_error: boolean;
  previous?: LLMAuditProfile;
  next?: LLMAuditProfile;
}

export interface LLMRouteHistory {
  scope: "task" | "recent_tasks" | string;
  state: "ok" | "no_records" | "error";
  error?: string;
  items: LLMRouteTransition[];
  has_more: boolean;
  earliest_cursor?: number;
  snapshot_cursor?: number;
  retention_note?: string;
}

export interface LLMRouteRole {
  agent_key: string;
  source: string;
  available: boolean;
  availability?: LLMRouteAvailability;
  reason?: string;
  profile_id?: number;
  name?: string;
  format?: string;
  model?: string;
  effort?: string;
  effort_source?: "override" | "profile" | "unset";
}

export interface LLMRouteTaskRef {
  id: string;
  name?: string;
  status?: string;
  created_at?: number;
  failover_state?: string;
  failover_reason?: string;
}

export interface LLMRouteLastUsed {
  worker: string;
  profile_name?: string;
  model?: string;
  status?: string;
  at?: string;
}

export interface AgentLLMRoute {
  scope: "task" | "static" | string;
  agent: { key: string; name: string; kind: string; binding: number | null };
  task?: LLMRouteTaskRef;
  precedence: LLMRouteLayer[];
  roles: Record<string, LLMRouteRole>;
  chain: LLMRouteChainEntry[];
  active_profile_id?: number;
  failover_state?: string;
  failover_reason?: string;
  pool: LLMRoutePool;
  failover_policy: LLMRoutePolicy;
  history: LLMRouteHistory;
  /** 来自 llm_usage 记账的“最近一次实际使用”；仅任务视图且该泳道有记录时存在。 */
  last_used?: LLMRouteLastUsed;
  /** last_used 的边界说明（后端生成，前端原样展示）。 */
  history_note?: string;
  tasks: LLMRouteTaskRef[];
  observed_at: string;
  warnings: string[];
}

// ---- 内置 HTTPS 与证书管理 ----
export type TLSMode = "off" | "selfsigned" | "import" | "acme";

export interface TLSACMEConfig {
  identifiers: string[];
  email: string;
  staging: boolean;
  /** http-01 | tls-alpn-01 */
  challenge: string;
  http_addr: string;
  tls_addr: string;
}

export interface MFAStatus {
  enabled: boolean;
  bound_at?: string;
  recovery_codes_remaining: number;
}

export interface AdminHardening {
  path_prefix_enabled: boolean;
  path_prefix: string;
  host_allow_enabled: boolean;
  host_allowlist: string;
  /** 本次请求的有效 Host（已去端口/小写）；用于自锁提示。 */
  current_host?: string;
  /** 前缀是否已在运行期生效（关闭时为 false）。 */
  prefix_effective?: boolean;
}

export interface MFAStatus {
  enabled: boolean;
  bound_at?: string;
  recovery_codes_remaining: number;
}

export interface AdminHardening {
  path_prefix_enabled: boolean;
  path_prefix: string;
  host_allow_enabled: boolean;
  host_allowlist: string;
  /** 本次请求的有效 Host（已去端口/小写）；用于自锁提示。 */
  current_host?: string;
  /** 前缀是否已在运行期生效（关闭时为 false）。 */
  prefix_effective?: boolean;
}


export interface StatusBar {
  available: boolean;
  cpu_percent: number;
  mem_used: number; // bytes
  mem_total: number; // bytes
  disk_used_percent: number;
  uptime_seconds: number;
  sampled_at: string;
}

export interface EgressStatus {
  capture: boolean;
  strict: boolean;
  source: "recording" | "pool" | "global" | "strict-block" | "recording-unavailable" | "direct";
  proxy?: string;
  ready: boolean;
  blocked: boolean;
  reason?: string;
  ca_ready: boolean;
  pool_available: number;
  /** 目标请求实际会直连（未命中录制/池/全局，且未被 strict 阻断）。 */
  direct?: boolean;
  /** 已配置池或全局/上游代理，但本次仍会直连——静默泄漏信号。 */
  leaking?: boolean;
}


export interface TLSSettings {
  mode: TLSMode;
  https_addr: string;
  hsts: boolean;
  self_signed_sans: string[];
  firewall_auto: boolean;
  acme: TLSACMEConfig;
}

export interface TLSCertInfo {
  subject: string;
  issuer: string;
  sans: string[];
  not_before: string;
  not_after: string;
  /** selfsigned | import | acme | file */
  source: string;
}

export interface TLSACMEStatus {
  running: boolean;
  last_error?: string;
  next_renew?: string;
  identifiers?: string[];
  email?: string;
  staging?: boolean;
  challenge?: string;
}

export interface TLSStatus {
  mode: TLSMode;
  https_addr: string;
  cert?: TLSCertInfo;
  ca_available: boolean;
  last_error?: string;
  needs_restart: boolean;
  acme: TLSACMEStatus;
}

export interface TLSFirewallStatus {
  available: boolean;
  backend?: string;
  active?: boolean;
  hint?: string;
  error?: string;
  leases?: { id: string; port: number; proto: string; backend: string; expires_at: string }[];
}

export interface TLSStatusResp {
  status: TLSStatus;
  settings: TLSSettings;
  /** 当前进程是否真的以 TLS 监听。 */
  active: boolean;
  /** 当前进程实际监听的地址（与设置不同即需要重启）。 */
  active_addr?: string;
  /** 设置表里是否保存过监听地址；false 时以启动参数 -addr 为准。 */
  addr_saved?: boolean;
  listen_addr: string;
  urls: string[];
  firewall: TLSFirewallStatus;
  /** 容器部署（存在 /.dockerenv）：改监听端口需同步 compose ports。 */
  containerized?: boolean;
}

// ---- 知识库（KB v2）----
// 知识条目默认 draft；approved 才进入 agent 默认检索。quality_score 是启发式
// 质量分（0..1），只用于排序小幅加权。products/vuln_classes/platforms/cve_ids
// 是检索 facets，旧条目可能为空。
export interface KnowledgeEntry {
  id: number;
  title: string;
  description: string;
  detail: string;
  commands: string[];
  tags: string[];
  layer: string;
  origin: string;
  status: string;
  confidence: string;
  source: string;
  task_id?: number;
  finding_id?: number;
  uses: number;
  last_used_at?: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  quality_score?: number;
  products?: string[];
  vuln_classes?: string[];
  platforms?: string[];
  cve_ids?: string[];
  license?: string;
  verified_at?: string;
}

export interface KnowledgeEntryInput {
  title?: string;
  description?: string;
  detail?: string;
  commands?: string[];
  tags?: string[];
  layer?: string;
  status?: string;
  confidence?: string;
  source?: string;
  products?: string[];
  vuln_classes?: string[];
  platforms?: string[];
  cve_ids?: string[];
  license?: string;
}

export interface KnowledgeFacet {
  value: string;
  count: number;
}

export interface KnowledgeFacets {
  products: KnowledgeFacet[];
  vuln_classes: KnowledgeFacet[];
  platforms: KnowledgeFacet[];
  cve_ids: KnowledgeFacet[];
}

export interface KnowledgeRetrievalStats {
  days: number;
  total: number;
  zero_result: number;
  zero_result_rate: number;
  p95_latency_ms: number;
  actors: number;
  attributed_rate: number;
}

/** 资源自适应（GET/PUT /api/resource）。 */
export interface ResourceCapacity {
  cpu_cores: number;
  mem_total: number;
  mem_available: number;
  mem_current: number;
  disk_total: number;
  disk_free: number;
  load1: number;
  cgroup_v2: boolean;
  in_container: boolean;
  mem_from_cgroup?: boolean;
  cpu_from_cgroup?: boolean;
  warnings?: string[];
  detected_at?: string;
}

export interface ResourcePlan {
  enabled: boolean;
  mode: "auto" | "manual" | string;
  workers: number;
  task_concurrency: number;
  max_jobs: number;
  job_max_per_task: number;
  job_memory_mb: number;
  job_cpu_percent: number;
  job_runtime_s: number;
  scanner_scale: number;
  gomemlimit_mb: number;
  gomaxprocs: number;
  cracker_workload: number;
  cracker_runtime_s: number;
  reasons?: string[];
  generated_at?: string;
}

export interface ResourceManual {
  workers?: number;
  max_jobs?: number;
  job_max_per_task?: number;
  job_memory_mb?: number;
  job_cpu_percent?: number;
  scanner_scale?: number;
  gomemlimit_mb?: number;
  gomaxprocs?: number;
  cracker_workload?: number;
  cracker_runtime_s?: number;
}

export interface ResourceSettings {
  auto_tune: boolean;
  mode: "auto" | "manual";
  threshold_high: number;
  threshold_critical: number;
  auto_pause_scans: boolean;
  manual: ResourceManual;
}

/** 生效值：与计划分开，因为显式 workers / 任务并发设置优先于计划。 */
export interface ResourceEffective {
  workers?: number;
  task_concurrency_enabled?: boolean;
  task_concurrency_limit?: number;
  job_gate?: boolean;
  scanner_scale?: number;
  gomaxprocs?: number;
  gomemlimit_mb?: number;
}

export interface ResourceStatus {
  capacity: ResourceCapacity;
  plan: ResourcePlan;
  initialized: boolean;
  settings: ResourceSettings;
  effective?: ResourceEffective;
  usage: {
    mem_current: number;
    mem_total: number;
    load1: number;
    cgroup_v2: boolean;
    container: boolean;
  };
  generated_at?: string;
}

/** 原生 C2 监听器（GET /api/c2n/listeners 行）。path_token 只在创建响应里出现。 */
export interface C2NativeListener {
  id: number;
  task_id: number;
  name: string;
  kind: string;
  bind_host: string;
  port: number;
  path_token?: string;
  base_url: string;
  status: string; // running / stopped / error
  created_at?: string;
  updated_at?: string;
}

/** 原生 C2 会话（GET /api/c2n/sessions 行）。pending=待审批，rejected=终态。 */
export interface C2NativeSession {
  id: number;
  listener_id: number;
  session_id: string;
  host: string;
  username: string;
  os: string;
  arch: string;
  pid: number;
  remote_addr: string;
  status: "pending" | "online" | "offline" | "rejected" | string;
  first_seen: string;
  last_seen: string;
}

/** 原生 C2 任务（GET /api/c2n/sessions/{id}/tasks 行）。 */
export interface C2NativeTask {
  id: number;
  session_id: number;
  command: string;
  status: "pending" | "delivered" | "running" | "done" | "failed" | "cancelled" | string;
  approval_status: "approved" | "required" | "rejected" | string;
  output?: string;
  output_truncated?: boolean;
  error?: string;
  created_at: string;
  started_at?: string;
  finished_at?: string;
}

/** 原生 C2 事件（GET /api/c2n/events 行）。 */
export interface C2NativeEvent {
  id: number;
  listener_id?: number;
  session_id?: number;
  level: string;
  category: string;
  message: string;
  created_at: string;
}

/** Payload Lab 模板（GET /api/payload-lab/templates 行）。 */
export interface PayloadTemplate {
  id: string;
  name: string;
  language: string;
  ext: string;
  description: string;
  params: string[];
}

/** Payload Lab 自检发现（level: info | warn | high）。 */
export interface PayloadFinding {
  level: string;
  rule: string;
  message: string;
  line?: number;
}

export interface PayloadScanResult {
  findings: PayloadFinding[];
  clean: boolean;
}

/** Payload Lab 构建结果（POST /api/payload-lab/build 的 result）。 */
export interface PayloadBuildResult {
  source: string;
  sha256: string;
  size: number;
  template: string;
  language: string;
  ext: string;
  encoders: string[];
  scan: PayloadScanResult;
  params: Record<string, string>;
}

/** Payload Lab 构建历史行（GET /api/payload-lab/builds 行）。 */
export interface PayloadBuildRow {
  id: number;
  task_id: number;
  template: string;
  language: string;
  encoders?: string[];
  sha256: string;
  size: number;
  path: string;
  created_by: string;
  created_at: string;
// ─── LLM 额度卡片（v0.11 移植）───
}
export interface LLMQuotaWindow {
  key: string;
  label: string;
  // 已用百分比（0–100）；卡片按「剩余 = 100 - utilization」展示。
  utilization: number;
  resets_at?: string;
  used_value_usd?: number;
  limit_value_usd?: number;
}

export interface LLMQuotaBalance {
  remaining?: number;
  used?: number;
  total?: number;
  unit?: string;
}

export interface LLMQuotaSnapshot {
  plan?: string;
  windows?: LLMQuotaWindow[];
  balance?: LLMQuotaBalance;
}

export interface LLMQuotaLocalWindow {
  calls: number;
  tokens: number;
  cost_usd: number;
  cost_known: boolean;
}

export interface LLMQuotaView {
  profile_id: number;
  profile_name: string;
  template: string;
  detected_template: string;
  template_explicit: boolean;
  enabled: boolean;
  interval_minutes: number;
  account_id?: string;
  credential_hint?: string;
  status: "" | "ok" | "error" | "no_plan" | "disabled";
  error?: string;
  snapshot?: LLMQuotaSnapshot | null;
  fetched_at?: string;
  local_5h: LLMQuotaLocalWindow;
  local_7d: LLMQuotaLocalWindow;
}

export interface LLMQuotaTemplateMeta {
  id: string;
  label: string;
  needs_credential: boolean;
  credential_label?: string;
  needs_account_id: boolean;
  account_id_label?: string;
  auto_detect: boolean;
  show_balance: boolean;
  uses_profile_api_key: boolean;
  credential_required: boolean;
}

export interface LLMQuotasResponse {
  quotas: LLMQuotaView[];
  templates: LLMQuotaTemplateMeta[];
}


// ---- WebShell 台账（S2）----
export interface WebShellRow {
  id: number;
  task_id: number;
  asset_id?: number;
  name: string;
  url: string;
  method: string;
  encoding: string;
  kind?: string;
  host?: string;
  os?: string;
  privilege?: string;
  path?: string;
  note?: string;
  finding_id?: number;
  source?: string;
  authorized: boolean;
  created_at?: string;
  updated_at?: string;
  last_used_at?: string;
  last_checked_at?: string;
  last_error?: string;
  last_status?: number;
}
export interface WebShellStats {
  alive: number;
  dead: number;
  unchecked: number;
  by_task: Record<string, number>;
}
