"use client";

import * as React from "react";

import Link from "next/link";

import {
  DndContext,
  type DragEndEvent,
  DragOverlay,
  type DragStartEvent,
  KeyboardSensor,
  PointerSensor,
  useDraggable,
  useDroppable,
  useSensor,
  useSensors,
} from "@dnd-kit/core";
import {
  ArchiveIcon,
  ArrowDownIcon,
  ArrowUpDownIcon,
  ArrowUpIcon,
  ChevronRightIcon,
  EyeIcon,
  FolderInputIcon,
  GripVerticalIcon,
  Loader2Icon,
  PaperclipIcon,
  PauseIcon,
  PencilIcon,
  PinIcon,
  PinOffIcon,
  PlayCircleIcon,
  PlayIcon,
  PlusIcon,
  RotateCcwIcon,
  SaveIcon,
  SearchIcon,
  SlidersHorizontalIcon,
  StarIcon,
  TagsIcon,
  Trash2Icon,
  Undo2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { AssetInterceptRulesEditor } from "@/components/asset-intercept-rules-editor";
import { StatHero } from "@/components/stat-hero";
import { StatusBadge } from "@/components/status-badge";
import { TablePagination } from "@/components/table-pagination";
import { TaskLLMProfileChain } from "@/components/task-llm-profile-chain";
import { TaskTemplateControls } from "@/components/task-template-controls";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  Combobox,
  ComboboxChip,
  ComboboxChips,
  ComboboxChipsInput,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxItem,
  ComboboxList,
  ComboboxValue,
} from "@/components/ui/combobox";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldGroup,
  FieldLabel,
  FieldLegend,
  FieldSet,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemMedia, ItemTitle } from "@/components/ui/item";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Progress } from "@/components/ui/progress";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  Sheet,
  SheetClose,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { api } from "@/lib/api";
import { useT } from "@/lib/i18n/i18n-provider";
import { tfNow } from "@/lib/i18n/now";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { type SortDirection, useStoredSortPreference } from "@/lib/sort-preference";
import { taskStatusView } from "@/lib/status";
import type {
  AssetInterceptRuleInput,
  ChatAttachment,
  CleanupJob,
  Company,
  DeleteTaskOptions,
  DeleteTaskResult,
  LLMProfile,
  Task,
  TaskArchive,
  TaskArchiveState,
  TaskAuthConfigInput,
  TaskCategory,
  TaskStatus,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import { BatchCreateDialog } from "./_components/batch-create-dialog";

// fmtBytes renders a human file size for the upload manifest.
function fmtBytes(n: number): string {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

// UPLOAD_MARKER labels the auto-appended block of uploaded-file paths inside the task
// description, so re-uploads append under the same block instead of adding a new header.
const UPLOAD_MARKER = "【上传文件（绝对路径）】";

// appendUploads folds newly-uploaded files' ABSOLUTE paths into the description as a
// Read/Bash-friendly manifest — the worker opens them by path. Keeps one marked block:
// first upload adds the header, later uploads append bullets under it.
function appendUploads(desc: string, atts: ChatAttachment[]): string {
  const bullets = atts.map((a) => `- ${a.abs ?? a.path}（${fmtBytes(a.size)}）`).join("\n");
  if (desc.includes(UPLOAD_MARKER)) {
    return `${desc.replace(/\s*$/, "")}\n${bullets}\n`;
  }
  const head = desc.trim() ? `${desc.replace(/\s*$/, "")}\n\n` : "";
  return `${head}${UPLOAD_MARKER} worker 可用 Read/Bash 按路径打开：\n${bullets}\n`;
}

// POLL_MS is the task-list refresh interval. Task state moves on the server (planner /
// worker), so the list has to be pulled; 10s is plenty for status / 进度 / token 变化.
const POLL_MS = 10_000;
const MAX_SOURCE_TASKS = 8;

// fmtTokens renders a compact token count (1234 → 1.2k, 2_000_000 → 2M).
function fmtTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(n >= 10_000_000 ? 0 : 1)}M`;
  if (n >= 1000) return `${(n / 1000).toFixed(n >= 10000 ? 0 : 1)}k`;
  return String(n);
}

// fmtDuration renders a run duration in seconds as a compact human string.
function fmtDuration(sec: number): string {
  if (sec <= 0) return "—";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

// taskDuration is the task's run duration in seconds: created → now while running,
// created → completion for a finished task, else created → last activity. 0 when it
// never ran (no activity yet).
// taskStalled 判断一个「running 但 0 个 Worker」的任务是否疑似卡住。
//
// 判据是 last_activity_unix（最后一次 planner/worker 活动）距今超过阈值。
// 阈值取 20 分钟：planner 心跳是 10 分钟，所以正常情况下最长 10 分钟就该有
// 一次活动；20 分钟说明连心跳都没生效——多半是某一轮规划卡住把 runRound
// 堵死了，后续唤醒全进不来。
//
// 刚启动的任务还没有 last_activity（0/undefined），那不算卡住——它可能只是
// 还没跑第一轮。
const TASK_STALL_SECONDS = 20 * 60;

function taskStalled(task: Task, nowSec: number): boolean {
  const last = task.last_activity_unix ?? 0;
  if (!last) return false;
  return nowSec - last > TASK_STALL_SECONDS;
}

function taskDuration(task: Task, nowSec: number): number {
  const start = task.created_unix ?? 0;
  if (!start) return 0;
  const end =
    task.status === "running"
      ? nowSec
      : task.completed_unix && task.completed_unix > 0
        ? task.completed_unix
        : (task.last_activity_unix ?? 0);
  return end > start ? end - start : 0;
}

// deleteDetails takes only the countable part of the result so callers can pass an
// aggregate accumulated over a bulk delete.
type DeleteCounts = Omit<DeleteTaskResult, "deleted" | "cleanup_warning">;

function deleteDetails(result: DeleteCounts): string[] {
  const details: string[] = [];
  if (result.assets_deleted > 0)
    details.push(tfNow("tasks.i345", "删除资产 {assetsDeleted} 条", { assetsDeleted: result.assets_deleted }));
  if (result.assets_detached > 0)
    details.push(
      tfNow("tasks.i346", "解除共享资产关联 {assetsDetached} 条", { assetsDetached: result.assets_detached }),
    );
  if (result.traffic_deleted > 0)
    details.push(tfNow("tasks.i347", "删除流量 {trafficDeleted} 条", { trafficDeleted: result.traffic_deleted }));
  if (result.files_deleted) details.push(tfNow("tasks.i348", "删除任务文件"));
  if (result.findings_deleted > 0)
    details.push(tfNow("tasks.i349", "删除漏洞 {findingsDeleted} 条", { findingsDeleted: result.findings_deleted }));
  if (result.llm_records_deleted > 0)
    details.push(
      tfNow("tasks.i350", "删除 LLM 请求/响应记录 {llmRecordsDeleted} 条", {
        llmRecordsDeleted: result.llm_records_deleted,
      }),
    );
  return details;
}

function deleteSummary(result: DeleteTaskResult): string {
  const details = deleteDetails(result);
  return details.length > 0
    ? tfNow("tasks.i351", "任务已删除（{join}）", { join: details.join("，") })
    : tfNow("tasks.i352", "任务已删除");
}

const CLEANUP_KIND_LABEL: Record<string, string> = {
  traffic: tfNow("tasks.i353", "流量索引"),
  llm: tfNow("tasks.i354", "LLM 审计"),
  files: tfNow("tasks.i355", "任务文件"),
};

function cleanupKindLabel(kind: string): string {
  return CLEANUP_KIND_LABEL[kind] ?? kind;
}

function cleanupProgress(job: CleanupJob): string {
  if (job.state === "failed") return tfNow("tasks.failed", "失败");
  if (job.state === "pending") return tfNow("status.task.queued", "排队中");
  if (job.total > 0) return `${Math.min(100, Math.round((job.done / job.total) * 100))}%`;
  return tfNow("status.finding.in_progress", "处理中");
}

// CleanupBanner keeps the difference between “任务已经删掉” and “磁盘上的重活
// 还在跑” visible. Traffic cleanup is deliberately asynchronous; hiding it would
// make a long batch look like a hang.
function CleanupBanner({
  jobs,
  retrying,
  onRetry,
}: {
  jobs: CleanupJob[];
  retrying: boolean;
  onRetry: (id: number) => void;
}) {
  const active = jobs.filter((job) => job.state === "pending" || job.state === "running");
  const failed = jobs.filter((job) => job.state === "failed");
  if (active.length === 0 && failed.length === 0) return null;

  return (
    <Card className="mx-4 border-primary/30 bg-primary/5 lg:mx-6">
      <CardContent className="flex flex-col gap-3 p-4">
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <Loader2Icon className="size-4 animate-spin text-primary" />
          <span className="font-medium">
            {active.length > 0
              ? tfNow("tasks.i356", "正在后台清理 {length} 项", { length: active.length })
              : tfNow("tasks.i357", "有清理作业失败")}
          </span>
          <span className="text-muted-foreground text-xs">
            {tfNow("tasks.i704", "任务已从列表移除；流量、LLM 审计与任务文件正在分批清理，可离开本页。")}
          </span>
        </div>
        <div className="flex flex-col gap-1.5">
          {active.slice(0, 6).map((job) => (
            <div key={job.id} className="flex flex-wrap items-center gap-2 text-xs">
              <Badge variant="secondary">{cleanupKindLabel(job.kind)}</Badge>
              {job.task_id != null && <span className="font-mono">#{job.task_id}</span>}
              <span className="text-muted-foreground tabular-nums">
                {job.done.toLocaleString()}
                {job.total > 0 ? ` / ${job.total.toLocaleString()}` : ""} · {cleanupProgress(job)}
              </span>
            </div>
          ))}
          {active.length > 6 && <span className="text-muted-foreground text-xs">{tfNow("tasks.i705", "…等")} {active.length} {tfNow("common.items", "项")}</span>}
          {failed.map((job) => (
            <div key={job.id} className="flex flex-wrap items-center gap-2 text-xs">
              <Badge variant="destructive">{cleanupKindLabel(job.kind)}</Badge>
              {job.task_id != null && <span className="font-mono">#{job.task_id}</span>}
              <span className="max-w-[42rem] truncate text-muted-foreground" title={job.last_error}>
                {job.last_error || tfNow("tasks.i358", "清理失败")}
              </span>
              <Button size="sm" variant="outline" disabled={retrying} onClick={() => onRetry(job.id)}>
                {retrying && <Spinner data-icon="inline-start" />}
                {tfNow("common.retry", "重试")}
              </Button>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}

// fmtDateTime renders a unix-seconds timestamp as a compact local date-time
// (MM-DD HH:mm), or "—" when unset.
function fmtDateTime(unix?: number): string {
  if (!unix || unix <= 0) return "—";
  const d = new Date(unix * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

const STATUS_OPTIONS: { value: TaskStatus }[] = [
  { value: "created" },
  { value: "queued" },
  { value: "running" },
  { value: "paused" },
  { value: "done" },
  { value: "failed" },
  { value: "timeout" },
];

// Select 不接受空字符串 value,所以「无分类」在筛选器、新建表单和批量移动里
// 统一用这个哨兵值,提交时再翻译成后端的 null。
const UNCATEGORIZED_VALUE = "uncategorized";

// 可暂停 = 非终态且未暂停,与后端 applyTaskControlWithCause 的门控一致
// (done/failed/timeout 为终态);paused 才可继续。行内按钮与批量控制共用此判断,
// 两边不会出现一个可点、另一个不可点的分歧。
const PAUSABLE_STATUSES = new Set<TaskStatus>(["created", "queued", "running"]);

// taskEffectiveStatus：created_only（只登记未开跑）是独立视图状态，优先于 paused/status。
function taskEffectiveStatus(task: Task): string {
  if (task.created_only) return "created_only";
  return task.paused && PAUSABLE_STATUSES.has(task.status) ? "paused" : task.status;
}
const ARCHIVABLE_STATUSES = new Set<TaskStatus>(["paused", "done", "failed", "timeout"]);

function taskControlAction(status: TaskStatus): "pause" | "resume" | null {
  if (status === "paused") return "resume";
  if (PAUSABLE_STATUSES.has(status)) return "pause";
  return null;
}

type TaskSortField = "id" | "created" | "duration" | "status";

const TASK_SORT_FIELDS: readonly TaskSortField[] = ["id", "created", "duration", "status"];
const TASK_SORT_PREFERENCE_KEY = "pojun_task_list_sort";
const TASK_FILTER_PREFERENCE_KEY = "pojun_task_list_filters";

const TASK_STATUS_RANK = new Map(STATUS_OPTIONS.map((option, index) => [option.value, index]));

function taskIsPinned(task: Task): boolean {
  return task.pinned ?? Boolean(task.pinned_at);
}

function compareTaskIDs(left: string, right: string): number {
  return left.localeCompare(right, undefined, { numeric: true, sensitivity: "base" });
}

function taskCreatedUnix(task: Task): number {
  if (task.created_unix) return task.created_unix;
  const parsed = Date.parse(task.created_at);
  return Number.isNaN(parsed) ? 0 : Math.floor(parsed / 1000);
}

function compareTasks(left: Task, right: Task, field: TaskSortField, direction: SortDirection, nowSec: number): number {
  const leftPinned = taskIsPinned(left);
  const rightPinned = taskIsPinned(right);
  if (leftPinned !== rightPinned) return leftPinned ? -1 : 1;
  if (leftPinned && left.pinned_at !== right.pinned_at) {
    return (right.pinned_at ?? "").localeCompare(left.pinned_at ?? "");
  }

  let compared = 0;
  switch (field) {
    case "created":
      compared = taskCreatedUnix(left) - taskCreatedUnix(right);
      break;
    case "duration":
      compared = taskDuration(left, nowSec) - taskDuration(right, nowSec);
      break;
    case "status":
      compared = (TASK_STATUS_RANK.get(left.status) ?? 0) - (TASK_STATUS_RANK.get(right.status) ?? 0);
      break;
    default:
      compared = compareTaskIDs(left.id, right.id);
  }
  if (compared !== 0) return direction === "asc" ? compared : -compared;
  return -compareTaskIDs(left.id, right.id);
}

export default function TasksPage() {
  const { t, tf } = useT();
  const [activeTab, setActiveTab] = React.useState("current");
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [categories, setCategories] = React.useState<TaskCategory[]>([]);
  const [categoriesLoaded, setCategoriesLoaded] = React.useState(false);
  const [query, setQuery] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState<TaskStatus | "all">("all");
  const [categoryFilter, setCategoryFilter] = React.useState("all");
  const [filtersHydrated, setFiltersHydrated] = React.useState(false);
  const [sortPreference, setSortPreference, sortHydrated] = useStoredSortPreference(
    TASK_SORT_PREFERENCE_KEY,
    TASK_SORT_FIELDS,
    "id",
    "desc",
  );
  const { field: sortField, direction: sortDirection } = sortPreference;
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);
  const [nowSec, setNowSec] = React.useState(() => Math.floor(Date.now() / 1000));
  const [batchControlling, setBatchControlling] = React.useState<"pause" | "resume" | null>(null);
  const [movingCategory, setMovingCategory] = React.useState(false);
  // 冷启动引导：LLM 通道一个都没有时，新建任务必然跑不起来（体检 O1——此前
  // 允许空链提交，任务跑到引擎才失败）。null=探测中，不拦截。
  const [llmReady, setLlmReady] = React.useState<boolean | null>(null);
  const [cleanupJobs, setCleanupJobs] = React.useState<CleanupJob[]>([]);
  const [retryingCleanup, setRetryingCleanup] = React.useState(false);

  // 删除后的流量/LLM/文件清理由服务端队列完成；这里只轮询进行中的作业，
  // 让用户知道“任务已经消失，但磁盘上的重活还在跑”。
  React.useEffect(() => {
    let alive = true;
    const tick = async () => {
      try {
        const res = await api.cleanupJobs(false);
        if (alive) {
          setCleanupJobs(res.jobs.filter((job) => job.state !== "done"));
        }
      } catch {
        // 清理状态是辅助信息，探测失败不打扰用户。
      }
    };
    void tick();
    const timer = window.setInterval(tick, 5000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, []);

  React.useEffect(() => {
    let alive = true;
    api
      .llmProfiles()
      .then((profiles) => {
        if (alive) setLlmReady(profiles.length > 0);
      })
      .catch(() => {
        // 探测失败不拦截创建——别因为一个只读探测把人挡死，让执行时报错兜底。
        if (alive) setLlmReady(null);
      });
    return () => {
      alive = false;
    };
  }, []);

  React.useEffect(() => {
    const raw = getLocalStorageValue(TASK_FILTER_PREFERENCE_KEY);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as { status?: unknown; category?: unknown };
        if (parsed.status === "all" || STATUS_OPTIONS.some((option) => option.value === parsed.status)) {
          setStatusFilter(parsed.status as TaskStatus | "all");
        }
        if (
          typeof parsed.category === "string" &&
          (parsed.category === "all" || parsed.category === UNCATEGORIZED_VALUE || /^\d+$/.test(parsed.category))
        ) {
          setCategoryFilter(parsed.category);
        }
      } catch {
        // Ignore malformed or legacy preferences and retain the defaults.
      }
    }
    setFiltersHydrated(true);
  }, []);

  React.useEffect(() => {
    if (!filtersHydrated) return;
    setLocalStorageValue(
      TASK_FILTER_PREFERENCE_KEY,
      JSON.stringify({ status: statusFilter, category: categoryFilter }),
    );
  }, [categoryFilter, filtersHydrated, statusFilter]);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return tasks.filter((t) => {
      if (statusFilter !== "all" && t.status !== statusFilter) return false;
      if (categoryFilter === UNCATEGORIZED_VALUE && t.category_id != null) return false;
      if (
        categoryFilter !== "all" &&
        categoryFilter !== UNCATEGORIZED_VALUE &&
        String(t.category_id) !== categoryFilter
      )
        return false;
      if (!q) return true;
      return (
        (t.name ?? "").toLowerCase().includes(q) ||
        (t.category_name ?? "").toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q) ||
        t.goal.toLowerCase().includes(q) ||
        t.id.toLowerCase().includes(q)
      );
    });
  }, [tasks, query, statusFilter, categoryFilter]);

  const sortNowSec = sortField === "duration" ? nowSec : 0;
  const ordered = React.useMemo(() => {
    return [...filtered].sort((left, right) => compareTasks(left, right, sortField, sortDirection, sortNowSec));
  }, [filtered, sortDirection, sortField, sortNowSec]);

  const sortTasksBy = React.useCallback(
    (field: TaskSortField) => {
      setSortPreference((current) => {
        if (current.field !== field) return { field, direction: "desc" };
        return { field, direction: current.direction === "asc" ? "desc" : "asc" };
      });
    },
    [setSortPreference],
  );

  // reset to page 1 whenever filters or ordering change
  // biome-ignore lint/correctness/useExhaustiveDependencies: both filters intentionally reset pagination.
  React.useEffect(() => {
    setPage(1);
  }, [query, statusFilter, categoryFilter, sortField, sortDirection]);

  const paginated = React.useMemo(
    () => ordered.slice((page - 1) * pageSize, page * pageSize),
    [ordered, page, pageSize],
  );

  // 多选删除:选择跨翻页/筛选保留,只在任务真的消失(被删或后端不再返回)时收敛。
  const [selectedIds, setSelectedIds] = React.useState<Set<string>>(() => new Set());

  React.useEffect(() => {
    setSelectedIds((prev) => {
      if (prev.size === 0) return prev;
      const live = new Set(tasks.map((t) => t.id));
      const next = new Set([...prev].filter((id) => live.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [tasks]);

  const toggleSelected = React.useCallback((id: string, checked: boolean) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);

  const pageIds = React.useMemo(() => paginated.map((t) => t.id), [paginated]);
  const pageSelectedCount = React.useMemo(
    () => pageIds.filter((id) => selectedIds.has(id)).length,
    [pageIds, selectedIds],
  );
  let headerChecked: boolean | "indeterminate" = false;
  if (pageIds.length > 0 && pageSelectedCount === pageIds.length) {
    headerChecked = true;
  } else if (pageSelectedCount > 0) {
    headerChecked = "indeterminate";
  }

  const toggleSelectedPage = React.useCallback(
    (checked: boolean) => {
      setSelectedIds((prev) => {
        const next = new Set(prev);
        for (const id of pageIds) {
          if (checked) next.add(id);
          else next.delete(id);
        }
        return next;
      });
    },
    [pageIds],
  );

  // lastRef holds the previous poll's serialized payload: the list is re-fetched every
  // POLL_MS but usually comes back unchanged, and setTasks on an identical payload would
  // re-render the whole page for nothing. Bail out when it matches.
  const lastRef = React.useRef<string>("");

  // 请求序号防竞态：晚到的旧响应不得覆盖新筛选下的新数据（内部版 v0.12.63 取长）。
  const taskLoadSeq = React.useRef(0);

  const load = React.useCallback(() => {
    const seq = ++taskLoadSeq.current;
    api
      .tasks()
      .then((r) => {
        if (seq !== taskLoadSeq.current) return;
        const next = r.tasks.map((t) => (t.id === r.active ? { ...t, active: true } : t));
        const sig = JSON.stringify(next);
        if (sig === lastRef.current) return;
        lastRef.current = sig;
        setTasks(next);
      })
      .catch(() => {
        // Polling is best-effort; the next interval retries automatically.
      });
  }, []);

  const loadCategories = React.useCallback(() => {
    api
      .taskCategories()
      .then((next) => {
        setCategories(next);
        setCategoriesLoaded(true);
      })
      .catch(() => {
        // Category management remains retryable without blocking the task list.
      });
  }, []);

  // 偏好水合完成前不发首查：否则先用默认排序拉一页，再被水合后的条件覆盖，
  // 后退/刷新时短暂显示错误列表（内部版 v0.12.63 取长）。
  const preferencesReady = filtersHydrated && sortHydrated;

  React.useEffect(() => {
    if (!preferencesReady) return;
    load();
    loadCategories();
    const i = setInterval(load, POLL_MS);
    return () => clearInterval(i);
  }, [preferencesReady, load, loadCategories]);

  const refreshCategoriesAndTasks = React.useCallback(() => {
    lastRef.current = "";
    loadCategories();
    load();
  }, [load, loadCategories]);

  const applyTaskCategoryMove = React.useCallback(
    (taskID: string, category: TaskCategory | null) => {
      setTasks((current) => {
        const next = current.map((task) =>
          task.id === taskID ? { ...task, category_id: category?.id, category_name: category?.name } : task,
        );
        lastRef.current = JSON.stringify(next);
        return next;
      });
      loadCategories();
    },
    [loadCategories],
  );

  React.useEffect(() => {
    if (!categoriesLoaded) return;
    if (categoryFilter === "all" || categoryFilter === UNCATEGORIZED_VALUE) return;
    if (!categories.some((category) => String(category.id) === categoryFilter)) setCategoryFilter("all");
  }, [categories, categoriesLoaded, categoryFilter]);

  // 只在确有 running 任务时才每秒 tick——其余情况「运行时长」是静态值,空转的 tick 会白白
  // 重渲染整张表。
  const hasRunning = React.useMemo(() => tasks.some((t) => t.status === "running"), [tasks]);

  // tick every second so running tasks' 运行时长 counts up live.
  React.useEffect(() => {
    if (!hasRunning) return;
    setNowSec(Math.floor(Date.now() / 1000));
    const i = setInterval(() => setNowSec(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(i);
  }, [hasRunning]);

  const deleteTask = React.useCallback(
    async (id: string, options: DeleteTaskOptions) => {
      try {
        const result = await api.deleteTask(id, options);
        const suffix =
          result.cleanup_queued || options.delete_traffic || options.delete_llm_records || options.delete_files
            ? tfNow("tasks.i359", "；流量/文件/审计清理已转后台")
            : "";
        if (result.cleanup_warning) {
          toast.warning(
            tfNow("tasks.i360", "{result}{suffix}；部分外部数据清理未完成：{cleanupWarning}", {
              result: deleteSummary(result),
              suffix: suffix,
              cleanupWarning: result.cleanup_warning,
            }),
          );
        } else {
          toast.success(`${deleteSummary(result)}${suffix}`);
        }
        load();
      } catch (e) {
        toast.error(tfNow("chat.i029", "删除失败：{message}", { message: (e as Error).message }));
        throw e;
      }
    },
    [load],
  );

  // controlTask 是行内暂停/继续:批量走 controlTasksBatch,单行走单任务接口,省去
  // 「先勾选再点批量」。清空 lastRef 让下一次轮询即使负载相同也照单接收,否则状态
  // 回写会被去重挡掉、按钮看起来没反应。
  const controlTask = React.useCallback(
    async (id: string, action: "pause" | "resume") => {
      try {
        const result = await api.controlTask(id, action);
        toast.success(
          action === "pause"
            ? tfNow("tasks.i361", "任务 #{id} 已暂停", { id: id })
            : tfNow("tasks.i362", "任务 #{id} 已继续{queued}", {
                id: id,
                queued: result.queued ? tfNow("tasks.i363", "，已进入队列") : "",
              }),
        );
      } catch (e) {
        toast.error(
          tfNow("tasks.i364", "{pause}失败：{message}", {
            pause: action === "pause" ? tfNow("tasks.control.pause", "暂停") : tfNow("tasks.i365", "继续"),
            message: (e as Error).message,
          }),
        );
      } finally {
        // 无论成败都刷新:失败多半是状态已变化,重新拉取才能让按钮回到正确形态。
        lastRef.current = "";
        load();
      }
    },
    [load],
  );

  const renameTask = React.useCallback(
    async (task: Task, name: string) => {
      try {
        await api.renameTask(task.id, name);
        toast.success(tfNow("tasks.i366", "任务 #{id} 已重命名", { id: task.id }));
        lastRef.current = "";
        load();
      } catch (error) {
        toast.error(tfNow("chat.i036", "重命名失败：{message}", { message: (error as Error).message }));
        throw error;
      }
    },
    [load],
  );

  // restartTask 是超时任务的「重新启动」：timeout → running 续跑，图谱/发现全部保留。
  // 重复点击由后端原子守卫兜底（非 timeout 状态返回 409），这里照常刷新列表回显。
  const restartTask = React.useCallback(
    async (id: string) => {
      try {
        const result = await api.restartTask(id);
        toast.success(
          tfNow("tasks.i367", "任务 #{id} 已重新启动{resetIntents}", {
            id: id,
            resetIntents:
              result.reset_intents > 0
                ? tfNow("tasks.i334", "，{resetIntents} 条残留意图已重置", { resetIntents: result.reset_intents })
                : "",
          }),
        );
      } catch (e) {
        toast.error(tfNow("tasks.i335", "重新启动失败：{message}", { message: (e as Error).message }));
      } finally {
        lastRef.current = "";
        load();
      }
    },
    [load],
  );

  // reopenTask 终态恢复续跑（批七 A11）：保留全部成果、只重置预算继续跑。
  // 覆盖 done/failed（timeout 走 restartTask）；重复点击由后端守卫兜底（非终态 409）。
  const reopenTask = React.useCallback(
    async (task: Task) => {
      try {
        const result = await api.reopenTask(task.id);
        if (result.queued) {
          toast.success(tfNow("tasks.reopenQueued", "任务 #{id} 已恢复续跑（并发已满，排队等待空位）", { id: task.id }));
        } else {
          toast.success(tfNow("tasks.reopenOk", "任务 #{id} 已恢复续跑：成果全部保留，预算已重置", { id: task.id }));
        }
      } catch (e) {
        toast.error(tfNow("tasks.reopenFail", "恢复失败：{message}", { message: (e as Error).message }));
      } finally {
        lastRef.current = "";
        load();
      }
    },
    [load],
  );

  const toggleTaskPinned = React.useCallback(
    async (task: Task) => {
      const pinned = taskIsPinned(task);
      try {
        await api.pinTask(task.id, !pinned);
        toast.success(
          pinned
            ? tfNow("tasks.i368", "任务 #{id} 已取消置顶", { id: task.id })
            : tfNow("tasks.i369", "任务 #{id} 已置顶", { id: task.id }),
        );
        lastRef.current = "";
        load();
      } catch (error) {
        toast.error(
          tfNow("chat.i035", "{pinned}失败：{message}", {
            pinned: pinned ? tfNow("chat.i020", "取消置顶") : tfNow("chat.i021", "置顶"),
            message: (error as Error).message,
          }),
        );
        throw error;
      }
    },
    [load],
  );

  const queueTaskArchive = React.useCallback(
    async (task: Task) => {
      try {
        await api.archiveTask(task.id);
        toast.success(tfNow("tasks.i370", "任务 #{id} 已进入归档队列", { id: task.id }));
        setActiveTab("archived");
        lastRef.current = "";
        load();
      } catch (error) {
        toast.error(tfNow("tasks.i332", "归档失败：{message}", { message: (error as Error).message }));
        throw error;
      }
    },
    [load],
  );

  // deleteTasks 逐个删除所选任务:后端没有批量接口,且单次删除会连带清理资产/流量/文件,
  // 串行执行以免一次性打爆后端;成功的从选中集移除,失败的保留以便重试。
  const deleteTasks = React.useCallback(
    async (ids: string[], options: DeleteTaskOptions, onProgress: (done: number) => void) => {
      const total: DeleteCounts = {
        assets_deleted: 0,
        assets_detached: 0,
        traffic_deleted: 0,
        files_deleted: false,
        findings_deleted: 0,
        llm_records_deleted: 0,
      };
      const deleted: string[] = [];
      const failed: { id: string; message: string }[] = [];
      const warnings: string[] = [];

      for (const id of ids) {
        try {
          const r = await api.deleteTask(id, options);
          total.assets_deleted += r.assets_deleted;
          total.assets_detached += r.assets_detached;
          total.traffic_deleted += r.traffic_deleted;
          total.files_deleted = total.files_deleted || r.files_deleted;
          total.findings_deleted += r.findings_deleted;
          total.llm_records_deleted += r.llm_records_deleted;
          if (r.cleanup_warning) warnings.push(`#${id}：${r.cleanup_warning}`);
          deleted.push(id);
        } catch (e) {
          failed.push({ id, message: (e as Error).message });
        }
        onProgress(deleted.length + failed.length);
      }

      if (deleted.length > 0) {
        setSelectedIds((prev) => {
          const next = new Set(prev);
          for (const id of deleted) next.delete(id);
          return next;
        });
        const details = deleteDetails(total);
        const summary = tfNow("tasks.i371", "已删除 {length} 个任务{join}", {
          length: deleted.length,
          join: details.length > 0 ? `（${details.join("，")}）` : "",
        });
        if (warnings.length > 0) {
          toast.warning(
            tfNow("tasks.i372", "{summary}；部分外部数据清理未完成：{join}", {
              summary: summary,
              join: warnings.join("；"),
            }),
          );
        } else {
          toast.success(summary);
        }
      }
      if (failed.length > 0) {
        const head = failed
          .slice(0, 3)
          .map((f) => `#${f.id}（${f.message}）`)
          .join("；");
        toast.error(
          tfNow("tasks.i373", "{length} 个任务删除失败：{head}{length2}", {
            length: failed.length,
            head: head,
            length2: failed.length > 3 ? tfNow("chat.i033", " 等") : "",
          }),
        );
      }
      load();
    },
    [load],
  );

  const selectedTasks = React.useMemo(() => tasks.filter((task) => selectedIds.has(task.id)), [tasks, selectedIds]);
  const pausableTaskIDs = React.useMemo(
    () => selectedTasks.filter((task) => taskControlAction(task.status) === "pause").map((task) => task.id),
    [selectedTasks],
  );
  const resumableTaskIDs = React.useMemo(
    () => selectedTasks.filter((task) => taskControlAction(task.status) === "resume").map((task) => task.id),
    [selectedTasks],
  );
  const archivableTaskIDs = React.useMemo(
    () => selectedTasks.filter((task) => ARCHIVABLE_STATUSES.has(task.status) && !task.queued).map((task) => task.id),
    [selectedTasks],
  );

  const archiveSelectedTasks = React.useCallback(async () => {
    if (archivableTaskIDs.length === 0) return;
    const result = await api.archiveTasks(archivableTaskIDs);
    const succeeded = result.items.filter((item) => item.ok);
    const failed = result.items.filter((item) => !item.ok);
    if (succeeded.length > 0)
      toast.success(tfNow("tasks.i374", "已将 {length} 个任务加入归档队列", { length: succeeded.length }));
    if (failed.length > 0) {
      toast.error(
        tfNow("tasks.i375", "{length} 个任务无法归档：{join}", {
          length: failed.length,
          join: failed
            .slice(0, 3)
            .map((item) =>
              tfNow("tasks.i376", "#{id}（{error}）", {
                id: item.id,
                error: item.error || tfNow("tasks.i377", "状态已变化"),
              }),
            )
            .join("；"),
        }),
      );
    }
    setSelectedIds(new Set());
    setActiveTab("archived");
    lastRef.current = "";
    load();
  }, [archivableTaskIDs, load]);

  const controlSelectedTasks = React.useCallback(
    async (action: "pause" | "resume", ids: string[]) => {
      if (ids.length === 0 || batchControlling) return;
      if (ids.length > 100) {
        toast.error(tfNow("tasks.i378", "一次最多控制 100 个任务"));
        return;
      }
      setBatchControlling(action);
      try {
        const result = await api.controlTasksBatch(ids, action);
        const succeeded = result.items.filter((item) => item.ok);
        const failed = result.items.filter((item) => !item.ok);
        if (succeeded.length > 0) {
          toast.success(
            action === "pause"
              ? tfNow("tasks.i379", "已暂停 {length} 个任务", { length: succeeded.length })
              : tfNow("tasks.i380", "已继续 {length} 个任务{queued}", {
                  length: succeeded.length,
                  queued: succeeded.some((item) => item.queued) ? tfNow("tasks.i381", "，部分任务已进入队列") : "",
                }),
          );
        }
        if (failed.length > 0) {
          const details = failed
            .slice(0, 3)
            .map((item) =>
              tfNow("tasks.i376", "#{id}（{error}）", {
                id: item.id,
                error: item.error || tfNow("tasks.i377", "状态已变化"),
              }),
            )
            .join("；");
          toast.error(
            tfNow("tasks.i382", "{length} 个任务操作失败：{details}{length2}", {
              length: failed.length,
              details: details,
              length2: failed.length > 3 ? tfNow("chat.i033", " 等") : "",
            }),
          );
        }
        lastRef.current = "";
        load();
      } catch (error) {
        toast.error(
          tfNow("tasks.i364", "{pause}失败：{message}", {
            pause: action === "pause" ? tfNow("tasks.i383", "批量暂停") : tfNow("tasks.i384", "批量继续"),
            message: (error as Error).message,
          }),
        );
      } finally {
        setBatchControlling(null);
      }
    },
    [batchControlling, load],
  );

  // 后端把整批分类写入放在一个事务里，所以失败项只可能是勾选后又被删掉的任务。
  const moveSelectedTasksCategory = React.useCallback(
    async (categoryID?: number) => {
      const ids = [...selectedIds];
      if (ids.length === 0 || movingCategory) return;
      if (ids.length > 100) {
        toast.error(tfNow("tasks.i385", "一次最多修改 100 个任务的分类"));
        return;
      }
      setMovingCategory(true);
      try {
        const result = await api.updateTasksCategory(ids, categoryID);
        const succeeded = result.items.filter((item) => item.ok);
        const failed = result.items.filter((item) => !item.ok);
        const target = result.category?.name ?? tfNow("tasks.uncategorized", "未分类");
        if (succeeded.length > 0) {
          toast.success(
            tfNow("tasks.i386", "已将 {length} 个任务移动到「{target}」", { length: succeeded.length, target: target }),
          );
          setSelectedIds(new Set());
        }
        if (failed.length > 0) {
          const details = failed
            .slice(0, 3)
            .map((item) =>
              tfNow("tasks.i376", "#{id}（{error}）", {
                id: item.id,
                error: item.error || tfNow("tasks.i387", "任务已不存在"),
              }),
            )
            .join("；");
          toast.error(
            tfNow("tasks.i388", "{length} 个任务未能移动：{details}{length2}", {
              length: failed.length,
              details: details,
              length2: failed.length > 3 ? tfNow("chat.i033", " 等") : "",
            }),
          );
        }
        refreshCategoriesAndTasks();
      } catch (error) {
        toast.error(tfNow("tasks.i389", "修改分类失败：{message}", { message: (error as Error).message }));
      } finally {
        setMovingCategory(false);
      }
    },
    [movingCategory, refreshCategoriesAndTasks, selectedIds],
  );

  const retryCleanup = React.useCallback(async (id: number) => {
    setRetryingCleanup(true);
    try {
      await api.retryCleanupJob(id);
      toast.success(tfNow("tasks.i390", "清理作业已重新排队"));
      const res = await api.cleanupJobs(false);
      setCleanupJobs(res.jobs.filter((job) => job.state !== "done"));
    } catch (error) {
      toast.error(tfNow("tasks.i391", "重试清理失败：{message}", { message: (error as Error).message }));
    } finally {
      setRetryingCleanup(false);
    }
  }, []);

  return (
    <div className="flex min-w-0 flex-col gap-5">
      <StatHero
        eyebrow={t("tasks.eyebrow")}
        title={t("tasks.title")}
        description={t("tasks.description")}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <BatchCreateDialog onCreated={refreshCategoriesAndTasks} />
            <CreateTaskSheet
              tasks={tasks}
              categories={categories}
              onCreated={refreshCategoriesAndTasks}
              onCategoriesChanged={refreshCategoriesAndTasks}
            />
          </div>
        }
        stats={[
          { label: t("tasks.running"), value: tasks.filter((t) => taskEffectiveStatus(t) === "running").length },
          { label: t("tasks.queued"), value: tasks.filter((t) => taskEffectiveStatus(t) === "queued").length },
          {
            label: t("tasks.table.findings"),
            value: tasks.reduce(
              (n, t) =>
                n +
                (t.findings?.critical ?? 0) +
                (t.findings?.high ?? 0) +
                (t.findings?.medium ?? 0) +
                (t.findings?.low ?? 0),
              0,
            ),
          },
        ]}
      />
      {cleanupJobs.length > 0 && <CleanupBanner jobs={cleanupJobs} retrying={retryingCleanup} onRetry={retryCleanup} />}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="gap-4">
        <TabsList variant="line" className="mb-1">
          <TabsTrigger value="current">{t("tasks.tab.current")}</TabsTrigger>
          <TabsTrigger value="archived">{t("tasks.tab.archived")}</TabsTrigger>
        </TabsList>
        <TabsContent value="current">
          <Card>
            <CardContent className="flex flex-col gap-4 px-0 pt-6">
              <div className="flex flex-wrap items-center gap-2 px-4 lg:px-6">
                <div className="relative w-full sm:max-w-xs">
                  <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    placeholder={tf("tasks.searchPlaceholder", "搜索描述 / 目标 / ID")}
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    className="pl-8"
                  />
                  {query && (
                    <button
                      type="button"
                      onClick={() => setQuery("")}
                      aria-label={tf("tasks.clearSearch", "清除搜索")}
                      className="absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                    >
                      <XIcon className="size-4" />
                    </button>
                  )}
                </div>
                <Select value={statusFilter} onValueChange={(v) => setStatusFilter(v as TaskStatus | "all")}>
                  <SelectTrigger className="w-36">
                    <SelectValue placeholder={t("common.status")} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="all">{tf("tasks.filter.allStatuses", "全部状态")}</SelectItem>
                      {STATUS_OPTIONS.map((s) => (
                        <SelectItem key={s.value} value={s.value}>
                          {tf(`status.task.${s.value}`, "")}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
                <Select value={categoryFilter} onValueChange={setCategoryFilter}>
                  <SelectTrigger className="w-40">
                    <SelectValue placeholder={tf("tasks.filter.category", "任务分类")} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="all">{tf("tasks.filter.allCategories", "全部分类")}</SelectItem>
                      <SelectItem value={UNCATEGORIZED_VALUE}>{tf("tasks.uncategorized", "未分类")}</SelectItem>
                      {categories.map((category) => (
                        <SelectItem key={category.id} value={String(category.id)}>
                          {category.name}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
                <span className="text-muted-foreground text-xs tabular-nums">
                  {filtered.length}/{tasks.length} {tfNow("traffic.totalUnit", "条")}
                </span>
                {selectedIds.size > 0 && (
                  <>
                    <span className="text-xs tabular-nums">
                      {tf("tasks.selectedCount", "已选 {n} 个", { n: selectedIds.size })}
                    </span>
                    <Button size="sm" variant="ghost" onClick={() => setSelectedIds(new Set())}>
                      {tf("tasks.clearSelection", "取消选择")}
                    </Button>
                    {pausableTaskIDs.length > 0 && (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={batchControlling !== null}
                        onClick={() => void controlSelectedTasks("pause", pausableTaskIDs)}
                      >
                        {batchControlling === "pause" ? (
                          <Spinner data-icon="inline-start" />
                        ) : (
                          <PauseIcon data-icon="inline-start" />
                        )}
                        {t("tasks.control.pause")} {pausableTaskIDs.length}
                      </Button>
                    )}
                    {resumableTaskIDs.length > 0 && (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={batchControlling !== null}
                        onClick={() => void controlSelectedTasks("resume", resumableTaskIDs)}
                      >
                        {batchControlling === "resume" ? (
                          <Spinner data-icon="inline-start" />
                        ) : (
                          <PlayIcon data-icon="inline-start" />
                        )}
                        {t("tasks.control.resume")} {resumableTaskIDs.length}
                      </Button>
                    )}
                    {archivableTaskIDs.length > 0 && (
                      <ArchiveConfirmDialog
                        count={archivableTaskIDs.length}
                        onConfirm={archiveSelectedTasks}
                        trigger={
                          <Button size="sm" variant="outline">
                            <ArchiveIcon data-icon="inline-start" />
                            {tf("tasks.archiveN", "归档 {n}", { n: archivableTaskIDs.length })}
                          </Button>
                        }
                      />
                    )}
                    <MoveTasksCategoryDialog
                      categories={categories}
                      count={selectedIds.size}
                      moving={movingCategory}
                      onMove={moveSelectedTasksCategory}
                    />
                    <BulkDeleteTasksDialog ids={[...selectedIds]} onDelete={deleteTasks} />
                  </>
                )}
                <ConcurrencySettingsDialog />
                <CategoryManagementSheet
                  categories={categories}
                  tasks={tasks}
                  onChanged={refreshCategoriesAndTasks}
                  onTaskMoved={applyTaskCategoryMove}
                />
                <BatchCreateDialog onCreated={refreshCategoriesAndTasks} />
                <CreateTaskSheet
                  tasks={tasks}
                  categories={categories}
                  onCreated={refreshCategoriesAndTasks}
                  onCategoriesChanged={refreshCategoriesAndTasks}
                />
              </div>

              {tasks.length === 0 ? (
                llmReady === false ? (
                  // 冷启动第一屏：没配 LLM 时空列表只会让人茫然——直接给出下一步。
                  <div className="mx-4 flex flex-col items-center justify-center gap-3 rounded-lg border border-dashed py-16 text-center lg:mx-6">
                    <p className="font-medium text-sm text-foreground">
                      {tf("tasks.emptyNoLLMTitle", "先配置 LLM 通道，再创建第一个任务")}
                    </p>
                    <p className="text-muted-foreground max-w-md text-sm">
                      {tf(
                        "tasks.emptyNoLLMBody",
                        "探索由 LLM 多 Agent 驱动：没有可用通道，任务创建后也无法推进。支持 Anthropic / OpenAI / 任意 OpenAI 兼容网关，建议配 ≥2 个通道开启轮询。",
                      )}
                    </p>
                    <Button asChild size="sm">
                      <Link href="/system/llm">{tf("tasks.goConfigureLLM", "去配置 LLM")}</Link>
                    </Button>
                  </div>
                ) : (
                  <div className="mx-4 flex items-center justify-center rounded-lg border border-dashed py-20 text-muted-foreground text-sm lg:mx-6">
                    {tf("tasks.emptyNoTasks", "暂无任务，点击右上角「新建任务」开始。")}
                  </div>
                )
              ) : filtered.length === 0 ? (
                <div className="mx-4 flex items-center justify-center rounded-lg border border-dashed py-20 text-muted-foreground text-sm lg:mx-6">
                  {tf("tasks.emptyNoMatch", "没有匹配的任务。")}
                </div>
              ) : (
                <>
                  {/* 手机端（<md）卡片列表：表格 1624px 宽，在手机上只剩 ID/操作两列。
                    卡片把名称/状态/描述/目标进度/漏洞数/时长/Token/操作都放在一屏内。 */}
                  <div className="divide-y border-t md:hidden">
                    {paginated.map((task) => (
                      <TaskMobileCard
                        key={task.id}
                        task={task}
                        nowSec={task.status === "running" ? nowSec : 0}
                        onDelete={deleteTask}
                        onControl={controlTask}
                        onRestart={restartTask}
                        onReopen={reopenTask}
                        onRename={renameTask}
                        onTogglePinned={toggleTaskPinned}
                        onArchive={queueTaskArchive}
                        selected={selectedIds.has(task.id)}
                        onSelectedChange={toggleSelected}
                      />
                    ))}
                  </div>
                  <Table className="hidden **:data-[slot='table-cell']:px-4 **:data-[slot='table-head']:px-4 md:table">
                    <TableHeader className="[&_tr]:border-t">
                      <TableRow>
                        <TableHead className="w-10">
                          <Checkbox
                            checked={headerChecked}
                            onCheckedChange={(checked) => toggleSelectedPage(checked === true)}
                            aria-label={tf("tasks.selectAllPage", "选择本页全部任务")}
                          />
                        </TableHead>
                        <SortableTaskHead
                          field="id"
                          label={t("tasks.table.id")}
                          activeField={sortField}
                          direction={sortDirection}
                          className="w-24 font-mono text-[11px]"
                          onSort={sortTasksBy}
                        />
                        <TableHead>{t("tasks.table.name")}</TableHead>
                        <TableHead className="hidden min-[1700px]:table-cell">{t("tasks.table.description")}</TableHead>
                        <TableHead className="hidden min-[1700px]:table-cell">{t("tasks.table.goal")}</TableHead>
                        <SortableTaskHead
                          field="status"
                          label={t("tasks.table.status")}
                          activeField={sortField}
                          direction={sortDirection}
                          onSort={sortTasksBy}
                        />
                        <TableHead className="hidden w-20 text-center xl:table-cell">
                          {t("tasks.table.goalProgress")}
                        </TableHead>
                        <TableHead
                          className="hidden w-32 text-center xl:table-cell"
                          title={tf("tasks.sevHeader", "严重 / 高 / 中 / 低")}
                        >
                          {t("tasks.table.findings")}
                        </TableHead>
                        <TableHead className="w-24 text-center" title={tf("shell.runningWorkers", "运行中 Worker")}>
                          Worker
                        </TableHead>
                        <TableHead className="text-center">{tf("tasks.runningWorkersCol", "运行中 Worker")}</TableHead>
                        <SortableTaskHead
                          field="created"
                          label={tf("tasks.createdCol", "创建时间")}
                          activeField={sortField}
                          direction={sortDirection}
                          align="right"
                          onSort={sortTasksBy}
                        />
                        <SortableTaskHead
                          field="duration"
                          label={tf("tasks.durationCol", "运行时长")}
                          activeField={sortField}
                          direction={sortDirection}
                          align="right"
                          onSort={sortTasksBy}
                        />
                        <TableHead
                          className="hidden w-44 text-right min-[1700px]:table-cell"
                          title={tf("tasks.tokenHeader", "输入 / 缓存 / 输出（悬停单行查看精确值）")}
                        >
                          {t("tasks.table.token")}
                        </TableHead>
                        <TableHead className="sticky right-0 z-10 w-60 bg-card text-right shadow-[-1px_0_0_0_var(--border)]">
                          {t("common.actions")}
                        </TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {paginated.map((task) => (
                        <TaskRow
                          key={task.id}
                          task={task}
                          // running 任务才吃 nowSec;其余行传 0 —— props 不变,memo 就能拦下每秒 tick
                          // 带来的整表重渲染,只让在跑的那几行走时长。
                          nowSec={task.status === "running" ? nowSec : 0}
                          onDelete={deleteTask}
                          onControl={controlTask}
                          onRestart={restartTask}
                          onReopen={reopenTask}
                          onRename={renameTask}
                          onTogglePinned={toggleTaskPinned}
                          onArchive={queueTaskArchive}
                          selected={selectedIds.has(task.id)}
                          onSelectedChange={toggleSelected}
                        />
                      ))}
                    </TableBody>
                  </Table>
                </>
              )}
              <TablePagination
                page={page}
                pageSize={pageSize}
                total={filtered.length}
                onPageChange={setPage}
                onPageSizeChange={(nextPageSize) => {
                  setPageSize(nextPageSize);
                  setPage(1);
                }}
              />
            </CardContent>
          </Card>
        </TabsContent>
        <TabsContent value="archived">
          <TaskArchivesPanel onChanged={load} />
        </TabsContent>
      </Tabs>
    </div>
  );
}

function taskSortIcon(active: boolean, direction: SortDirection) {
  if (!active) {
    return <ArrowUpDownIcon className="size-3.5 opacity-40 transition-opacity group-hover/sort:opacity-100" />;
  }
  if (direction === "asc") return <ArrowUpIcon className="size-3.5" />;
  return <ArrowDownIcon className="size-3.5" />;
}

function SortableTaskHead({
  field,
  label,
  activeField,
  direction,
  align = "left",
  className,
  onSort,
}: {
  field: TaskSortField;
  label: string;
  activeField: TaskSortField;
  direction: SortDirection;
  align?: "left" | "right";
  className?: string;
  onSort: (field: TaskSortField) => void;
}) {
  const active = activeField === field;
  let ariaSort: React.AriaAttributes["aria-sort"] = "none";
  if (active) ariaSort = direction === "asc" ? "ascending" : "descending";

  let actionLabel = tfNow("tasks.i392", "按{label}倒序排序", { label: label });
  if (active)
    actionLabel = tfNow("tasks.i393", "{label}当前{asc}，点击切换排序方向", {
      label: label,
      asc: direction === "asc" ? tfNow("tasks.i090", "正序") : tfNow("tasks.i091", "倒序"),
    });

  return (
    <TableHead className={className} aria-sort={ariaSort}>
      <button
        type="button"
        className={cn(
          "group/sort inline-flex h-full w-full items-center gap-1 outline-none focus-visible:underline",
          align === "right" && "justify-end",
        )}
        aria-label={actionLabel}
        onClick={() => onSort(field)}
      >
        <span>{label}</span>
        {taskSortIcon(active, direction)}
      </button>
    </TableHead>
  );
}

function ConcurrencySettingsDialog() {
  const [open, setOpen] = React.useState(false);
  const [enabled, setEnabled] = React.useState(false);
  const [limit, setLimit] = React.useState("5");
  const [loading, setLoading] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    setLoading(true);
    api
      .settings()
      .then((settings) => {
        setEnabled(!!settings.task_concurrency_enabled);
        setLimit(String(settings.task_concurrency_limit ?? 5));
      })
      .catch(() => {
        // Keep the dialog usable with defaults; reopening retries the request.
      })
      .finally(() => setLoading(false));
  }, [open]);

  async function save() {
    const nextLimit = Math.max(1, Math.floor(Number(limit) || 5));
    setSaving(true);
    try {
      await api.setSettings({ task_concurrency_enabled: enabled, task_concurrency_limit: nextLimit });
      toast.success(
        enabled
          ? tfNow("tasks.i394", "已开启并发限制：最多同时运行 {nextlimit} 个任务", { nextlimit: nextLimit })
          : tfNow("tasks.i395", "已关闭任务并发限制"),
      );
      setOpen(false);
    } catch (error) {
      toast.error(tfNow("findings.i050", "保存失败：{message}", { message: (error as Error).message }));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm" variant="outline" className="ml-auto" aria-label={tfNow("tasks.i396", "任务并发设置")}>
          <SlidersHorizontalIcon /> {tfNow("tasks.i706", "并发设置")}
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{tfNow("tasks.i397", "任务并发限制")}</DialogTitle>
          <DialogDescription>
            {tfNow("tasks.i707", "限制同时运行的任务数量。达到上限后，新任务会按创建顺序排队并在空位出现时自动启动。")}
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-5 py-2">
          <div className="flex items-center justify-between gap-4">
            <div className="grid gap-1">
              <Label htmlFor="task-concurrency-enabled">{tfNow("tasks.i398", "开启任务并发限制")}</Label>
              <span className="text-muted-foreground text-xs">{tfNow("tasks.i399", "默认关闭")}</span>
            </div>
            <Switch id="task-concurrency-enabled" checked={enabled} onCheckedChange={setEnabled} disabled={loading} />
          </div>
          {enabled && (
            <div className="grid gap-2">
              <Label htmlFor="task-concurrency-limit">{tfNow("tasks.i400", "同时运行上限")}</Label>
              <Input
                id="task-concurrency-limit"
                type="number"
                min={1}
                className="w-32"
                value={limit}
                onChange={(event) => setLimit(event.target.value)}
                disabled={loading}
              />
            </div>
          )}
        </div>
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="outline">{tfNow("common.cancel", "取消")}</Button>
          </DialogClose>
          <Button onClick={save} disabled={loading || saving}>
            {saving && <Loader2Icon className="animate-spin" />} {tfNow("common.save", "保存")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// TaskRow renders one row of the task table. Memoized so the per-second 运行时长 tick and
// the POLL_MS list refresh only re-render the rows whose data actually moved — a table page
// is 20 rows × (StatusBadge + Link + a Radix AlertDialog tree), far too heavy to rebuild
// wholesale on every parent render.
const TaskRow = React.memo(function TaskRow({
  task,
  nowSec,
  onDelete,
  onControl,
  onRestart,
  onReopen,
  onRename,
  onTogglePinned,
  onArchive,
  selected,
  onSelectedChange,
}: {
  task: Task;
  nowSec: number;
  onDelete: (id: string, options: DeleteTaskOptions) => Promise<void>;
  onControl: (id: string, action: "pause" | "resume") => Promise<void>;
  onRestart: (id: string) => Promise<void>;
  onReopen: (task: Task) => Promise<void>;
  onRename: (task: Task, name: string) => Promise<void>;
  onTogglePinned: (task: Task) => Promise<void>;
  onArchive: (task: Task) => Promise<void>;
  selected: boolean;
  onSelectedChange: (id: string, checked: boolean) => void;
}) {
  return (
    <TableRow className="group border-border/60" data-state={selected ? "selected" : undefined}>
      <TableCell>
        <Checkbox
          checked={selected}
          onCheckedChange={(checked) => onSelectedChange(task.id, checked === true)}
          aria-label={tfNow("tasks.i401", "选择任务 {id}", { id: task.id })}
        />
      </TableCell>
      <TableCell>
        <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{task.id}</code>
      </TableCell>
      <TableCell className="font-medium">
        <div className="flex max-w-xs items-center gap-2">
          <TaskNameEditor task={task} onRename={onRename} />
          {task.active && <StarIcon className="size-4 shrink-0 fill-warning text-warning" />}
          {taskIsPinned(task) && (
            <PinIcon className="size-4 shrink-0 text-primary" aria-label={tfNow("chat.i017", "已置顶")} />
          )}
        </div>
      </TableCell>
      <TableCell className="hidden max-w-40 text-muted-foreground min-[1700px]:table-cell">
        <Link
          href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
          className="block truncate rounded-sm hover:text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          title={task.description}
        >
          {task.description}
        </Link>
      </TableCell>
      <TableCell className="hidden max-w-40 truncate text-muted-foreground min-[1700px]:table-cell" title={task.goal}>
        {task.goal}
      </TableCell>
      <TableCell>
        <div className="flex items-center justify-center gap-1">
          <StatusBadge domain="task" value={task.status} dot />
          {/* 自主推进徽章：开启自主推进且任务在跑/暂停时展示（运行中/暂停才需要关注推进节奏） */}
          {task.autopilot === true && (task.status === "running" || task.status === "paused") && (
            <Badge variant="secondary" className="px-1.5 text-[10px] text-primary" title="自主推进中">
              自主
            </Badge>
          )}
        </div>
      </TableCell>
      <TableCell className="text-center text-muted-foreground text-xs tabular-nums">
        {typeof task.goals_total === "number" && task.goals_total > 0 ? (
          `${task.goals_met}/${task.goals_total}`
        ) : (
          <span className="text-muted-foreground">—</span>
        )}
      </TableCell>
      <TableCell className="hidden px-2 text-center xl:table-cell">
        {(() => {
          const f = task.findings;
          const total = f ? f.critical + f.high + f.medium + f.low : 0;
          if (!f || total === 0) return <span className="text-muted-foreground">0</span>;
          const chip = (n: number, label: string, cls: string) =>
            n > 0 ? (
              <span
                className={cn(
                  "inline-flex h-3.5 min-w-3.5 items-center justify-center rounded-[2px] px-1 font-mono text-[9px]",
                  cls,
                )}
                title={`${label} ${n}`}
              >
                {label}
                {n}
              </span>
            ) : null;
          return (
            <span
              className="inline-flex items-center gap-1"
              title={tfNow("tasks.i402", "严重 {critical} · 高危 {high} · 中危 {medium} · 低危 {low}", {
                critical: f.critical,
                high: f.high,
                medium: f.medium,
                low: f.low,
              })}
            >
              {chip(f.critical, tfNow("tasks.i403", "严"), "bg-destructive text-destructive-foreground")}
              {chip(f.high, tfNow("tasks.i404", "高"), "bg-destructive/15 text-destructive")}
              {chip(f.medium, tfNow("tasks.i405", "中"), "bg-warning/15 text-warning")}
              {chip(f.low, tfNow("tasks.i406", "低"), "bg-muted text-muted-foreground")}
            </span>
          );
        })()}
      </TableCell>
      <TableCell className="text-center text-xs tabular-nums">
        {task.in_flight && task.in_flight > 0 ? (
          <span className="font-medium text-foreground">{task.in_flight}</span>
        ) : task.status === "running" && taskStalled(task, nowSec) ? (
          // 0 个 Worker 但任务还是 running —— 多半是 planner 卡住了。
          //
          // 为什么要有这个提示：planner 的规划轮是串行的，某一轮卡住（比如上游
          // 半开连接）就再也不会有新的意图被派发，worker 领不到活就陆续收工，
          // 最后「运行中 Worker」恒为 0。此时任务状态仍是 running，看起来像
          // 「在跑但没人干活」——和「任务真的跑完了」在界面上没区别。
          //
          // 实测（线上 2026-10-20）：planner 卡住后 6 小时零规划轮、零新意图，
          // 界面只显示「运行中 Worker 0」，完全看不出任务已经僵死。
          <span
            className="font-medium text-warning"
            title={tfNow("tasks.i407", "已 {nowsec} 无任何活动——planner 可能已卡住（可暂停/恢复任务触发重新规划）", {
              nowsec: fmtDuration(nowSec - (task.last_activity_unix ?? nowSec)),
            })}
          >
            {tfNow("tasks.i708", "疑似卡住")}
          </span>
        ) : (
          <span className="text-muted-foreground">0</span>
        )}
      </TableCell>
      <TableCell className="whitespace-nowrap text-right text-muted-foreground text-xs tabular-nums">
        {fmtDateTime(task.created_unix)}
      </TableCell>
      <TableCell className="whitespace-nowrap text-right text-xs tabular-nums">
        {(() => {
          const secs = taskDuration(task, nowSec);
          if (secs <= 0) return <span className="text-muted-foreground">—</span>;
          return (
            <span className={task.status === "running" ? "text-foreground" : "text-muted-foreground"}>
              {fmtDuration(secs)}
            </span>
          );
        })()}
      </TableCell>
      <TableCell
        // table-fixed 下固定宽度 + nowrap 的文字会溢出到右侧 sticky 操作列（与眼睛图标重叠）。
        // 这里保留固定列宽，但用 truncate 裁剪并以 title 提供精确值。
        className="hidden text-right text-xs tabular-nums min-[1700px]:table-cell"
        title={
          task.tokens
            ? tfNow("tasks.i408", "输入 {inputTokens} · 缓存 {cacheReadTokens} · 输出 {outputTokens}", {
                inputTokens: task.tokens.input_tokens,
                cacheReadTokens: task.tokens.cache_read_tokens,
                outputTokens: task.tokens.output_tokens,
              })
            : undefined
        }
      >
        {task.tokens ? (
          <span className="text-muted-foreground">
            {tfNow("tasks.i256", "入")} <span className="text-foreground">{fmtTokens(task.tokens.input_tokens)}</span>
            {tfNow("tasks.i409", " · 缓 ")}
            <span className="text-foreground">{fmtTokens(task.tokens.cache_read_tokens)}</span>
            {tfNow("tasks.i410", " · 出 ")}
            <span className="text-foreground">{fmtTokens(task.tokens.output_tokens)}</span>
          </span>
        ) : (
          "—"
        )}
      </TableCell>
      <TableCell className="sticky right-0 z-10 bg-card text-right shadow-[-1px_0_0_0_var(--border)] group-hover:bg-muted/50">
        <div className="flex items-center justify-end gap-0.5">
          <Button
            size="icon"
            variant="ghost"
            asChild
            aria-label={tfNow("tasks.i411", "查看任务详情")}
            title={tfNow("tasks.i411", "查看任务详情")}
          >
            <Link href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}>
              <EyeIcon />
            </Link>
          </Button>
          <TaskControlButton task={task} onControl={onControl} />
          {task.status === "timeout" && <TaskRestartAction task={task} onRestart={onRestart} />}
        {(task.status === "done" || task.status === "failed") && (
          <TaskReopenAction task={task} onReopen={onReopen} />
        )}
          {(task.status === "done" || task.status === "failed") && (
            <TaskReopenAction task={task} onReopen={onReopen} />
          )}
          <TaskPinAction task={task} onTogglePinned={onTogglePinned} />
          <TaskArchiveAction task={task} onArchive={onArchive} />
          <DeleteTaskDialog task={task} onDelete={onDelete} />
        </div>
      </TableCell>
    </TableRow>
  );
});

// TaskMobileCard 是任务列表在手机端（<md）的卡片形态：表格 1624px 宽在手机上只剩
// ID/操作两列，核心信息（名称/状态/目标进度/漏洞数/时长/Token）全部在横向滚动之外。
// 卡片把这些信息折叠进一屏，操作按钮保留（图标触控区 ≥32px）。
function TaskMobileCard({
  task,
  nowSec,
  onDelete,
  onControl,
  onRestart,
  onReopen,
  onRename,
  onTogglePinned,
  onArchive,
  selected,
  onSelectedChange,
}: {
  task: Task;
  nowSec: number;
  onDelete: (id: string, options: DeleteTaskOptions) => Promise<void>;
  onControl: (id: string, action: "pause" | "resume") => Promise<void>;
  onRestart: (id: string) => Promise<void>;
  onReopen: (task: Task) => Promise<void>;
  onRename: (task: Task, name: string) => Promise<void>;
  onTogglePinned: (task: Task) => Promise<void>;
  onArchive: (task: Task) => Promise<void>;
  selected: boolean;
  onSelectedChange: (id: string, checked: boolean) => void;
}) {
  const findings = task.findings;
  const findingTotal = findings ? findings.critical + findings.high + findings.medium + findings.low : 0;
  const dur = taskDuration(task, nowSec);
  return (
    <div className="flex flex-col gap-2 px-4 py-3" data-state={selected ? "selected" : undefined}>
      <div className="flex items-start gap-2">
        <Checkbox
          className="mt-1"
          checked={selected}
          onCheckedChange={(checked) => onSelectedChange(task.id, checked === true)}
          aria-label={tfNow("tasks.i401", "选择任务 {id}", { id: task.id })}
        />
        <div className="min-w-0 flex-1">
          <div className="flex min-w-0 items-center gap-1.5">
            <TaskNameEditor task={task} onRename={onRename} />
            {task.active && <StarIcon className="size-3.5 shrink-0 fill-warning text-warning" />}
            {taskIsPinned(task) && (
              <PinIcon className="size-3.5 shrink-0 text-primary" aria-label={tfNow("chat.i017", "已置顶")} />
            )}
          </div>
          <div className="mt-0.5 flex items-center gap-2 text-muted-foreground text-xs">
            <code className="rounded bg-muted px-1 font-mono">{task.id}</code>
            <span className="tabular-nums">{fmtDateTime(task.created_unix)}</span>
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          {/* 自主推进徽章：开启自主推进且任务在跑/暂停时展示（运行中/暂停才需要关注推进节奏） */}
          {task.autopilot === true && (task.status === "running" || task.status === "paused") && (
            <Badge variant="secondary" className="px-1.5 text-[10px] text-primary" title="自主推进中">
              自主
            </Badge>
          )}
          <StatusBadge domain="task" value={task.status} dot />
        </div>
      </div>
      {task.description ? (
        <Link
          href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
          className="line-clamp-2 text-muted-foreground text-sm"
        >
          {task.description}
        </Link>
      ) : null}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
        <span className="text-muted-foreground">
          {tfNow("nav.domain.targets", "目标")}{" "}
          <span className="text-foreground tabular-nums">
            {typeof task.goals_total === "number" && task.goals_total > 0
              ? `${task.goals_met}/${task.goals_total}`
              : "—"}
          </span>
        </span>
        <span className="text-muted-foreground">
          {tfNow("tasks.table.findings", "漏洞")}{" "}
          {findingTotal > 0 && findings ? (
            <span className="font-medium tabular-nums">
              <span className="text-destructive">{findings.critical}</span>/
              <span className="text-destructive">{findings.high}</span>/
              <span className="text-warning">{findings.medium}</span>/
              <span className="text-muted-foreground">{findings.low}</span>
            </span>
          ) : (
            <span className="text-foreground">0</span>
          )}
        </span>
        <span className="text-muted-foreground">
          Worker <span className="text-foreground tabular-nums">{task.in_flight ?? 0}</span>
        </span>
        {dur > 0 && (
          <span className="text-muted-foreground">
            {tfNow("tasks.i709", "时长")} <span className={task.status === "running" ? "text-foreground" : ""}>{fmtDuration(dur)}</span>
          </span>
        )}
        {task.tokens && (
          <span className="text-muted-foreground">
            Token{" "}
            <span className="text-foreground tabular-nums">
              {fmtTokens(task.tokens.input_tokens + task.tokens.cache_read_tokens + task.tokens.output_tokens)}
            </span>
          </span>
        )}
      </div>
      <div className="flex items-center justify-end gap-0.5 border-t pt-1">
        <Button
          size="icon"
          variant="ghost"
          asChild
          aria-label={tfNow("tasks.i411", "查看任务详情")}
          title={tfNow("tasks.i411", "查看任务详情")}
        >
          <Link href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}>
            <EyeIcon />
          </Link>
        </Button>
        <TaskControlButton task={task} onControl={onControl} />
        {task.status === "timeout" && <TaskRestartAction task={task} onRestart={onRestart} />}
        <TaskPinAction task={task} onTogglePinned={onTogglePinned} />
        <TaskArchiveAction task={task} onArchive={onArchive} />
        <DeleteTaskDialog task={task} onDelete={onDelete} />
      </div>
    </div>
  );
}

// TaskReopenAction 是终态任务的「恢复续跑」入口（批七 A11）：done/failed 任务保留
// 全部事实/漏洞/资产/报告，仅重置超时与轮数预算后继续执行（timeout 走 restartTask）。
// 会继续消耗模型额度，AlertDialog 二次确认；已收尾的意图不自动复活，由规划者重派。
function TaskReopenAction({ task, onReopen }: { task: Task; onReopen: (task: Task) => Promise<void> }) {
  const [open, setOpen] = React.useState(false);
  const [pending, setPending] = React.useState(false);
  return (
    <AlertDialog open={open} onOpenChange={(next) => !pending && setOpen(next)}>
      <AlertDialogTrigger asChild>
        <Button
          size="icon"
          variant="ghost"
          disabled={pending}
          aria-label={tfNow("tasks.reopenAria", "恢复续跑任务 #{id}", { id: task.id })}
          title={tfNow("tasks.reopenTip", "恢复续跑：保留成果继续跑，仅重置预算")}
        >
          <PlayCircleIcon />
        </Button>
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{tfNow("tasks.reopenTitle", "恢复续跑任务 #{id}？", { id: task.id })}</AlertDialogTitle>
          <AlertDialogDescription className="[overflow-wrap:anywhere]">
            {tfNow("tasks.reopenDesc1", "保留该任务的全部事实、漏洞、资产与报告，仅重置超时与轮数预算后继续执行；会继续消耗模型额度。")}
            <br />
            {tfNow("tasks.reopenDesc2", "已收尾的意图不会自动复活，由规划者按需重新派发。若想清空重来，请删除后新建任务。")}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={pending}>{tfNow("common.cancel", "取消")}</AlertDialogCancel>
          <AlertDialogAction
            disabled={pending}
            onClick={async (event) => {
              event.preventDefault();
              setPending(true);
              try {
                await onReopen(task);
                setOpen(false);
              } finally {
                setPending(false);
              }
            }}
          >
            {pending && <Spinner data-icon="inline-start" />}
            {pending ? tfNow("tasks.reopenRunning", "恢复中") : tfNow("tasks.reopenConfirm", "恢复续跑")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

// TaskRestartAction 是超时任务的「重新启动」入口（issue #110）。仅 timeout 状态
// 渲染（调用方已按状态挂载）。AlertDialog 二次确认：重启会把任务复位为 running
// 继续探索，图谱/发现保留，但超时预算从头再算——值得让用户停一秒。
function TaskRestartAction({ task, onRestart }: { task: Task; onRestart: (id: string) => Promise<void> }) {
  const [open, setOpen] = React.useState(false);
  const [pending, setPending] = React.useState(false);
  return (
    <AlertDialog open={open} onOpenChange={(next) => !pending && setOpen(next)}>
      <AlertDialogTrigger asChild>
        <Button
          size="icon"
          variant="ghost"
          disabled={pending}
          aria-label={tfNow("tasks.i412", "重新启动超时任务 #{id}", { id: task.id })}
          title={tfNow("tasks.restartTip", "重新启动：超时预算重置后继续探索，图谱与发现保留")}
        >
          <RotateCcwIcon />
        </Button>
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{tfNow("tasks.i602", "重新启动超时任务 #")}{task.id}？</AlertDialogTitle>
          <AlertDialogDescription className="[overflow-wrap:anywhere]">
            {tfNow("tasks.i603", "任务将从超时状态复位为运行中并重新开始探索：超时预算重新计时，残留的进行中意图会被重置为待领。探索图谱、事实、漏洞与资产全部保留，重启原因与旧的超时预算会记入任务描述。")}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={pending}>{tfNow("common.cancel", "取消")}</AlertDialogCancel>
          <AlertDialogAction
            disabled={pending}
            onClick={async (event) => {
              event.preventDefault();
              setPending(true);
              try {
                await onRestart(task.id);
                setOpen(false);
              } finally {
                setPending(false);
              }
            }}
          >
            {pending && <Spinner data-icon="inline-start" />}
            {tfNow("tasks.i604", "确认重启")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

function TaskNameEditor({ task, onRename }: { task: Task; onRename: (task: Task, name: string) => Promise<void> }) {
  const [editing, setEditing] = React.useState(false);
  const [name, setName] = React.useState(task.name ?? "");
  const [saving, setSaving] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement>(null);
  const cancelOnBlurRef = React.useRef(false);

  React.useEffect(() => {
    if (!editing) setName(task.name ?? "");
  }, [editing, task.name]);

  async function finishEditing() {
    if (cancelOnBlurRef.current) {
      cancelOnBlurRef.current = false;
      setName(task.name ?? "");
      setEditing(false);
      return;
    }

    const next = name.trim();
    if (!next || next === task.name?.trim()) {
      setName(task.name ?? "");
      setEditing(false);
      return;
    }

    setSaving(true);
    try {
      await onRename(task, next);
      setEditing(false);
    } catch {
      requestAnimationFrame(() => inputRef.current?.focus());
    } finally {
      setSaving(false);
    }
  }

  if (editing) {
    return (
      <div className="flex min-w-0 items-center gap-1">
        <Input
          ref={inputRef}
          value={name}
          maxLength={200}
          autoFocus
          disabled={saving}
          aria-label={tfNow("tasks.i413", "任务 #{id} 名称", { id: task.id })}
          className="h-7 min-w-28 max-w-48 px-2 font-medium"
          onFocus={(event) => event.currentTarget.select()}
          onChange={(event) => setName(event.target.value)}
          onBlur={() => void finishEditing()}
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              event.preventDefault();
              event.currentTarget.blur();
            } else if (event.key === "Escape") {
              event.preventDefault();
              cancelOnBlurRef.current = true;
              event.currentTarget.blur();
            }
          }}
        />
        {saving && <Spinner className="shrink-0" />}
      </div>
    );
  }

  return (
    <div className="flex min-w-0 items-center gap-1">
      <Link
        href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
        className="min-w-0 truncate rounded-sm hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        title={task.name?.trim() ? task.name : task.description}
      >
        {task.name?.trim() ? (
          task.name
        ) : task.description?.trim() ? (
          <span className="line-clamp-1 text-muted-foreground">{task.description}</span>
        ) : (
          <span className="text-muted-foreground">{tfNow("tasks.i414", "未命名")}</span>
        )}
      </Link>
      <Button
        type="button"
        variant="ghost"
        size="icon-xs"
        className="shrink-0 opacity-100 transition-opacity [@media(hover:hover)]:opacity-0 [@media(hover:hover)]:group-focus-within:opacity-100 [@media(hover:hover)]:group-hover:opacity-100"
        aria-label={tfNow("tasks.i415", "重命名任务 #{id}", { id: task.id })}
        title={tfNow("tasks.i416", "重命名")}
        onClick={() => {
          setName(task.name ?? "");
          setEditing(true);
        }}
      >
        <PencilIcon />
      </Button>
    </div>
  );
}

function taskPinIcon(pinning: boolean, pinned: boolean) {
  if (pinning) return <Spinner />;
  if (pinned) return <PinOffIcon />;
  return <PinIcon />;
}

function TaskPinAction({ task, onTogglePinned }: { task: Task; onTogglePinned: (task: Task) => Promise<void> }) {
  const [pinning, setPinning] = React.useState(false);
  const pinned = taskIsPinned(task);

  return (
    <Button
      type="button"
      variant="ghost"
      size="icon"
      disabled={pinning}
      aria-label={
        pinned
          ? tfNow("tasks.i417", "取消置顶任务 #{id}", { id: task.id })
          : tfNow("tasks.i418", "置顶任务 #{id}", { id: task.id })
      }
      title={pinned ? tfNow("chat.i020", "取消置顶") : tfNow("chat.i021", "置顶")}
      onClick={async () => {
        setPinning(true);
        try {
          await onTogglePinned(task);
        } finally {
          setPinning(false);
        }
      }}
    >
      {taskPinIcon(pinning, pinned)}
    </Button>
  );
}

// 三态图标分开写而非嵌套三元:仓库 Biome 基线禁 noNestedTernary。
function taskControlIcon(pending: boolean, action: "pause" | "resume" | null) {
  if (pending) return <Loader2Icon className="animate-spin" />;
  if (action === "resume") return <PlayIcon />;
  return <PauseIcon />;
}

// TaskControlButton 是行内的暂停/继续开关。终态任务渲染为 disabled 而不是隐藏,
// 这样各行操作列宽度一致,按钮位置不会随状态跳动。
function TaskControlButton({
  task,
  onControl,
}: {
  task: Task;
  onControl: (id: string, action: "pause" | "resume") => Promise<void>;
}) {
  const [pending, setPending] = React.useState(false);
  const action = taskControlAction(task.status);
  const label = action === "resume" ? tfNow("tasks.i419", "继续任务") : tfNow("tasks.i420", "暂停任务");
  return (
    <Button
      size="icon"
      variant="ghost"
      aria-label={label}
      title={action ? label : tfNow("tasks.i421", "该状态不可暂停或继续")}
      disabled={!action || pending}
      onClick={async () => {
        if (!action) return;
        setPending(true);
        try {
          await onControl(task.id, action);
        } finally {
          setPending(false);
        }
      }}
    >
      {taskControlIcon(pending, action)}
    </Button>
  );
}

function archiveBlockReason(task: Task): string {
  if (task.queued) return tfNow("tasks.archiveQueuedReason", "排队中的任务必须先暂停");
  if (!ARCHIVABLE_STATUSES.has(task.status)) return tfNow("tasks.i422", "运行中或尚未结束的任务必须先暂停");
  if (task.archive_blocked_by_task_id) {
    return tfNow("tasks.i423", "任务被未归档任务 #{archiveBlockedByTaskId} 直接继承，请先归档依赖任务", {
      archiveBlockedByTaskId: task.archive_blocked_by_task_id,
    });
  }
  return "";
}

function ArchiveConfirmDialog({
  count,
  trigger,
  onConfirm,
}: {
  count: number;
  trigger: React.ReactNode;
  onConfirm: () => Promise<void>;
}) {
  const [open, setOpen] = React.useState(false);
  const [pending, setPending] = React.useState(false);
  return (
    <AlertDialog open={open} onOpenChange={(next) => !pending && setOpen(next)}>
      <AlertDialogTrigger asChild>{trigger}</AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>
            {count === 1
              ? tfNow("tasks.archive", "归档任务")
              : tfNow("tasks.i424", "归档 {count} 个任务", { count: count })}
          </AlertDialogTitle>
          <AlertDialogDescription className="[overflow-wrap:anywhere]">
            {tfNow("tasks.i710", "归档会停止任务调度，将图谱、LLM 历史、文件以及独占资产和流量压缩到本地冷存储。归档完成后可从“已归档”中还原。")}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={pending}>{tfNow("common.cancel", "取消")}</AlertDialogCancel>
          <AlertDialogAction
            disabled={pending}
            onClick={async (event) => {
              event.preventDefault();
              setPending(true);
              try {
                await onConfirm();
                setOpen(false);
              } finally {
                setPending(false);
              }
            }}
          >
            {pending && <Spinner data-icon="inline-start" />}
            {tfNow("tasks.archiveConfirm", "确认归档")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

function TaskArchiveAction({ task, onArchive }: { task: Task; onArchive: (task: Task) => Promise<void> }) {
  const reason = archiveBlockReason(task);
  const trigger = (
    <Button
      size="icon"
      variant="ghost"
      disabled={Boolean(reason)}
      aria-label={tfNow("tasks.i425", "归档任务 #{id}", { id: task.id })}
    >
      <ArchiveIcon />
    </Button>
  );
  if (reason) {
    return (
      <Tooltip>
        <TooltipTrigger asChild>
          <span className="inline-flex">{trigger}</span>
        </TooltipTrigger>
        <TooltipContent>{reason}</TooltipContent>
      </Tooltip>
    );
  }
  return <ArchiveConfirmDialog count={1} trigger={trigger} onConfirm={() => onArchive(task)} />;
}

const ARCHIVE_PROCESSING_STATES = new Set<TaskArchiveState>([
  "archive_queued",
  "archiving",
  "restore_queued",
  "restoring",
  "delete_queued",
  "deleting",
]);

const ARCHIVE_FAILED_STATES = new Set<TaskArchiveState>(["archive_failed", "restore_failed", "delete_failed"]);

function archiveStateLabel(state: TaskArchiveState): string {
  const labels: Record<TaskArchiveState, string> = {
    archive_queued: tfNow("tasks.i426", "等待归档"),
    archiving: tfNow("tasks.i427", "归档中"),
    archive_failed: tfNow("tasks.i428", "归档失败"),
    ready: tfNow("tasks.i429", "可还原"),
    restore_queued: tfNow("tasks.i430", "等待还原"),
    restoring: tfNow("tasks.i431", "还原中"),
    restore_failed: tfNow("tasks.i432", "还原失败"),
    delete_queued: tfNow("tasks.i433", "等待删除"),
    deleting: tfNow("chat.i045", "删除中"),
    delete_failed: tfNow("tasks.i434", "删除失败"),
  };
  return labels[state];
}

function ArchiveStateBadge({ state }: { state: TaskArchiveState }) {
  let variant: "default" | "secondary" | "destructive" | "outline" = "outline";
  if (state === "ready") variant = "secondary";
  if (ARCHIVE_PROCESSING_STATES.has(state)) variant = "default";
  if (ARCHIVE_FAILED_STATES.has(state)) variant = "destructive";
  return <Badge variant={variant}>{archiveStateLabel(state)}</Badge>;
}

function formatArchiveBytes(bytes: number): string {
  if (bytes <= 0) return "—";
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

function archiveCompressionLabel(archive: TaskArchive): string {
  if (archive.original_size <= 0 || archive.compressed_size <= 0) return "—";
  const saved = Math.max(0, 100 - (archive.compressed_size / archive.original_size) * 100);
  return tfNow("tasks.i435", "{compressedSize} · 节省 {tofixed}%", {
    compressedSize: formatArchiveBytes(archive.compressed_size),
    tofixed: saved.toFixed(0),
  });
}

function archiveDataTotal(archive: TaskArchive): number {
  return Object.values(archive.data_counts).reduce((sum, value) => sum + (Number(value) || 0), 0);
}

function archiveDate(value?: string): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString();
}

function ArchiveDeleteDialog({
  archives,
  onConfirm,
  trigger,
}: {
  archives: TaskArchive[];
  onConfirm: () => Promise<void>;
  trigger: React.ReactNode;
}) {
  const [open, setOpen] = React.useState(false);
  const [pending, setPending] = React.useState(false);
  const rows = archives.reduce((sum, archive) => sum + archiveDataTotal(archive), 0);
  const bytes = archives.reduce((sum, archive) => sum + archive.compressed_size, 0);
  return (
    <AlertDialog open={open} onOpenChange={(next) => !pending && setOpen(next)}>
      <AlertDialogTrigger asChild>{trigger}</AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{tfNow("tasks.i459", "永久删除")} {archives.length} {tfNow("tasks.i711", "个任务归档？")}</AlertDialogTitle>
          <AlertDialogDescription className="[overflow-wrap:anywhere]">
            {tfNow("tasks.i712", "将永久删除约")} {formatArchiveBytes(bytes)} {tfNow("tasks.i713", "的归档包及")} {rows.toLocaleString()} {tfNow("tasks.i714", "条关联数据快照。此操作不可恢复。")}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={pending}>{tfNow("common.cancel", "取消")}</AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            disabled={pending}
            onClick={async (event) => {
              event.preventDefault();
              setPending(true);
              try {
                await onConfirm();
                setOpen(false);
              } finally {
                setPending(false);
              }
            }}
          >
            {pending && <Spinner data-icon="inline-start" />}
            {tfNow("tasks.i459", "永久删除")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

function TaskArchivesPanel({ onChanged }: { onChanged: () => void }) {
  const [archives, setArchives] = React.useState<TaskArchive[]>([]);
  const [query, setQuery] = React.useState("");
  const [stateFilter, setStateFilter] = React.useState("all");
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);
  const [total, setTotal] = React.useState(0);
  const [selected, setSelected] = React.useState<Set<number>>(() => new Set());
  const [loading, setLoading] = React.useState(true);
  const pendingRestoreIDs = React.useRef(new Set<number>());

  const load = React.useCallback(async () => {
    try {
      const result = await api.taskArchives({
        page,
        size: pageSize,
        q: query.trim(),
        state: stateFilter === "all" ? undefined : stateFilter,
      });
      setArchives(result.items);
      setTotal(result.total);
      setSelected((current) => {
        const visible = new Set(result.items.map((archive) => archive.id));
        return new Set([...current].filter((id) => visible.has(id)));
      });
      const pending = [...pendingRestoreIDs.current];
      if (pending.length > 0) {
        const states = await Promise.allSettled(pending.map((id) => api.taskArchive(id)));
        let restored = false;
        states.forEach((state, index) => {
          if (state.status !== "rejected" || !(state.reason instanceof Error)) return;
          if (!state.reason.message.includes(tfNow("tasks.i436", "归档不存在"))) return;
          pendingRestoreIDs.current.delete(pending[index]);
          restored = true;
        });
        if (restored) onChanged();
      }
    } catch (error) {
      toast.error(tfNow("tasks.i437", "读取归档列表失败：{message}", { message: (error as Error).message }));
    } finally {
      setLoading(false);
    }
  }, [onChanged, page, pageSize, query, stateFilter]);

  React.useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), 2_000);
    return () => clearInterval(timer);
  }, [load]);

  const selectable = React.useMemo(
    () => archives.filter((archive) => !ARCHIVE_PROCESSING_STATES.has(archive.state)),
    [archives],
  );
  const selectedArchives = React.useMemo(
    () => archives.filter((archive) => selected.has(archive.id)),
    [archives, selected],
  );
  const restorable = selectedArchives.filter(
    (archive) => archive.state === "ready" || archive.state === "restore_failed",
  );
  const deletable = selectedArchives.filter(
    (archive) => archive.state === "ready" || archive.state === "delete_failed",
  );
  const selectedAll = selectable.length > 0 && selectable.every((archive) => selected.has(archive.id));
  const selectedSome = selectable.some((archive) => selected.has(archive.id));

  const afterAction = React.useCallback(() => {
    setSelected(new Set());
    void load();
    onChanged();
  }, [load, onChanged]);

  async function restoreMany(items: TaskArchive[]) {
    try {
      const result =
        items.length === 1
          ? {
              items: [
                {
                  id: String(items[0].id),
                  ok: true,
                  queued: true,
                  archive_id: (await api.restoreTaskArchive(items[0].id)).id,
                },
              ],
            }
          : await api.restoreTaskArchives(items.map((archive) => archive.id));
      const succeeded = result.items.filter((item) => item.ok).length;
      const failed = result.items.length - succeeded;
      for (const item of result.items) {
        const archiveID = Number(item.archive_id ?? item.id);
        if (item.ok && Number.isSafeInteger(archiveID) && archiveID > 0) pendingRestoreIDs.current.add(archiveID);
      }
      if (succeeded > 0)
        toast.success(tfNow("tasks.i438", "已将 {succeeded} 个任务加入还原队列", { succeeded: succeeded }));
      if (failed > 0) toast.error(tfNow("tasks.i439", "{failed} 个任务无法还原", { failed: failed }));
      afterAction();
    } catch (error) {
      toast.error(tfNow("tasks.i440", "还原失败：{message}", { message: (error as Error).message }));
    }
  }

  async function deleteMany(items: TaskArchive[]) {
    try {
      const result =
        items.length === 1
          ? {
              items: [
                {
                  id: String(items[0].id),
                  ok: true,
                  queued: true,
                  archive_id: (await api.deleteTaskArchive(items[0].id)).id,
                },
              ],
            }
          : await api.deleteTaskArchives(items.map((archive) => archive.id));
      const succeeded = result.items.filter((item) => item.ok).length;
      const failed = result.items.length - succeeded;
      if (succeeded > 0)
        toast.success(tfNow("tasks.i441", "已将 {succeeded} 个归档加入永久删除队列", { succeeded: succeeded }));
      if (failed > 0) toast.error(tfNow("tasks.i442", "{failed} 个归档无法删除", { failed: failed }));
      afterAction();
    } catch (error) {
      toast.error(tfNow("tasks.i443", "永久删除失败：{message}", { message: (error as Error).message }));
      throw error;
    }
  }

  async function retry(archive: TaskArchive) {
    try {
      if (archive.state === "archive_failed") await api.archiveTask(String(archive.task_id));
      if (archive.state === "restore_failed") await api.restoreTaskArchive(archive.id);
      if (archive.state === "delete_failed") await api.deleteTaskArchive(archive.id);
      toast.success(tfNow("tasks.i444", "已重新加入处理队列"));
      afterAction();
    } catch (error) {
      toast.error(tfNow("tasks.i445", "重试失败：{message}", { message: (error as Error).message }));
    }
  }

  return (
    <Card>
      <CardContent className="flex flex-col gap-4 px-0 pt-6">
        <div className="flex flex-wrap items-center gap-2 px-4 lg:px-6">
          <div className="relative w-full sm:max-w-xs">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={query}
              onChange={(event) => {
                setQuery(event.target.value);
                setPage(1);
              }}
              placeholder={tfNow("tasks.i446", "搜索任务名称 / 描述 / ID")}
              className="pl-8"
            />
          </div>
          <Select
            value={stateFilter}
            onValueChange={(value) => {
              setStateFilter(value);
              setPage(1);
            }}
          >
            <SelectTrigger className="w-36">
              <SelectValue placeholder={tfNow("fd.fieldStatus", "处理状态")} />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value="all">{tfNow("tasks.filter.allStatuses", "全部状态")}</SelectItem>
                <SelectItem value="archive_queued">{tfNow("tasks.i426", "等待归档")}</SelectItem>
                <SelectItem value="archiving">{tfNow("tasks.i427", "归档中")}</SelectItem>
                <SelectItem value="ready">{tfNow("tasks.i429", "可还原")}</SelectItem>
                <SelectItem value="restore_queued">{tfNow("tasks.i430", "等待还原")}</SelectItem>
                <SelectItem value="restoring">{tfNow("tasks.i431", "还原中")}</SelectItem>
                <SelectItem value="delete_queued">{tfNow("tasks.i433", "等待删除")}</SelectItem>
                <SelectItem value="deleting">{tfNow("chat.i045", "删除中")}</SelectItem>
                <SelectItem value="archive_failed">{tfNow("tasks.i428", "归档失败")}</SelectItem>
                <SelectItem value="restore_failed">{tfNow("tasks.i432", "还原失败")}</SelectItem>
                <SelectItem value="delete_failed">{tfNow("tasks.i434", "删除失败")}</SelectItem>
              </SelectGroup>
            </SelectContent>
          </Select>
          <span className="text-muted-foreground text-xs tabular-nums">{total} {tfNow("tasks.i715", "个归档")}</span>
          {selectedArchives.length > 0 && (
            <>
              <span className="text-xs tabular-nums">{tfNow("findings.i108", "已选")} {selectedArchives.length} {tfNow("tasks.i716", "个")}</span>
              {restorable.length > 0 && (
                <Button size="sm" variant="outline" onClick={() => void restoreMany(restorable)}>
                  <Undo2Icon data-icon="inline-start" />
                  {tfNow("tasks.i717", "还原")} {restorable.length}
                </Button>
              )}
              {deletable.length > 0 && (
                <ArchiveDeleteDialog
                  archives={deletable}
                  onConfirm={() => deleteMany(deletable)}
                  trigger={
                    <Button size="sm" variant="destructive">
                      <Trash2Icon data-icon="inline-start" />
                      {tfNow("tasks.i459", "永久删除")} {deletable.length}
                    </Button>
                  }
                />
              )}
            </>
          )}
        </div>
        {loading ? (
          <div className="flex justify-center py-20">
            <Spinner />
          </div>
        ) : archives.length === 0 ? (
          <Empty className="mx-4 border border-dashed lg:mx-6">
            <EmptyHeader>
              <EmptyTitle>{tfNow("tasks.i447", "暂无任务归档")}</EmptyTitle>
              <EmptyDescription>{tfNow("tasks.i448", "暂停或终态任务可从当前任务列表归档。")}</EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <Table className="**:data-[slot='table-cell']:px-4 **:data-[slot='table-head']:px-4">
            <TableHeader className="[&_tr]:border-t">
              <TableRow>
                <TableHead className="w-10">
                  <Checkbox
                    checked={selectedAll || (selectedSome ? "indeterminate" : false)}
                    onCheckedChange={(checked) =>
                      setSelected(checked === true ? new Set(selectable.map((archive) => archive.id)) : new Set())
                    }
                    aria-label={tfNow("tasks.i449", "选择当前页归档")}
                  />
                </TableHead>
                <TableHead>{tfNow("tasks.title", "任务")}</TableHead>
                <TableHead>{tfNow("tasks.i450", "原状态")}</TableHead>
                <TableHead>{tfNow("assets.i019", "分类")}</TableHead>
                <TableHead>{tfNow("tasks.i451", "归档时间")}</TableHead>
                <TableHead>{tfNow("tasks.i452", "压缩大小")}</TableHead>
                <TableHead>{tfNow("tasks.i453", "数据量")}</TableHead>
                <TableHead className="min-w-44">{tfNow("fd.fieldStatus", "处理状态")}</TableHead>
                <TableHead className="text-right">{tfNow("common.actions", "操作")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {archives.map((archive) => {
                const processing = ARCHIVE_PROCESSING_STATES.has(archive.state);
                const canRestore = archive.state === "ready" || archive.state === "restore_failed";
                const canDelete = archive.state === "ready" || archive.state === "delete_failed";
                return (
                  <TableRow key={archive.id} data-state={selected.has(archive.id) ? "selected" : undefined}>
                    <TableCell>
                      <Checkbox
                        checked={selected.has(archive.id)}
                        disabled={processing}
                        onCheckedChange={(checked) =>
                          setSelected((current) => {
                            const next = new Set(current);
                            if (checked === true) next.add(archive.id);
                            else next.delete(archive.id);
                            return next;
                          })
                        }
                        aria-label={tfNow("tasks.i454", "选择任务归档 #{taskId}", { taskId: archive.task_id })}
                      />
                    </TableCell>
                    <TableCell className="max-w-sm">
                      <div className="flex min-w-0 flex-col gap-0.5">
                        <span className="truncate font-medium">
                          {archive.task_name ||
                            archive.task_description ||
                            tfNow("findings.i056", "任务 #{taskId}", { taskId: archive.task_id })}
                        </span>
                        <span className="truncate text-muted-foreground text-xs">
                          #{archive.task_id} · {archive.task_description}
                        </span>
                      </div>
                    </TableCell>
                    <TableCell>
                      <StatusBadge domain="task" value={archive.original_status} dot />
                    </TableCell>
                    <TableCell className="text-muted-foreground">
                      {archive.category_name || tfNow("tasks.uncategorized", "未分类")}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-muted-foreground text-xs">
                      {archiveDate(archive.archived_at || archive.requested_at)}
                    </TableCell>
                    <TableCell
                      className="whitespace-nowrap text-xs"
                      title={tfNow("tasks.i455", "压缩前 {originalSize}", {
                        originalSize: formatArchiveBytes(archive.original_size),
                      })}
                    >
                      {archiveCompressionLabel(archive)}
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">{archiveDataTotal(archive).toLocaleString()}</TableCell>
                    <TableCell>
                      <div className="flex min-w-0 flex-col gap-1.5">
                        <ArchiveStateBadge state={archive.state} />
                        {processing && <Progress value={archive.progress} />}
                        {archive.error && (
                          <p className="text-destructive text-xs [overflow-wrap:anywhere]">{archive.error}</p>
                        )}
                        {[...new Set(archive.warnings ?? [])].map((warning) => (
                          <p key={warning} className="text-warning text-xs [overflow-wrap:anywhere]">
                            {warning}
                          </p>
                        ))}
                        <span className="text-muted-foreground text-xs">
                          {archive.phase} · {archive.progress}%
                        </span>
                      </div>
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex justify-end gap-0.5">
                        {ARCHIVE_FAILED_STATES.has(archive.state) && (
                          <Button
                            size="icon"
                            variant="ghost"
                            onClick={() => void retry(archive)}
                            aria-label={tfNow("tasks.i456", "重试归档操作")}
                            title={tfNow("setup.retry", "重试")}
                          >
                            <Undo2Icon />
                          </Button>
                        )}
                        {canRestore && (
                          <Button
                            size="icon"
                            variant="ghost"
                            onClick={() => void restoreMany([archive])}
                            aria-label={tfNow("tasks.i457", "还原任务")}
                            title={tfNow("tasks.i457", "还原任务")}
                          >
                            <Undo2Icon />
                          </Button>
                        )}
                        {canDelete && (
                          <ArchiveDeleteDialog
                            archives={[archive]}
                            onConfirm={() => deleteMany([archive])}
                            trigger={
                              <Button
                                size="icon"
                                variant="ghost"
                                aria-label={tfNow("tasks.i458", "永久删除归档")}
                                title={tfNow("tasks.i459", "永久删除")}
                              >
                                <Trash2Icon />
                              </Button>
                            }
                          />
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
        <TablePagination
          page={page}
          pageSize={pageSize}
          total={total}
          onPageChange={setPage}
          onPageSizeChange={(size) => {
            setPageSize(size);
            setPage(1);
          }}
        />
      </CardContent>
    </Card>
  );
}

const emptyDeleteOptions = (): DeleteTaskOptions => ({
  delete_assets: false,
  delete_traffic: false,
  delete_files: false,
  delete_findings: false,
  delete_llm_records: false,
});

const deleteOptionKeys: (keyof DeleteTaskOptions)[] = [
  "delete_assets",
  "delete_traffic",
  "delete_files",
  "delete_findings",
  "delete_llm_records",
];

// DeleteOptionFields renders the「同时清理关联数据」checkbox block shared by the
// single-task and bulk delete dialogs. idPrefix keeps the label/input ids unique when
// several dialogs live in the same table.
function DeleteOptionFields({
  idPrefix,
  options,
  onOptionsChange,
  disabled,
}: {
  idPrefix: string;
  options: DeleteTaskOptions;
  onOptionsChange: React.Dispatch<React.SetStateAction<DeleteTaskOptions>>;
  disabled: boolean;
}) {
  const selectedCount = deleteOptionKeys.filter((key) => options[key]).length;
  let allChecked: boolean | "indeterminate" = false;
  if (selectedCount === deleteOptionKeys.length) {
    allChecked = true;
  } else if (selectedCount > 0) {
    allChecked = "indeterminate";
  }

  const updateOption = (key: keyof DeleteTaskOptions, checked: boolean) => {
    onOptionsChange((current) => ({ ...current, [key]: checked }));
  };

  const updateAllOptions = (checked: boolean) => {
    onOptionsChange({
      delete_assets: checked,
      delete_traffic: checked,
      delete_files: checked,
      delete_findings: checked,
      delete_llm_records: checked,
    });
  };

  return (
    <FieldSet disabled={disabled}>
      <FieldLegend variant="label">{tfNow("tasks.i460", "同时清理关联数据")}</FieldLegend>
      <FieldGroup className="gap-3">
        <Field orientation="horizontal">
          <Checkbox
            id={`delete-all-${idPrefix}`}
            checked={allChecked}
            onCheckedChange={(checked) => updateAllOptions(checked === true)}
          />
          <FieldContent>
            <FieldLabel htmlFor={`delete-all-${idPrefix}`}>{tfNow("tasks.i461", "全部删除")}</FieldLabel>
            <FieldDescription>
              {tfNow("tasks.i462", "选中下方全部关联数据，包括资产、流量、文件、漏洞和 LLM 请求/响应记录。")}
            </FieldDescription>
          </FieldContent>
        </Field>
        <Field orientation="horizontal">
          <Checkbox
            id={`delete-assets-${idPrefix}`}
            checked={options.delete_assets}
            onCheckedChange={(checked) => updateOption("delete_assets", checked === true)}
          />
          <FieldContent>
            <FieldLabel htmlFor={`delete-assets-${idPrefix}`}>{tfNow("tasks.i463", "关联资产")}</FieldLabel>
            <FieldDescription>
              {tfNow("tasks.i464", "删除仅属于该任务的资产；共享资产只解除当前任务关联。")}
            </FieldDescription>
          </FieldContent>
        </Field>
        <Field orientation="horizontal">
          <Checkbox
            id={`delete-traffic-${idPrefix}`}
            checked={options.delete_traffic}
            onCheckedChange={(checked) => updateOption("delete_traffic", checked === true)}
          />
          <FieldContent>
            <FieldLabel htmlFor={`delete-traffic-${idPrefix}`}>{tfNow("tasks.i465", "关联流量")}</FieldLabel>
            <FieldDescription>
              {tfNow("tasks.i466", "按关联资产的精确主机名删除；仍被其他任务引用的共享主机流量会保留。")}
            </FieldDescription>
          </FieldContent>
        </Field>
        <Field orientation="horizontal">
          <Checkbox
            id={`delete-files-${idPrefix}`}
            checked={options.delete_files}
            onCheckedChange={(checked) => updateOption("delete_files", checked === true)}
          />
          <FieldContent>
            <FieldLabel htmlFor={`delete-files-${idPrefix}`}>{tfNow("tasks.i355", "任务文件")}</FieldLabel>
            <FieldDescription>
              {tfNow("tasks.i467", "删除该任务工作目录中的上传文件、命令输出和其他产物。")}
            </FieldDescription>
          </FieldContent>
        </Field>
        <Field orientation="horizontal">
          <Checkbox
            id={`delete-findings-${idPrefix}`}
            checked={options.delete_findings}
            onCheckedChange={(checked) => updateOption("delete_findings", checked === true)}
          />
          <FieldContent>
            <FieldLabel htmlFor={`delete-findings-${idPrefix}`}>{tfNow("tasks.i468", "关联漏洞")}</FieldLabel>
            <FieldDescription>{tfNow("tasks.i469", "永久删除该任务产生的独立漏洞记录与漏洞报告。")}</FieldDescription>
          </FieldContent>
        </Field>
        <Field orientation="horizontal">
          <Checkbox
            id={`delete-llm-records-${idPrefix}`}
            checked={options.delete_llm_records}
            onCheckedChange={(checked) => updateOption("delete_llm_records", checked === true)}
          />
          <FieldContent>
            <FieldLabel htmlFor={`delete-llm-records-${idPrefix}`}>
              {tfNow("tasks.i470", "LLM 请求/响应记录")}
            </FieldLabel>
            <FieldDescription>
              {tfNow("tasks.i471", "永久删除该任务录制的 LLM 请求、响应、Token 与错误详情。")}
            </FieldDescription>
          </FieldContent>
        </Field>
      </FieldGroup>
    </FieldSet>
  );
}

function DeleteTaskDialog({
  task,
  onDelete,
}: {
  task: Task;
  onDelete: (id: string, options: DeleteTaskOptions) => Promise<void>;
}) {
  const [open, setOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  const [options, setOptions] = React.useState<DeleteTaskOptions>(emptyDeleteOptions);

  const handleOpenChange = (next: boolean) => {
    if (deleting) return;
    setOpen(next);
    if (next) setOptions(emptyDeleteOptions());
  };

  const handleDelete = async () => {
    setDeleting(true);
    try {
      await onDelete(task.id, options);
      setOpen(false);
    } finally {
      setDeleting(false);
    }
  };

  return (
    <AlertDialog open={open} onOpenChange={handleOpenChange}>
      <AlertDialogTrigger asChild>
        <Button size="icon" variant="outline" aria-label={tfNow("tasks.i472", "删除任务")}>
          <Trash2Icon className="text-destructive" />
        </Button>
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{tfNow("tasks.i718", "确认删除任务 #")}{task.id}？</AlertDialogTitle>
          <AlertDialogDescription className="break-words">
            {task.description ? (
              <>
                「
                <span className="break-all">
                  {task.description.length > 80 ? `${task.description.slice(0, 80)}…` : task.description}
                </span>
                」
              </>
            ) : (
              tfNow("tasks.i473", "该任务")
            )}
            {tfNow("tasks.i719", "的执行记录与探索链路将被永久删除。")}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <DeleteOptionFields idPrefix={task.id} options={options} onOptionsChange={setOptions} disabled={deleting} />
        <AlertDialogFooter>
          <AlertDialogCancel disabled={deleting}>{tfNow("common.cancel", "取消")}</AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            disabled={deleting}
            onClick={(event) => {
              event.preventDefault();
              void handleDelete();
            }}
          >
            {deleting && <Spinner data-icon="inline-start" />}
            {deleting ? tfNow("chat.i045", "删除中") : tfNow("common.delete", "删除")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

// BulkDeleteTasksDialog deletes every checked task with one shared set of cleanup options.
// The backend has no batch endpoint, so deletion runs one task at a time (see deleteTasks)
// and the button shows live progress.
// MoveTasksCategoryDialog confirms a target before applying, so a mis-click on a
// large selection cannot silently re-file every task. UNCATEGORIZED_VALUE stands
// in for "no category" because Select rejects an empty string value.
function MoveTasksCategoryDialog({
  categories,
  count,
  moving,
  onMove,
}: {
  categories: TaskCategory[];
  count: number;
  moving: boolean;
  onMove: (categoryID?: number) => Promise<void>;
}) {
  const [open, setOpen] = React.useState(false);
  const [target, setTarget] = React.useState(UNCATEGORIZED_VALUE);

  const handleOpenChange = (next: boolean) => {
    if (moving) return;
    setOpen(next);
    if (next) setTarget(UNCATEGORIZED_VALUE);
  };

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogTrigger asChild>
        <Button size="sm" variant="outline">
          <FolderInputIcon data-icon="inline-start" /> {tfNow("tasks.i720", "修改分类")}
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{tfNow("tasks.i721", "修改所选")} {count} {tfNow("tasks.i722", "个任务的分类")}</DialogTitle>
          <DialogDescription>
            {tfNow("tasks.i474", "目标分类对所选任务统一生效；选「未分类」会把它们移出当前分类。")}
          </DialogDescription>
        </DialogHeader>
        <Field>
          <FieldLabel htmlFor="bulk-category">{tfNow("tasks.i475", "目标分类")}</FieldLabel>
          <Select value={target} onValueChange={setTarget} disabled={moving}>
            <SelectTrigger id="bulk-category" className="w-full">
              <SelectValue placeholder={tfNow("tasks.i476", "选择分类")} />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value={UNCATEGORIZED_VALUE}>{tfNow("tasks.uncategorized", "未分类")}</SelectItem>
                {categories.map((category) => (
                  <SelectItem key={category.id} value={String(category.id)}>
                    {category.name}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
          {categories.length === 0 && (
            <FieldDescription>{tfNow("tasks.i477", "还没有任何分类，先用「分类管理」创建一个。")}</FieldDescription>
          )}
        </Field>
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="outline" disabled={moving}>
              {tfNow("common.cancel", "取消")}
            </Button>
          </DialogClose>
          <Button
            disabled={moving}
            onClick={() => {
              void onMove(target === UNCATEGORIZED_VALUE ? undefined : Number(target)).then(() => setOpen(false));
            }}
          >
            {moving && <Spinner data-icon="inline-start" />}
            {tfNow("tasks.i723", "移动")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function BulkDeleteTasksDialog({
  ids,
  onDelete,
}: {
  ids: string[];
  onDelete: (ids: string[], options: DeleteTaskOptions, onProgress: (done: number) => void) => Promise<void>;
}) {
  const [open, setOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  const [done, setDone] = React.useState(0);
  const [options, setOptions] = React.useState<DeleteTaskOptions>(emptyDeleteOptions);

  const handleOpenChange = (next: boolean) => {
    if (deleting) return;
    setOpen(next);
    if (next) {
      setOptions(emptyDeleteOptions());
      setDone(0);
    }
  };

  const handleDelete = async () => {
    setDeleting(true);
    setDone(0);
    try {
      await onDelete(ids, options, setDone);
      setOpen(false);
    } finally {
      setDeleting(false);
    }
  };

  return (
    <AlertDialog open={open} onOpenChange={handleOpenChange}>
      <AlertDialogTrigger asChild>
        <Button size="sm" variant="outline">
          <Trash2Icon className="text-destructive" /> {tfNow("tasks.i675", "删除所选")} {ids.length}
        </Button>
      </AlertDialogTrigger>
      <AlertDialogContent className="max-h-[85vh] overflow-y-auto">
        <AlertDialogHeader>
          <AlertDialogTitle>{tfNow("tasks.i724", "确认删除所选")} {ids.length} {tfNow("tasks.i725", "个任务？")}</AlertDialogTitle>
          <AlertDialogDescription>
            {tfNow("tasks.i726", "这些任务的执行记录与探索链路将被永久删除，下方清理选项对所选任务统一生效。")}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <div className="flex flex-wrap gap-1 text-muted-foreground text-xs">
          {ids.slice(0, 30).map((id) => (
            <code key={id} className="rounded bg-muted px-1.5 py-0.5 font-mono">
              #{id}
            </code>
          ))}
          {ids.length > 30 && <span className="self-center">{tfNow("tasks.i705", "…等")} {ids.length} {tfNow("tasks.i716", "个")}</span>}
        </div>
        <DeleteOptionFields idPrefix="bulk" options={options} onOptionsChange={setOptions} disabled={deleting} />
        <AlertDialogFooter>
          <AlertDialogCancel disabled={deleting}>{tfNow("common.cancel", "取消")}</AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            disabled={deleting}
            onClick={(event) => {
              event.preventDefault();
              void handleDelete();
            }}
          >
            {deleting && <Spinner data-icon="inline-start" />}
            {deleting
              ? tfNow("tasks.i478", "删除中 {done}/{length}", { done: done, length: ids.length })
              : tfNow("tasks.i479", "删除 {length} 个任务", { length: ids.length })}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

// CreateTaskSheet is the 新建任务 drawer. Its form state lives HERE, not in TasksPage: with
// 描述/目标 held by the page component every keystroke re-rendered the whole task table
// behind the drawer (plus its sticky column and 20 AlertDialog trees), which showed up as
// input lag. Now typing only re-renders the drawer.
function SourceTaskPicker({
  tasks,
  value,
  onValueChange,
  portalContainer,
}: {
  tasks: Task[];
  value: string[];
  onValueChange: (value: string[]) => void;
  portalContainer?: React.RefObject<HTMLElement | null>;
}) {
  const tasksByID = React.useMemo(() => new Map(tasks.map((task) => [task.id, task])), [tasks]);
  const taskIDs = React.useMemo(() => tasks.map((task) => task.id), [tasks]);
  const atLimit = value.length >= MAX_SOURCE_TASKS;

  const handleValueChange = (next: string[]) => {
    onValueChange(next.slice(0, MAX_SOURCE_TASKS));
  };

  return (
    <Combobox
      items={taskIDs}
      itemToStringValue={(taskID) => {
        const task = tasksByID.get(taskID);
        return task ? `${task.id} ${task.description} ${task.goal}` : taskID;
      }}
      multiple
      value={value}
      onValueChange={handleValueChange}
    >
      <ComboboxChips>
        <ComboboxValue>
          {value.map((taskID) => (
            <ComboboxChip key={taskID}>#{taskID}</ComboboxChip>
          ))}
        </ComboboxValue>
        <ComboboxChipsInput
          id="source-tasks"
          placeholder={
            atLimit
              ? tfNow("tasks.i480", "最多关联 {maxSourceTasks} 个任务", { maxSourceTasks: MAX_SOURCE_TASKS })
              : tfNow("tasks.i481", "搜索任务 ID、描述或目标")
          }
          disabled={atLimit}
        />
      </ComboboxChips>
      <ComboboxContent portalContainer={portalContainer}>
        <ComboboxEmpty>{tfNow("tasks.i482", "没有匹配的任务")}</ComboboxEmpty>
        <ComboboxList>
          {(taskID) => {
            const task = tasksByID.get(taskID);
            return (
              <ComboboxItem key={taskID} value={taskID} disabled={atLimit && !value.includes(taskID)}>
                <div className="flex min-w-0 flex-1 items-center gap-2">
                  <div className="min-w-0 flex-1">
                    <p className="truncate font-medium text-sm">
                      #{taskID} · {task?.description ?? tfNow("tasks.i483", "未知任务")}
                    </p>
                    {task?.goal && <p className="truncate text-muted-foreground text-xs">{task.goal}</p>}
                  </div>
                  {task && <StatusBadge domain="task" value={task.status} />}
                </div>
              </ComboboxItem>
            );
          }}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
  );
}

// CategoryPicker 是新建任务里的单选分类选择器：可搜索已有分类；输入库里没有的名称后
// 回车（或点下拉里的「创建」）即时新建分类并选中，选中项以可移除的 tag 展示。分类是
// 全局资源，这里即时创建与「分类管理」里手动新建等价。只允许一个分类。
function CategoryPicker({
  categories,
  value,
  onValueChange,
  onCategoryCreated,
  portalContainer,
}: {
  categories: TaskCategory[];
  value?: number;
  onValueChange: (categoryID?: number) => void;
  onCategoryCreated: () => void;
  portalContainer?: React.RefObject<HTMLElement | null>;
}) {
  const [inputValue, setInputValue] = React.useState("");
  const [creating, setCreating] = React.useState(false);
  // 新建的分类要等父层重新拉取才回流到 categories，先本地留一份，避免选中的 chip 和
  // 下拉在这段窗口里显示成「未知分类」。
  const [localExtra, setLocalExtra] = React.useState<TaskCategory[]>([]);

  const allCategories = React.useMemo(() => {
    const byID = new Map<number, TaskCategory>();
    for (const category of categories) byID.set(category.id, category);
    for (const category of localExtra) if (!byID.has(category.id)) byID.set(category.id, category);
    return [...byID.values()];
  }, [categories, localExtra]);

  const byID = React.useMemo(() => new Map(allCategories.map((c) => [String(c.id), c])), [allCategories]);
  const categoryIDs = React.useMemo(() => allCategories.map((c) => String(c.id)), [allCategories]);
  const selectedIDs = value != null ? [String(value)] : [];

  const trimmed = inputValue.trim();
  const lower = trimmed.toLowerCase();
  // 与 base-ui 默认子串过滤保持一致，用来判断「有没有相关分类」。
  const matchCount = trimmed
    ? allCategories.filter((c) => c.name.toLowerCase().includes(lower)).length
    : allCategories.length;

  const createAndSelect = async () => {
    if (!trimmed || creating) return;
    // 精确同名已存在则直接选中，不重复创建。
    const existing = allCategories.find((c) => c.name.toLowerCase() === lower);
    if (existing) {
      onValueChange(existing.id);
      setInputValue("");
      return;
    }
    setCreating(true);
    try {
      const created = await api.createTaskCategory(trimmed);
      setLocalExtra((prev) => [...prev, created]);
      onValueChange(created.id);
      setInputValue("");
      onCategoryCreated();
      toast.success(tfNow("tasks.i484", "已创建分类「{name}」", { name: created.name }));
    } catch (e) {
      toast.error(tfNow("tasks.i485", "创建分类失败：{message}", { message: (e as Error).message }));
    } finally {
      setCreating(false);
    }
  };

  return (
    <Combobox
      items={categoryIDs}
      itemToStringValue={(id) => byID.get(id)?.name ?? id}
      multiple
      value={selectedIDs}
      onValueChange={(next: string[]) => {
        // 单选：取最新选中的一个；移除 chip（清空）则回到未分类。
        const last = next[next.length - 1];
        onValueChange(last ? Number(last) : undefined);
        setInputValue("");
      }}
      inputValue={inputValue}
      onInputValueChange={setInputValue}
    >
      <ComboboxChips>
        <ComboboxValue>
          {selectedIDs.map((id) => (
            <ComboboxChip key={id}>{byID.get(id)?.name ?? tfNow("tasks.i486", "未知分类")}</ComboboxChip>
          ))}
        </ComboboxValue>
        <ComboboxChipsInput
          id="task-category"
          placeholder={selectedIDs.length ? "" : tfNow("tasks.i487", "搜索分类，或输入新名称后回车创建")}
          onKeyDown={(e) => {
            // 完全无匹配时回车 = 创建；有匹配项时保留 base-ui 的「回车选中高亮项」。
            if (e.key === "Enter" && matchCount === 0 && trimmed) {
              e.preventDefault();
              void createAndSelect();
            }
          }}
        />
      </ComboboxChips>
      <ComboboxContent portalContainer={portalContainer}>
        <ComboboxList>
          {(id: string) => (
            <ComboboxItem key={id} value={id}>
              {byID.get(id)?.name ?? id}
            </ComboboxItem>
          )}
        </ComboboxList>
        {matchCount === 0 &&
          (trimmed ? (
            <button
              type="button"
              disabled={creating}
              onClick={() => void createAndSelect()}
              className="flex w-full items-center gap-2 px-2 py-2 text-left text-sm hover:bg-accent hover:text-accent-foreground disabled:opacity-50"
            >
              {creating ? <Spinner className="size-4" /> : <PlusIcon className="size-4" />}
              {tfNow("tasks.i727", "创建分类「")}{trimmed}」
            </button>
          ) : (
            <div className="px-2 py-2 text-muted-foreground text-sm">
              {tfNow("tasks.i488", "输入名称以搜索或创建分类")}
            </div>
          ))}
      </ComboboxContent>
    </Combobox>
  );
}

const COMPANY_SCOPE_LABELS: Record<string, string> = {
  domain: tfNow("assets.i008", "域名"),
  ip: "IP",
  cidr: "CIDR",
  icp: "ICP",
  keyword: tfNow("tasks.i095", "关键词"),
};

function companyScopeSummary(company: Company): string {
  const rows = company.scope ?? [];
  if (rows.length === 0) return tfNow("tasks.i489", "未配置资产范围");
  const preview = rows.slice(0, 3).map((row) => {
    const value = row.raw || row.value || row.domain || row.net || "";
    return `${COMPANY_SCOPE_LABELS[row.kind] ?? row.kind}：${value}`;
  });
  return tfNow("tasks.i490", "{join}{length}", {
    join: preview.join(" · "),
    length:
      rows.length > preview.length
        ? tfNow("tasks.i491", " · 另 {length} 条", { length: rows.length - preview.length })
        : "",
  });
}

function CompanyPicker({
  companies,
  value,
  onValueChange,
  portalContainer,
}: {
  companies: Company[];
  value: number[];
  onValueChange: (value: number[]) => void;
  portalContainer?: React.RefObject<HTMLElement | null>;
}) {
  const companiesByID = React.useMemo(
    () => new Map(companies.map((company) => [String(company.id), company])),
    [companies],
  );
  const companyIDs = React.useMemo(() => companies.map((company) => String(company.id)), [companies]);
  const selectedIDs = React.useMemo(() => value.map(String), [value]);

  return (
    <Combobox
      items={companyIDs}
      itemToStringValue={(companyID) => {
        const company = companiesByID.get(companyID);
        return company ? `${company.name} ${companyScopeSummary(company)}` : companyID;
      }}
      multiple
      value={selectedIDs}
      onValueChange={(next) => onValueChange(next.map(Number).filter(Number.isFinite))}
    >
      <ComboboxChips>
        <ComboboxValue>
          {selectedIDs.map((companyID) => (
            <ComboboxChip key={companyID}>
              {companiesByID.get(companyID)?.name ?? tfNow("tasks.i492", "企业 #{companyid}", { companyid: companyID })}
            </ComboboxChip>
          ))}
        </ComboboxValue>
        <ComboboxChipsInput id="task-companies" placeholder={tfNow("tasks.i493", "搜索企业名称或资产范围")} />
      </ComboboxChips>
      <ComboboxContent portalContainer={portalContainer}>
        <ComboboxEmpty>{tfNow("tasks.i494", "没有匹配的企业")}</ComboboxEmpty>
        <ComboboxList>
          {(companyID) => {
            const company = companiesByID.get(companyID);
            return (
              <ComboboxItem key={companyID} value={companyID}>
                <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                  <div className="flex min-w-0 items-center gap-2">
                    <span className="min-w-0 flex-1 truncate font-medium">
                      {company?.name ?? tfNow("tasks.i492", "企业 #{companyid}", { companyid: companyID })}
                    </span>
                    <span className="shrink-0 text-muted-foreground text-xs tabular-nums">
                      {company?.asset_count ?? 0} {tfNow("tasks.i728", "个资产")}
                    </span>
                  </div>
                  {company && (
                    <span className="truncate text-muted-foreground text-xs" title={companyScopeSummary(company)}>
                      {companyScopeSummary(company)}
                    </span>
                  )}
                </div>
              </ComboboxItem>
            );
          }}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
  );
}

type CategoryManagementView = number | "uncategorized" | "new";

function CategoryDropTarget({
  value,
  name,
  count,
  selected,
  disabled,
  onSelect,
}: {
  value: string;
  name: string;
  count: number;
  selected: boolean;
  disabled: boolean;
  onSelect: () => void;
}) {
  const { isOver, setNodeRef } = useDroppable({ id: `category:${value}`, disabled });

  return (
    <button
      ref={setNodeRef}
      type="button"
      className={cn(
        "min-w-0 rounded-md border border-transparent px-2.5 py-2 text-left transition-colors",
        selected ? "bg-accent text-accent-foreground" : "hover:bg-accent/50",
        isOver && "border-primary bg-primary/10 text-foreground",
      )}
      onClick={onSelect}
    >
      <span className="block truncate font-medium text-sm">{name}</span>
      <span className="block truncate text-muted-foreground text-xs">
        {isOver ? tfNow("tasks.i495", "松开以移动") : tfNow("tasks.i496", "{count} 个任务", { count: count })}
      </span>
    </button>
  );
}

function DraggableCategoryTask({ task, disabled, moving }: { task: Task; disabled: boolean; moving: boolean }) {
  const { attributes, isDragging, listeners, setNodeRef } = useDraggable({
    id: `task:${task.id}`,
    disabled,
  });

  return (
    <Item ref={setNodeRef} variant="outline" size="sm" className={cn(isDragging && "opacity-40")}>
      <ItemMedia className="group-has-data-[slot=item-description]/item:translate-y-0 group-has-data-[slot=item-description]/item:self-center">
        {moving ? (
          <Spinner />
        ) : (
          <Button
            type="button"
            size="icon-xs"
            variant="ghost"
            className="cursor-grab touch-none active:cursor-grabbing"
            disabled={disabled}
            {...listeners}
            {...attributes}
            aria-label={tfNow("tasks.i497", "拖动任务 #{id}", { id: task.id })}
            title={tfNow("tasks.i498", "拖动任务")}
          >
            <GripVerticalIcon />
          </Button>
        )}
      </ItemMedia>
      <ItemContent className="min-w-0">
        <ItemTitle className="w-full min-w-0">
          <Link href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`} className="truncate hover:underline">
            {task.name?.trim() || task.description || tfNow("tasks.i499", "任务 #{id}", { id: task.id })}
          </Link>
        </ItemTitle>
        <ItemDescription className="line-clamp-1">
          #{task.id} · {task.description}
        </ItemDescription>
      </ItemContent>
      <ItemActions>
        <StatusBadge domain="task" value={task.status} />
      </ItemActions>
    </Item>
  );
}

function CategoryTaskDragPreview({ task }: { task: Task }) {
  return (
    <Item variant="outline" size="sm" className="w-80 bg-background shadow-lg">
      <ItemMedia className="group-has-data-[slot=item-description]/item:translate-y-0 group-has-data-[slot=item-description]/item:self-center">
        <GripVerticalIcon className="size-4 text-muted-foreground" />
      </ItemMedia>
      <ItemContent className="min-w-0">
        <ItemTitle className="w-full min-w-0 truncate">
          {task.name?.trim() || task.description || tfNow("tasks.i499", "任务 #{id}", { id: task.id })}
        </ItemTitle>
        <ItemDescription className="line-clamp-1">#{task.id}</ItemDescription>
      </ItemContent>
    </Item>
  );
}

function CategoryManagementSheet({
  categories,
  tasks,
  onChanged,
  onTaskMoved,
}: {
  categories: TaskCategory[];
  tasks: Task[];
  onChanged: () => void;
  onTaskMoved: (taskID: string, category: TaskCategory | null) => void;
}) {
  const [open, setOpen] = React.useState(false);
  const [selectedView, setSelectedView] = React.useState<CategoryManagementView>("new");
  const [draftName, setDraftName] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  const [movingTaskID, setMovingTaskID] = React.useState<string | null>(null);
  const [activeTaskID, setActiveTaskID] = React.useState<string | null>(null);
  const wasOpen = React.useRef(false);
  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 6 } }),
    useSensor(KeyboardSensor),
  );

  React.useEffect(() => {
    if (open && !wasOpen.current) {
      const first = categories[0];
      if (first) {
        setSelectedView(first.id);
        setDraftName(first.name);
      } else if (tasks.some((task) => task.category_id == null)) {
        setSelectedView("uncategorized");
        setDraftName("");
      } else {
        setSelectedView("new");
        setDraftName("");
      }
    }
    wasOpen.current = open;
  }, [categories, open, tasks]);

  const selectedCategory = React.useMemo(
    () =>
      typeof selectedView === "number" ? (categories.find((category) => category.id === selectedView) ?? null) : null,
    [categories, selectedView],
  );

  const uncategorizedCount = React.useMemo(() => tasks.filter((task) => task.category_id == null).length, [tasks]);

  const visibleTasks = React.useMemo(() => {
    if (selectedView === "uncategorized") return tasks.filter((task) => task.category_id == null);
    if (typeof selectedView === "number") return tasks.filter((task) => task.category_id === selectedView);
    return [];
  }, [selectedView, tasks]);

  const activeTask = React.useMemo(() => tasks.find((task) => task.id === activeTaskID) ?? null, [activeTaskID, tasks]);

  const selectCategory = (category: TaskCategory) => {
    setSelectedView(category.id);
    setDraftName(category.name);
  };

  const selectUncategorized = () => {
    setSelectedView("uncategorized");
    setDraftName("");
  };

  const startNew = () => {
    setSelectedView("new");
    setDraftName("");
  };

  async function saveCategory() {
    const name = draftName.trim();
    if (!name || saving || selectedView === "uncategorized") return;
    setSaving(true);
    try {
      if (selectedView === "new") {
        const created = await api.createTaskCategory(name);
        setSelectedView(created.id);
        setDraftName(created.name);
        toast.success(tfNow("tasks.i500", "分类已创建"));
      } else {
        const updated = await api.renameTaskCategory(selectedView, name);
        setDraftName(updated.name);
        toast.success(tfNow("tasks.i501", "分类已更新"));
      }
      onChanged();
    } catch (error) {
      toast.error(
        tfNow("tasks.i502", "{new}分类失败：{message}", {
          "new": selectedView === "new" ? tfNow("tasks.i503", "创建") : tfNow("tasks.i504", "更新"),
          message: (error as Error).message,
        }),
      );
    } finally {
      setSaving(false);
    }
  }

  async function deleteCategory() {
    if (!selectedCategory || deleting) return;
    const deletedID = selectedCategory.id;
    setDeleting(true);
    try {
      await api.deleteTaskCategory(deletedID);
      const next = categories.find((category) => category.id !== deletedID);
      if (next) selectCategory(next);
      else selectUncategorized();
      toast.success(tfNow("tasks.i505", "分类已删除，关联任务已移入未分类"));
      setDeleteOpen(false);
      onChanged();
    } catch (error) {
      toast.error(tfNow("tasks.i506", "删除分类失败：{message}", { message: (error as Error).message }));
    } finally {
      setDeleting(false);
    }
  }

  async function moveTask(task: Task, destination: string) {
    if (movingTaskID) return;
    const category =
      destination === "uncategorized" ? null : (categories.find((item) => item.id === Number(destination)) ?? null);
    if (destination !== "uncategorized" && !category) {
      toast.error(tfNow("tasks.i507", "目标分类不存在，请刷新后重试"));
      return;
    }
    if (task.category_id === category?.id || (task.category_id == null && category == null)) return;

    setMovingTaskID(task.id);
    try {
      await api.updateTaskCategory(task.id, category?.id);
      onTaskMoved(task.id, category);
      toast.success(
        tfNow("tasks.i508", "任务 #{id} 已移至「{name}」", {
          id: task.id,
          name: category?.name ?? tfNow("tasks.uncategorized", "未分类"),
        }),
      );
    } catch (error) {
      toast.error(tfNow("tasks.i509", "移动任务失败：{message}", { message: (error as Error).message }));
    } finally {
      setMovingTaskID(null);
    }
  }

  function handleDragStart(event: DragStartEvent) {
    const id = String(event.active.id);
    setActiveTaskID(id.startsWith("task:") ? id.slice("task:".length) : null);
  }

  function handleDragEnd(event: DragEndEvent) {
    const activeID = String(event.active.id);
    const taskID = activeID.startsWith("task:") ? activeID.slice("task:".length) : null;
    setActiveTaskID(null);
    if (!taskID || !event.over) return;
    const destination = String(event.over.id);
    if (!destination.startsWith("category:")) return;
    const task = tasks.find((item) => item.id === taskID);
    if (!task) return;
    void moveTask(task, destination.slice("category:".length));
  }

  const saveLabel = saving
    ? tfNow("tasks.i318", "保存中")
    : selectedView === "new"
      ? tfNow("tasks.i510", "创建分类")
      : tfNow("tasks.i511", "保存修改");

  return (
    <>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetTrigger asChild>
          <Button size="sm" variant="outline">
            <TagsIcon data-icon="inline-start" />
            {tfNow("tasks.i729", "分类管理")}
          </Button>
        </SheetTrigger>
        <SheetContent className="grid h-full w-full! max-w-none! grid-rows-[auto_minmax(0,1fr)_auto] gap-0 overflow-hidden p-0 sm:w-[48rem]! sm:max-w-[48rem]!">
          <SheetHeader className="border-b px-6 py-5">
            <SheetTitle>{tfNow("tasks.i512", "任务分类管理")}</SheetTitle>
            <SheetDescription>
              {tfNow("tasks.i513", "分类用于任务筛选与归档；修改不会影响任务执行，删除后任务会移入未分类。")}
            </SheetDescription>
          </SheetHeader>
          <DndContext
            sensors={sensors}
            onDragStart={handleDragStart}
            onDragCancel={() => setActiveTaskID(null)}
            onDragEnd={handleDragEnd}
          >
            <div className="grid min-h-0 overflow-y-auto lg:grid-cols-[15rem_minmax(0,1fr)] lg:overflow-hidden">
              <div className="flex min-h-0 flex-col border-b p-3 lg:border-r lg:border-b-0">
                <Button type="button" variant="outline" className="w-full" onClick={startNew}>
                  <PlusIcon data-icon="inline-start" />
                  {tfNow("tasks.i730", "新建分类")}
                </Button>
                <ScrollArea className="mt-2 max-h-44 lg:max-h-none lg:flex-1">
                  <div className="flex flex-col gap-1 pr-2">
                    <CategoryDropTarget
                      value="uncategorized"
                      name={tfNow("tasks.uncategorized", "未分类")}
                      count={uncategorizedCount}
                      selected={selectedView === "uncategorized"}
                      disabled={movingTaskID != null}
                      onSelect={selectUncategorized}
                    />
                    {categories.map((category) => (
                      <CategoryDropTarget
                        key={category.id}
                        value={String(category.id)}
                        name={category.name}
                        count={category.task_count}
                        selected={selectedView === category.id}
                        disabled={movingTaskID != null}
                        onSelect={() => selectCategory(category)}
                      />
                    ))}
                  </div>
                </ScrollArea>
              </div>
              <ScrollArea className="min-h-0">
                <FieldGroup className="p-6">
                  {selectedView !== "uncategorized" && (
                    <Field>
                      <FieldLabel htmlFor="task-category-name">{tfNow("tasks.i514", "分类名称")}</FieldLabel>
                      <Input
                        id="task-category-name"
                        value={draftName}
                        onChange={(event) => setDraftName(event.target.value)}
                        placeholder={tfNow("tasks.i515", "例如：外网评估")}
                        maxLength={80}
                        onKeyDown={(event) => {
                          if (event.key === "Enter") void saveCategory();
                        }}
                      />
                      <FieldDescription>
                        {selectedCategory
                          ? tfNow("tasks.i516", "当前有 {taskCount} 个任务使用该分类。重命名后会同步更新任务列表。", {
                              taskCount: selectedCategory.task_count,
                            })
                          : tfNow("tasks.i517", "创建后可在新建任务和任务列表筛选中使用。")}
                      </FieldDescription>
                    </Field>
                  )}
                  {selectedView !== "new" && (
                    <Field>
                      <div className="flex flex-wrap items-end justify-between gap-2">
                        <div className="flex min-w-0 flex-col gap-1">
                          <FieldLabel>
                            {selectedCategory ? tfNow("tasks.i518", "分类任务") : tfNow("tasks.i519", "未分类任务")}
                          </FieldLabel>
                          <FieldDescription>
                            {selectedCategory
                              ? tfNow("tasks.i520", "该分类包含 {length} 个任务。", { length: visibleTasks.length })
                              : tfNow("tasks.i521", "当前有 {length} 个任务尚未分类。", {
                                  length: visibleTasks.length,
                                })}
                          </FieldDescription>
                        </div>
                      </div>
                      {visibleTasks.length === 0 ? (
                        <Empty className="min-h-36 border">
                          <EmptyHeader>
                            <EmptyTitle>
                              {selectedCategory
                                ? tfNow("tasks.i522", "该分类暂无任务")
                                : tfNow("tasks.i523", "暂无未分类任务")}
                            </EmptyTitle>
                            <EmptyDescription>{tfNow("tasks.i524", "此处将在任务归入后显示内容。")}</EmptyDescription>
                          </EmptyHeader>
                        </Empty>
                      ) : (
                        <ItemGroup className="gap-2">
                          {visibleTasks.map((task) => (
                            <DraggableCategoryTask
                              key={task.id}
                              task={task}
                              moving={movingTaskID === task.id}
                              disabled={movingTaskID != null}
                            />
                          ))}
                        </ItemGroup>
                      )}
                    </Field>
                  )}
                </FieldGroup>
              </ScrollArea>
            </div>
            <DragOverlay>{activeTask ? <CategoryTaskDragPreview task={activeTask} /> : null}</DragOverlay>
          </DndContext>
          <SheetFooter className="border-t px-6 py-4 sm:flex-row sm:items-center">
            {selectedCategory && (
              <Button
                type="button"
                variant="destructive"
                className="sm:mr-auto"
                disabled={saving || deleting}
                onClick={() => setDeleteOpen(true)}
              >
                <Trash2Icon data-icon="inline-start" />
                {tfNow("tasks.i731", "删除分类")}
              </Button>
            )}
            <Button type="button" variant="outline" onClick={() => setOpen(false)}>
              {tfNow("common.close", "关闭")}
            </Button>
            {selectedView !== "uncategorized" && (
              <Button
                type="button"
                disabled={!draftName.trim() || saving || deleting}
                onClick={() => void saveCategory()}
              >
                {saving ? <Spinner data-icon="inline-start" /> : <SaveIcon data-icon="inline-start" />}
                {saveLabel}
              </Button>
            )}
          </SheetFooter>
        </SheetContent>
      </Sheet>
      <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {tfNow("tasks.i732", "删除分类「")}{selectedCategory?.name || tfNow("tasks.i525", "未命名分类")}」？
            </AlertDialogTitle>
            <AlertDialogDescription>
              {tfNow("tasks.i733", "分类删除后，其中")} {selectedCategory?.task_count ?? 0} {tfNow("tasks.i734", "个任务会自动移入“未分类”，任务数据不会被删除。")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>{tfNow("common.cancel", "取消")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deleting}
              onClick={(event) => {
                event.preventDefault();
                void deleteCategory();
              }}
            >
              {deleting && <Spinner data-icon="inline-start" />}
              {deleting ? tfNow("chat.i045", "删除中") : tfNow("common.delete", "删除")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}

function CreateTaskSheet({
  tasks,
  categories,
  onCreated,
  onCategoriesChanged,
}: {
  tasks: Task[];
  categories: TaskCategory[];
  onCreated: () => void;
  onCategoriesChanged: () => void;
}) {
  const [open, setOpen] = React.useState(false);
  const [name, setName] = React.useState("");
  const [categoryID, setCategoryID] = React.useState<number | undefined>(undefined);
  const [description, setDescription] = React.useState("");
  const [goal, setGoal] = React.useState("");
  const [selectedTemplateID, setSelectedTemplateID] = React.useState<number | null>(null);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [sourceTaskIDs, setSourceTaskIDs] = React.useState<string[]>([]);
  const [companyIDs, setCompanyIDs] = React.useState<number[]>([]);
  const [llmProfileIDs, setLLMProfileIDs] = React.useState<string[]>([]);
  const [creating, setCreating] = React.useState(false);
  const [timeoutMin, setTimeoutMin] = React.useState(""); // 任务级超时(分钟);空/0 = 不限时
  const [heartbeatMin, setHeartbeatMin] = React.useState("10"); // planner 心跳(分钟);默认10,下限10(与后端一致)
  const [seedFirstIntent, setSeedFirstIntent] = React.useState(false); // 创建时下发种子意图,worker 免等首轮 planner 直接开跑;默认关闭,走标准先规划再执行
  const [coverageEnabled, setCoverageEnabled] = React.useState(true); // 资产覆盖度功能;默认开。关闭=不计算/展示覆盖度、不累积范围、隐藏范围类工具(company 关联不受影响)
  const [interceptRules, setInterceptRules] = React.useState<AssetInterceptRuleInput[]>([]); // 任务级资产拦截规则(仅本任务生效,不进全局表)
  // 任务级目标登录凭据（v0.4.8）：worker 先登录再测；密码/TOTP 只进 DB，不回显。
  const [authCfg, setAuthCfg] = React.useState<TaskAuthConfigInput>({
    enabled: false,
    login_url: "",
    method: "POST",
    content_type: "json",
    username: "",
    password: "",
  });
  // 方式1 文件上传:建任务前把文件暂存到 drafts/<draftId>/uploads/,拿回绝对路径追加进描述。
  const [uploading, setUploading] = React.useState(false);
  const [uploadCount, setUploadCount] = React.useState(0);
  const draftIdRef = React.useRef<string>("");
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const sheetContentRef = React.useRef<HTMLDivElement>(null);

  // load LLM profiles once for the create-task profile picker.
  React.useEffect(() => {
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => setProfiles([]));
    api
      .companies()
      .then(setCompanies)
      .catch(() => setCompanies([]));
  }, []);

  // pickFiles uploads the chosen files into this draft's staging dir and appends their
  // absolute paths to the description; the task's agents open them by path via Read/Bash.
  async function pickFiles(files: FileList | null) {
    if (!files || files.length === 0) return;
    // crypto.randomUUID 仅在安全上下文可用(https/localhost);经 IP+http 访问时降级。
    if (!draftIdRef.current) {
      draftIdRef.current =
        globalThis.crypto?.randomUUID?.() ?? `d${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
    }
    setUploading(true);
    try {
      const r = await api.chatUpload("staging", draftIdRef.current, Array.from(files));
      setDescription((prev) => appendUploads(prev, r.attachments));
      setUploadCount((n) => n + r.attachments.length);
    } catch (e) {
      toast.error(tfNow("chat.i009", "上传失败：{message}", { message: (e as Error).message }));
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = ""; // allow re-picking the same file
    }
  }

  async function createTask() {
    if (!description.trim() || !goal.trim()) {
      toast.error(tfNow("tasks.i526", "请填写描述与目标"));
      return;
    }
    if (profiles.length === 0) {
      // 冷启动防呆（体检 O1）：零 LLM 通道的任务必死——在创建前拦下并给出路。
      toast.error(tfNow("tasks.i527", "尚未配置任何 LLM 通道——请先到「系统 → LLM」添加并设为激活，否则任务无法推进"), {
        duration: 8000,
      });
      return;
    }
    if (sourceTaskIDs.length > MAX_SOURCE_TASKS) {
      toast.error(tfNow("tasks.i528", "最多关联 {maxSourceTasks} 个来源任务", { maxSourceTasks: MAX_SOURCE_TASKS }));
      return;
    }
    setCreating(true);
    try {
      const timeoutSec = Math.max(0, Math.floor(Number(timeoutMin) || 0)) * 60;
      const heartbeatSec = Math.max(10, Math.floor(Number(heartbeatMin) || 10)) * 60; // 下限 10min，与后端归一一致
      await api.createTask({
        name: name.trim(),
        categoryId: categoryID,
        description: description.trim(),
        goal: goal.trim(),
        llmProfileIds: llmProfileIDs.map(Number),
        sourceTaskIds: sourceTaskIDs,
        companyIds: companyIDs,
        timeoutSeconds: timeoutSec,
        seedFirstIntent,
        planHeartbeatSeconds: heartbeatSec,
        coverageEnabled,
        interceptRules: interceptRules
          .map((r) => ({ ...r, pattern: r.pattern.trim() }))
          .filter((r) => r.pattern !== ""),
        authConfig: authCfg.enabled
          ? { ...authCfg, login_url: authCfg.login_url.trim(), username: authCfg.username?.trim() }
          : undefined,
      });
      toast.success(tfNow("tasks.i529", "任务已创建"));
      setName("");
      setCategoryID(undefined);
      setDescription("");
      setGoal("");
      setSelectedTemplateID(null);
      setSourceTaskIDs([]);
      setCompanyIDs([]);
      setLLMProfileIDs([]);
      setTimeoutMin("");
      setHeartbeatMin("10");
      setSeedFirstIntent(false);
      setCoverageEnabled(true);
      setAuthCfg({ enabled: false, login_url: "", method: "POST", content_type: "json", username: "", password: "" });
      setInterceptRules([]);
      setUploadCount(0);
      draftIdRef.current = "";
      setOpen(false);
      onCreated();
    } catch (e) {
      toast.error(tfNow("sync.i005", "创建失败：{message}", { message: (e as Error).message }));
    } finally {
      setCreating(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger asChild>
        <Button size="sm">
          <PlusIcon /> {tfNow("tasks.create", "新建任务")}
        </Button>
      </SheetTrigger>
      {/* 45vw 宽的右侧抽屉:整屏高度可滚动,长表单不再受弹窗高度限制。窄屏退化为全宽。
            内容为 flex 列:头/脚固定,中间字段区 flex-1 独立滚动。 */}
      <SheetContent
        ref={sheetContentRef}
        side="right"
        className="w-full! max-w-none! gap-0 p-0 sm:w-[45vw]! sm:max-w-[45vw]!"
      >
        <SheetHeader className="border-b p-6">
          <SheetTitle>{tfNow("tasks.create", "新建任务")}</SheetTitle>
          <SheetDescription>{tfNow("tasks.i530", "填写测试对象与目标，高级参数可按需展开。")}</SheetDescription>
        </SheetHeader>

        <div className="flex-1 overflow-y-auto p-6">
          <div className="grid gap-5">
            <TaskTemplateControls
              description={description}
              goal={goal}
              categoryID={categoryID}
              interceptRules={interceptRules}
              selectedTemplateID={selectedTemplateID}
              onSelectedTemplateIDChange={setSelectedTemplateID}
              onApply={(template) => {
                setDescription(template.description);
                setGoal(template.goal);
                setCategoryID(template.category_id ?? undefined);
                setInterceptRules(template.intercept_rules ?? []);
                setUploadCount(0);
              }}
              portalContainer={sheetContentRef}
            />
            <div className="grid gap-2">
              <Label htmlFor="name">{tfNow("tasks.i531", "名称（可选）")}</Label>
              <Input
                id="name"
                placeholder={tfNow("tasks.i532", "给任务起个便于识别的名字，例如：Acme 官网渗透")}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <Field>
              <FieldLabel htmlFor="task-category">{tfNow("tasks.filter.category", "任务分类")}</FieldLabel>
              <CategoryPicker
                categories={categories}
                value={categoryID}
                onValueChange={setCategoryID}
                onCategoryCreated={onCategoriesChanged}
                portalContainer={sheetContentRef}
              />
              <FieldDescription>
                {tfNow("tasks.i533", "可选，单个分类；用于任务列表筛选和归档，不影响 Agent 执行。")}
              </FieldDescription>
            </Field>
            <div className="grid gap-2">
              <Label htmlFor="description">{tfNow("tasks.table.description", "描述")}</Label>
              <Textarea
                id="description"
                className="min-h-32"
                placeholder={tfNow("tasks.i534", "测试对象与背景，例如：测试 example.com 这个站点")}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
              {/* 上传文件(可多选):暂存到 drafts/,把绝对路径追加进上方描述,worker 据此 Read/Bash 打开。 */}
              <div className="flex flex-wrap items-center gap-2">
                <input
                  ref={fileInputRef}
                  type="file"
                  multiple
                  className="hidden"
                  onChange={(e) => void pickFiles(e.target.files)}
                />
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => fileInputRef.current?.click()}
                  disabled={uploading}
                >
                  {uploading ? <Loader2Icon className="animate-spin" /> : <PaperclipIcon />}
                  {tfNow("chat.i002", "上传文件")}
                </Button>
                <span className="text-muted-foreground text-xs">
                  {uploadCount > 0
                    ? tfNow("tasks.i535", "已上传 {uploadcount} 个文件，绝对路径已追加到描述末尾（可编辑）", {
                        uploadcount: uploadCount,
                      })
                    : tfNow("tasks.i536", "可多选；上传后把文件的绝对路径追加到描述，供 worker 用 Read/Bash 打开")}
                </span>
              </div>
            </div>
            <div className="grid gap-2">
              <Label htmlFor="goal">{tfNow("tasks.table.goal", "目标")}</Label>
              <Textarea
                id="goal"
                className="min-h-32"
                placeholder={tfNow("tasks.i537", "要达成什么，例如：拿下后台管理权限、获取服务器权限")}
                value={goal}
                onChange={(e) => setGoal(e.target.value)}
              />
            </div>
            <Field>
              <FieldLabel htmlFor="source-tasks">{tfNow("tasks.i538", "关联任务")}</FieldLabel>
              <SourceTaskPicker
                tasks={tasks}
                value={sourceTaskIDs}
                onValueChange={setSourceTaskIDs}
                portalContainer={sheetContentRef}
              />
              <FieldDescription>
                {tfNow("tasks.i735", "最多关联")} {MAX_SOURCE_TASKS}{" "}
                {tfNow("tasks.i736", "个任务。实时只读继承所选任务的持久化黑板、资产范围及相关流量；新任务写入独立黑板。")}
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="task-companies">{tfNow("tasks.i539", "关联企业资产范围")}</FieldLabel>
              <CompanyPicker
                companies={companies}
                value={companyIDs}
                onValueChange={setCompanyIDs}
                portalContainer={sheetContentRef}
              />
              <FieldDescription>
                {tfNow("tasks.i737", "创建任务时会将所选企业当前已有资产加入“测试资产”，并将域名、IP、CIDR、ICP 和企业关键词提供给 Agent作为范围上下文；不会自动生成意图或强制改变执行目标。")}
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="task-auth-url">{tfNow("tasks.i540", "目标登录凭据（可选）")}</FieldLabel>
              <div className="grid gap-2">
                <label className="flex items-center gap-2 text-sm">
                  <Checkbox
                    checked={authCfg.enabled}
                    onCheckedChange={(v) => setAuthCfg((c) => ({ ...c, enabled: !!v }))}
                  />
                  {tfNow("tasks.i738", "启用登录（worker 先登录、在会话内保持认证后再测试）")}
                </label>
                {authCfg.enabled && (
                  <div className="grid gap-2 rounded-md border p-3">
                    <Input
                      placeholder={tfNow("tasks.i541", "登录地址，如 https://target.example.com/api/login")}
                      value={authCfg.login_url}
                      onChange={(e) => setAuthCfg((c) => ({ ...c, login_url: e.target.value }))}
                    />
                    <div className="flex flex-wrap gap-2">
                      <NativeSelect
                        value={authCfg.method}
                        onChange={(e) => setAuthCfg((c) => ({ ...c, method: e.target.value as "POST" | "GET" }))}
                      >
                        <NativeSelectOption value="POST">POST</NativeSelectOption>
                        <NativeSelectOption value="GET">GET</NativeSelectOption>
                      </NativeSelect>
                      <NativeSelect
                        value={authCfg.content_type}
                        onChange={(e) => setAuthCfg((c) => ({ ...c, content_type: e.target.value as "json" | "form" }))}
                      >
                        <NativeSelectOption value="json">JSON</NativeSelectOption>
                        <NativeSelectOption value="form">{tfNow("tasks.i542", "表单")}</NativeSelectOption>
                      </NativeSelect>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <Input
                        className="min-w-40 flex-1"
                        placeholder={tfNow("tasks.i543", "用户名字段名（默认 username）")}
                        value={authCfg.username_field ?? ""}
                        onChange={(e) => setAuthCfg((c) => ({ ...c, username_field: e.target.value }))}
                      />
                      <Input
                        className="min-w-40 flex-1"
                        placeholder={tfNow("tasks.i544", "密码字段名（默认 password）")}
                        value={authCfg.password_field ?? ""}
                        onChange={(e) => setAuthCfg((c) => ({ ...c, password_field: e.target.value }))}
                      />
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <Input
                        className="min-w-40 flex-1"
                        placeholder={tfNow("auth.login.username", "用户名")}
                        value={authCfg.username ?? ""}
                        onChange={(e) => setAuthCfg((c) => ({ ...c, username: e.target.value }))}
                      />
                      <Input
                        className="min-w-40 flex-1"
                        type="password"
                        placeholder={tfNow("auth.login.password", "密码")}
                        value={authCfg.password ?? ""}
                        onChange={(e) => setAuthCfg((c) => ({ ...c, password: e.target.value }))}
                      />
                    </div>
                    <Input
                      placeholder={tfNow("tasks.i545", "TOTP 密钥 Base32（可选，两步验证时填）")}
                      value={authCfg.totp_secret ?? ""}
                      onChange={(e) => setAuthCfg((c) => ({ ...c, totp_secret: e.target.value }))}
                    />
                    <Input
                      placeholder={tfNow("tasks.i546", "成功判定：响应包含（可选，如 token / dashboard）")}
                      value={authCfg.success_contains ?? ""}
                      onChange={(e) => setAuthCfg((c) => ({ ...c, success_contains: e.target.value }))}
                    />
                  </div>
                )}
              </div>
              <FieldDescription>
                {tfNow("tasks.i739", "凭据只保存在本机数据库，接口永不回传密码/TOTP；创建后在任务概览可「测试登录」验证。留空则不启用。")}
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="task-intercept-rules">
                {tfNow("tasks.i547", "任务级资产拦截 / 允许规则（可选）")}
              </FieldLabel>
              <AssetInterceptRulesEditor value={interceptRules} onChange={setInterceptRules} />
              <FieldDescription>
                {tfNow("tasks.i740", "仅对本任务生效，不写入全局规则。判定顺序：先按「拦截」规则（含全局）匹配，命中即禁止测试；未命中且本任务配置了「允许」规则时，须命中某条允许规则才放行，否则同样不允许测试；未配置任何允许规则则不启用白名单。")}
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="llm-profiles">{tfNow("tasks.i548", "LLM 配置链")}</FieldLabel>
              <TaskLLMProfileChain
                profiles={profiles}
                value={llmProfileIDs}
                onValueChange={setLLMProfileIDs}
                inputId="llm-profiles"
                portalContainer={sheetContentRef}
              />
              <FieldDescription>
                {tfNow("tasks.i549", "按列表顺序故障转移；第一项为当前配置，仅在明确额度不足时切换下一项。")}
              </FieldDescription>
            </Field>

            {/* 高级参数默认折叠:超时/心跳/首个意图,展开才占空间,常用路径保持清爽。 */}
            <Collapsible>
              <CollapsibleTrigger className="group flex w-full items-center gap-2 border-t pt-4 font-medium text-sm">
                <ChevronRightIcon className="size-4 text-muted-foreground transition-transform group-data-[state=open]:rotate-90" />
                {tfNow("tasks.i741", "高级设置")}
                <span className="ml-auto font-normal text-muted-foreground text-xs">
                  {tfNow("tasks.i550", "超时 · 心跳 · 首个意图")}
                </span>
              </CollapsibleTrigger>
              <CollapsibleContent className="grid gap-5 pt-5">
                <div className="grid gap-2">
                  <Label htmlFor="timeout-min">{tfNow("tasks.i551", "任务超时（分钟，可选）")}</Label>
                  <Input
                    id="timeout-min"
                    type="number"
                    min={0}
                    className="w-40"
                    placeholder={tfNow("tasks.i552", "留空 = 不限时")}
                    value={timeoutMin}
                    onChange={(e) => setTimeoutMin(e.target.value)}
                  />
                  <p className="text-muted-foreground text-xs">
                    {tfNow("tasks.i742", "到点后触发优雅收尾（各 agent 写回 + planner 终局判定），任务进入 timeout 终态。")}
                  </p>
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="heartbeat-min">{tfNow("tasks.i553", "planner 心跳（分钟）")}</Label>
                  <Input
                    id="heartbeat-min"
                    type="number"
                    min={10}
                    className="w-40"
                    placeholder={tfNow("tasks.i554", "默认 10")}
                    value={heartbeatMin}
                    onChange={(e) => setHeartbeatMin(e.target.value)}
                  />
                  <p className="text-muted-foreground text-xs">
                    {tfNow("tasks.i743", "距上轮规划结束/任务开始满该时长且期间无触发，自动触发一轮规划（兜底卡死 + 唤醒去监督在跑的worker）。下限 10 分钟。")}
                  </p>
                </div>
                <div className="grid gap-2">
                  <label htmlFor="seed-first-intent" className="flex items-center gap-2 text-sm">
                    <Checkbox
                      id="seed-first-intent"
                      checked={seedFirstIntent}
                      onCheckedChange={(v) => setSeedFirstIntent(!!v)}
                    />
                    {tfNow("tasks.i744", "直接下发首个意图（描述+目标）")}
                  </label>
                  <p className="text-muted-foreground text-xs">
                    {tfNow("tasks.i745", "开启后创建即把「描述+目标」作为一条意图下发，worker 免等首轮规划直接开跑，跑完再由 planner接手判定/补充。CTF 等常一个 work 直接解决的场景推荐开启；关闭则走标准的先规划再执行。")}
                  </p>
                </div>
                <div className="grid gap-2">
                  <label htmlFor="coverage-enabled" className="flex items-center gap-2 text-sm">
                    <Checkbox
                      id="coverage-enabled"
                      checked={coverageEnabled}
                      onCheckedChange={(v) => setCoverageEnabled(!!v)}
                    />
                    {tfNow("tasks.i746", "资产覆盖度功能")}
                  </label>
                  <p className="text-muted-foreground text-xs">
                    {tfNow("tasks.i747", "默认开启：计算并展示测试覆盖度、态势图显示测试进度、自动累积测试范围。关闭后不再计算/展示覆盖度，态势图仅展示资产不显示进度，agent 也不再获得范围类工具。关闭不影响「关联企业资产范围」。")}
                  </p>
                </div>
              </CollapsibleContent>
            </Collapsible>
          </div>
        </div>

        <SheetFooter className="flex-row justify-end gap-2 border-t p-4">
          <SheetClose asChild>
            <Button variant="outline">{tfNow("common.cancel", "取消")}</Button>
          </SheetClose>
          <Button onClick={createTask} disabled={creating || uploading}>
            {creating && <Spinner data-icon="inline-start" />}
            {creating ? tfNow("tasks.i555", "创建中") : tfNow("tasks.i503", "创建")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
