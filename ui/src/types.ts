export type AgentRole =
  | "coordinator"
  | "subagent"
  | "scout"
  | "verifier"
  | "writer"
  | "worker"
  | "unknown";

export type AgentStatus =
  | "active"
  | "idle"
  | "blocked_auth"
  | "open_question"
  | "error"
  | "completed"
  | "stopped";

export type StepStatus = "pending" | "in_progress" | "done" | "skipped" | "failed";

export interface StepItem {
  title: string;
  status: StepStatus;
}

export interface TaskRecord {
  summary: string;
  started_at_ms: number;
  completed_at_ms: number | null;
  status: StepStatus;
}

export interface SubagentCount {
  total: number;
  completed: number;
}

export interface ToolActivity {
  tool_name: string;
  summary: string;
  target_path: string | null;
  target_url: string | null;
  started_at_ms: number;
}

export interface TokenUsage {
  input_tokens: number;
  output_tokens: number;
  cached_tokens: number;
  total_tokens: number;
}

export interface QuotaBucket {
  name: string;
  remaining_percent: number | null;
  reset_at_ms: number | null;
  updated_at_ms: number;
}

export interface ProcessIdentity {
  pid: number;
  start_time_secs: number;
  executable_path: string;
  cpu_percent: number | null;
  memory_bytes: number | null;
}

export type ProviderKind =
  | "headless_ndjson"
  | "antigravity_transcript"
  | "process_monitor"
  | { external: string };

export interface AgentNode {
  id: string;
  parent_id: string | null;
  name: string;
  role: AgentRole;
  provider: ProviderKind;
  status: AgentStatus;
  current_task: string | null;
  current_file: string | null;
  current_url: string | null;
  blocked_reason: string | null;
  steps: StepItem[];
  task_history?: TaskRecord[];
  action_count: number;
  current_tool: ToolActivity | null;
  token_usage: TokenUsage;
  process: ProcessIdentity | null;
  started_at_ms: number;
  updated_at_ms: number;
  completed_at_ms: number | null;
}

export type AlertSeverity = "advisory" | "warning" | "critical";

export interface Alert {
  id: string;
  agent_id: string | null;
  rule_id: string;
  severity: AlertSeverity;
  title: string;
  detail: string;
  created_at_ms: number;
  acknowledged: boolean;
  acknowledged_at_ms: number | null;
  resolved?: boolean;
  resolved_at_ms?: number | null;
  resolution_reason?: string | null;
}

export interface CanvasNodeState {
  agent_id: string;
  x: number;
  y: number;
  pinned: boolean;
  hidden: boolean;
  updated_at_ms: number;
}

export interface AuditEntry {
  seq: number;
  timestamp_ms: number;
  actor: string;
  action: string;
  target: string;
  reason: string;
  outcome: string;
}

export type EventKind =
  | { type: "agent_upserted"; node: AgentNode }
  | { type: "steps_updated"; steps: StepItem[] }
  | { type: "tool_started"; activity: ToolActivity }
  | { type: "token_usage_updated"; usage: TokenUsage }
  | { type: "quota_updated"; buckets: QuotaBucket[] }
  | { type: "alert_raised"; alert: Alert }
  | {
      type: "alert_resolved";
      agent_id: string | null;
      rule_id: string;
      resolved_at_ms: number;
      reason: string;
    }
  | { type: "status_changed"; status: AgentStatus; reason: string | null }
  | { type: "log_line"; message: string };

export interface NormalizedEvent {
  seq: number;
  timestamp_ms: number;
  provider: ProviderKind;
  agent_id: string;
  kind: EventKind;
}

export interface VerifierStatus {
  active: boolean;
  mode: "deterministic_only";
  last_check_ms: number;
  active_rules_count: number;
  active_alerts_count: number;
  current_target: string | null;
}

export interface AllowedTaskSummary {
  id: string;
  label: string;
  description: string;
  timeout_seconds: number;
  max_concurrent: number;
  cooldown_seconds: number;
}

export interface PollStateSnapshot {
  events: NormalizedEvent[];
  last_seq: number;
  agents: AgentNode[];
  subagent_counts?: Record<string, SubagentCount>;
  alerts: Alert[];
  canvas_nodes: CanvasNodeState[];
  quotas: QuotaBucket[];
  verifier: VerifierStatus;
  allowed_tasks: AllowedTaskSummary[];
}

export type TabId = "canvas" | "history" | "tasks";

export type TransportMode = "detecting" | "mcp-app" | "websocket";
export type ConnectionStatus = "connecting" | "connected" | "reconnecting" | "locked" | "error";

export interface DashboardState {
  agents: AgentNode[];
  subagentCounts: Record<string, SubagentCount>;
  subagentsByParent: Record<string, AgentNode[]>;
  alerts: Alert[];
  canvasNodes: Record<string, CanvasNodeState>;
  quotas: QuotaBucket[];
  verifier: VerifierStatus | null;
  allowedTasks: AllowedTaskSummary[];
  events: NormalizedEvent[];
  lastSeq: number;
  history: AgentNode[];
  auditLog: AuditEntry[];
  timelines: Record<string, NormalizedEvent[]>;
}
