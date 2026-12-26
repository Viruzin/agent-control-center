//! Normalized domain types shared across adapters, persistence, IPC, MCP, and UI.

use serde::{Deserialize, Serialize};

/// Source adapter that produced an agent state or event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// Incremental `*.ndjson` logs emitted by headless `agy.exe` runs.
    HeadlessNdjson,
    /// Incremental Antigravity `transcript.jsonl` logs.
    AntigravityTranscript,
    /// OS process inspection via `sysinfo`.
    ProcessMonitor,
    /// Future or external source adapter identified by name.
    External(String),
}

/// Functional role assigned to an observed agent or subagent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRole {
    /// Top-level coordinating agent.
    Coordinator,
    /// Delegated subagent spawned by another agent.
    Subagent,
    /// Research or discovery agent.
    Scout,
    /// Verification or auditing agent (also used by the Phase 5 verifier pool).
    Verifier,
    /// Documentation or artifact authoring agent.
    Writer,
    /// General implementation worker.
    Worker,
    /// Role not yet reported by the source.
    Unknown,
}

/// Current operational lifecycle state of an agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    /// Actively executing tools or reasoning.
    Active,
    /// Running or loaded, currently awaiting work.
    Idle,
    /// Blocked waiting for manual authentication outside the dashboard.
    BlockedAuth,
    /// Paused with an open question requiring user input.
    OpenQuestion,
    /// Encountered an error condition.
    Error,
    /// Finished successfully.
    Completed,
    /// Terminated explicitly (e.g., via HITL stop action).
    Stopped,
}

/// Completion state of a single reported step item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    /// Not started yet.
    Pending,
    /// Currently running.
    InProgress,
    /// Finished cleanly.
    Done,
    /// Intentionally skipped.
    Skipped,
    /// Failed during execution.
    Failed,
}

/// Checklist entry reported by an agent via `update_steps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepItem {
    /// Short human-readable label for the step.
    pub title: String,
    /// Current state of the step.
    pub status: StepStatus,
}

/// Chronological task entry requested or performed by an agent or subagent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRecord {
    /// Sanitized task description.
    pub summary: String,
    /// Timestamp in milliseconds since Unix epoch when the task started.
    pub started_at_ms: i64,
    /// Optional completion timestamp in milliseconds since Unix epoch.
    pub completed_at_ms: Option<i64>,
    /// Lifecycle status of the task entry.
    pub status: StepStatus,
}

/// Aggregate counts of child subagents linked to a parent agent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentCounts {
    /// Total child subagents (active + completed).
    pub total: usize,
    /// Child subagents in terminal state (`completed` or `stopped`).
    pub completed: usize,
}

/// Active or recent tool invocation associated with an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolActivity {
    /// Canonical tool identifier.
    pub tool_name: String,
    /// Sanitized short summary of the action.
    pub summary: String,
    /// Optional local file path targeted by the tool.
    pub target_path: Option<String>,
    /// Optional external URL targeted by the tool (must pass [`is_safe_http_url`] before rendering).
    pub target_url: Option<String>,
    /// Timestamp in milliseconds since Unix epoch when the tool call started.
    pub started_at_ms: i64,
}

/// Real token consumption metrics reported for an agent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    /// Input/prompt tokens consumed.
    pub input_tokens: u64,
    /// Output/completion tokens generated.
    pub output_tokens: u64,
    /// Cached input tokens reused.
    pub cached_tokens: u64,
    /// Total tokens reported or summed.
    pub total_tokens: u64,
}

impl TokenUsage {
    /// Adds two token usage snapshots using saturating arithmetic to prevent overflow.
    #[must_use]
    pub fn saturating_add(&self, other: &Self) -> Self {
        Self {
            input_tokens: self.input_tokens.saturating_add(other.input_tokens),
            output_tokens: self.output_tokens.saturating_add(other.output_tokens),
            cached_tokens: self.cached_tokens.saturating_add(other.cached_tokens),
            total_tokens: self.total_tokens.saturating_add(other.total_tokens),
        }
    }
}

/// Account-level quota bucket (e.g., `gemini-5h`, `gemini-weekly`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaBucket {
    /// Quota bucket identifier.
    pub name: String,
    /// Remaining percentage in `[0.0, 100.0]`, if reported.
    pub remaining_percent: Option<f64>,
    /// Optional reset timestamp in milliseconds since Unix epoch.
    pub reset_at_ms: Option<i64>,
    /// Timestamp in milliseconds since Unix epoch when this sample was recorded.
    pub updated_at_ms: i64,
}

/// OS process snapshot used for telemetry and anti-TOCTOU stop checks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    /// Operating system process identifier.
    pub pid: u32,
    /// Process start timestamp in seconds since Unix epoch.
    pub start_time_secs: u64,
    /// Canonical executable path on disk.
    pub executable_path: String,
    /// Optional CPU utilization percentage.
    pub cpu_percent: Option<f32>,
    /// Optional resident memory usage in bytes.
    pub memory_bytes: Option<u64>,
}

/// Normalized snapshot of an agent or subagent displayed in the control center.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentNode {
    /// Stable identifier scoped by source adapter.
    pub id: String,
    /// Optional parent agent identifier for hierarchy rendering.
    pub parent_id: Option<String>,
    /// Display name of the agent.
    pub name: String,
    /// Functional role of the agent.
    pub role: AgentRole,
    /// Adapter that owns this agent record.
    pub provider: ProviderKind,
    /// Current lifecycle status.
    pub status: AgentStatus,
    /// Current sanitized task description, if any.
    pub current_task: Option<String>,
    /// Current file being read or modified, if any.
    pub current_file: Option<String>,
    /// Current external URL visited, if any.
    pub current_url: Option<String>,
    /// Sanitized blocking reason or open question text, if any.
    pub blocked_reason: Option<String>,
    /// Reported checklist items (empty when the agent does not call `update_steps`).
    pub steps: Vec<StepItem>,
    /// Chronological list of tasks requested or performed by this agent.
    #[serde(default)]
    pub task_history: Vec<TaskRecord>,
    /// Real observed action count used as fallback progress metric.
    pub action_count: u64,
    /// Currently active tool invocation, if any.
    pub current_tool: Option<ToolActivity>,
    /// Token consumption attributed to this agent.
    pub token_usage: TokenUsage,
    /// Associated OS process metadata, if monitored.
    pub process: Option<ProcessIdentity>,
    /// Start timestamp in milliseconds since Unix epoch.
    pub started_at_ms: i64,
    /// Last update timestamp in milliseconds since Unix epoch.
    pub updated_at_ms: i64,
    /// Completion timestamp in milliseconds since Unix epoch, if terminal.
    pub completed_at_ms: Option<i64>,
}

/// Severity classification for verifier and policy alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    /// Non-blocking informational observation.
    Advisory,
    /// Actionable issue that warrants attention or a bounded correction cycle.
    Warning,
    /// Critical safety or policy breach requiring HITL confirmation.
    Critical,
}

/// Persisted alert raised by the deterministic verifier or future verifier pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    /// Unique alert identifier.
    pub id: String,
    /// Related agent identifier, if scoped to a specific agent.
    pub agent_id: Option<String>,
    /// Rule identifier that triggered this alert.
    pub rule_id: String,
    /// Severity tier of the alert.
    pub severity: AlertSeverity,
    /// Short sanitized title.
    pub title: String,
    /// Sanitized explanatory detail.
    pub detail: String,
    /// Creation timestamp in milliseconds since Unix epoch.
    pub created_at_ms: i64,
    /// Whether a human or approved workflow acknowledged this alert.
    pub acknowledged: bool,
    /// Acknowledgement timestamp in milliseconds since Unix epoch, if acknowledged.
    pub acknowledged_at_ms: Option<i64>,
    /// Whether the underlying issue was resolved automatically or cleared by the verifier.
    #[serde(default)]
    pub resolved: bool,
    /// Resolution timestamp in milliseconds since Unix epoch, if resolved.
    #[serde(default)]
    pub resolved_at_ms: Option<i64>,
    /// Short sanitized reason describing why the alert was resolved.
    #[serde(default)]
    pub resolution_reason: Option<String>,
}

/// Persisted canvas layout preferences for an individual agent card.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanvasNodeState {
    /// Agent identifier this layout entry applies to.
    pub agent_id: String,
    /// Horizontal position on the canvas.
    pub x: f64,
    /// Vertical position on the canvas.
    pub y: f64,
    /// Whether the card is pinned to remain visible past the 2-hour hygiene window.
    pub pinned: bool,
    /// Whether the card is manually hidden from the canvas.
    pub hidden: bool,
    /// Last layout update timestamp in milliseconds since Unix epoch.
    pub updated_at_ms: i64,
}

/// Append-only audit log record for control actions and policy decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Monotonically increasing sequence number.
    pub seq: u64,
    /// Event timestamp in milliseconds since Unix epoch.
    pub timestamp_ms: i64,
    /// Actor that requested the action (e.g., `human-ui`, `mcp`, `verifier`).
    pub actor: String,
    /// Action name executed or rejected.
    pub action: String,
    /// Target identifier (agent id, task id, or alert id).
    pub target: String,
    /// Sanitized justification or trigger reason.
    pub reason: String,
    /// Outcome description (e.g., `allowed`, `denied`, `completed`).
    pub outcome: String,
}

/// Payload variants carried by [`NormalizedEvent`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    /// Full or refreshed agent snapshot.
    AgentUpserted {
        /// Updated node state (boxed to keep enum variant size balanced).
        node: Box<AgentNode>,
    },
    /// Replacement checklist from `update_steps`.
    StepsUpdated {
        /// Ordered step items.
        steps: Vec<StepItem>,
    },
    /// Start of a tool invocation.
    ToolStarted {
        /// Sanitized tool metadata.
        activity: ToolActivity,
    },
    /// Updated token usage snapshot.
    TokenUsageUpdated {
        /// Cumulative token counts for the agent.
        usage: TokenUsage,
    },
    /// Refreshed account-level quota buckets.
    QuotaUpdated {
        /// Observed quota buckets.
        buckets: Vec<QuotaBucket>,
    },
    /// Alert emitted by a rule or adapter.
    AlertRaised {
        /// Sanitized alert payload.
        alert: Alert,
    },
    /// Automatic resolution of open alerts matching `(agent_id, rule_id)`.
    AlertResolved {
        /// Related agent identifier, if scoped to a specific agent.
        agent_id: Option<String>,
        /// Rule identifier whose open alerts were resolved.
        rule_id: String,
        /// Resolution timestamp in milliseconds since Unix epoch.
        resolved_at_ms: i64,
        /// Short sanitized reason describing why the issue is resolved.
        reason: String,
    },
    /// Lifecycle status transition.
    StatusChanged {
        /// New lifecycle status.
        status: AgentStatus,
        /// Optional sanitized explanation.
        reason: Option<String>,
    },
    /// Sanitized log line emitted by the agent source.
    LogLine {
        /// Redacted single-line log text.
        message: String,
    },
}

/// Ordered, normalized event flowing through the daemon event bus and SQLite store.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NormalizedEvent {
    /// Monotonically increasing sequence number assigned by the daemon.
    pub seq: u64,
    /// Timestamp in milliseconds since Unix epoch.
    pub timestamp_ms: i64,
    /// Source adapter kind that originated this event.
    pub provider: ProviderKind,
    /// Agent identifier associated with this event.
    pub agent_id: String,
    /// Event payload.
    pub kind: EventKind,
}

/// Returns `true` only for well-formed `http://` or `https://` URLs with a non-empty host
/// and no whitespace or control characters.
#[must_use]
pub fn is_safe_http_url(url: &str) -> bool {
    if url.is_empty() || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }

    let rest = if url
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
    {
        url.get(7..)
    } else if url
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        url.get(8..)
    } else {
        None
    };

    let Some(rest) = rest else {
        return false;
    };

    let Some(authority) = rest.split(['/', '?', '#']).next() else {
        return false;
    };

    if authority.is_empty() || authority.contains('\\') || authority.contains('@') {
        return false;
    }

    if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_bracket.split_once(']') else {
            return false;
        };
        if ipv6.is_empty() {
            return false;
        }
        return tail.is_empty()
            || tail
                .strip_prefix(':')
                .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()));
    }

    match authority.split_once(':') {
        Some((host, port)) => {
            !host.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
        }
        None => !authority.is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn sample_verifier_node() -> AgentNode {
        AgentNode {
            id: "verifier-1".to_owned(),
            parent_id: Some("coord-1".to_owned()),
            name: "Verifier Alpha".to_owned(),
            role: AgentRole::Verifier,
            provider: ProviderKind::AntigravityTranscript,
            status: AgentStatus::Active,
            current_task: Some("Audit core models".to_owned()),
            current_file: Some("crates/core/src/model.rs".to_owned()),
            current_url: Some("https://docs.rs/serde/latest/serde/".to_owned()),
            blocked_reason: None,
            steps: vec![
                StepItem {
                    title: "Check derives".to_owned(),
                    status: StepStatus::Done,
                },
                StepItem {
                    title: "Run tests".to_owned(),
                    status: StepStatus::InProgress,
                },
            ],
            task_history: Vec::new(),
            action_count: 12,
            current_tool: Some(ToolActivity {
                tool_name: "read_file".to_owned(),
                summary: "Inspecting model.rs".to_owned(),
                target_path: Some("crates/core/src/model.rs".to_owned()),
                target_url: None,
                started_at_ms: 1_766_700_000_000,
            }),
            token_usage: TokenUsage {
                input_tokens: 1_200,
                output_tokens: 450,
                cached_tokens: 300,
                total_tokens: 1_650,
            },
            process: Some(ProcessIdentity {
                pid: 4242,
                start_time_secs: 1_766_699_900,
                executable_path: "C:\\Program Files\\Agent\\agy.exe".to_owned(),
                cpu_percent: Some(1.5),
                memory_bytes: Some(128_000_000),
            }),
            started_at_ms: 1_766_699_950_000,
            updated_at_ms: 1_766_700_001_000,
            completed_at_ms: None,
        }
    }

    #[test]
    fn agent_node_verifier_round_trip_json() -> TestResult {
        let node = sample_verifier_node();
        let json = serde_json::to_string(&node)?;
        assert!(json.contains("\"role\":\"verifier\""));
        let decoded: AgentNode = serde_json::from_str(&json)?;
        assert_eq!(decoded, node);
        Ok(())
    }

    #[test]
    fn normalized_event_round_trip_json() -> TestResult {
        let event = NormalizedEvent {
            seq: 7,
            timestamp_ms: 1_766_700_005_000,
            provider: ProviderKind::External("opencode".to_owned()),
            agent_id: "verifier-1".to_owned(),
            kind: EventKind::AgentUpserted {
                node: Box::new(sample_verifier_node()),
            },
        };
        let json = serde_json::to_string(&event)?;
        assert!(json.contains("\"type\":\"agent_upserted\""));
        let decoded: NormalizedEvent = serde_json::from_str(&json)?;
        assert_eq!(decoded, event);
        Ok(())
    }

    #[test]
    fn alert_canvas_and_audit_round_trip_json() -> TestResult {
        let alert = Alert {
            id: "alert-1".to_owned(),
            agent_id: Some("worker-1".to_owned()),
            rule_id: "non_md_write".to_owned(),
            severity: AlertSeverity::Critical,
            title: "Unexpected file extension".to_owned(),
            detail: "Attempted write outside markdown allowlist".to_owned(),
            created_at_ms: 1_766_700_010_000,
            acknowledged: false,
            acknowledged_at_ms: None,
            resolved: false,
            resolved_at_ms: None,
            resolution_reason: None,
        };
        let decoded_alert: Alert = serde_json::from_str(&serde_json::to_string(&alert)?)?;
        assert_eq!(decoded_alert, alert);

        let canvas = CanvasNodeState {
            agent_id: "worker-1".to_owned(),
            x: 120.5,
            y: -48.25,
            pinned: true,
            hidden: false,
            updated_at_ms: 1_766_700_011_000,
        };
        let decoded_canvas: CanvasNodeState =
            serde_json::from_str(&serde_json::to_string(&canvas)?)?;
        assert_eq!(decoded_canvas, canvas);

        let audit = AuditEntry {
            seq: 1,
            timestamp_ms: 1_766_700_012_000,
            actor: "human-ui".to_owned(),
            action: "stop_agent".to_owned(),
            target: "worker-1".to_owned(),
            reason: "Manual HITL stop".to_owned(),
            outcome: "completed".to_owned(),
        };
        let decoded_audit: AuditEntry = serde_json::from_str(&serde_json::to_string(&audit)?)?;
        assert_eq!(decoded_audit, audit);
        Ok(())
    }

    #[test]
    fn token_usage_saturating_add_prevents_overflow() {
        let a = TokenUsage {
            input_tokens: u64::MAX - 5,
            output_tokens: 10,
            cached_tokens: 0,
            total_tokens: u64::MAX,
        };
        let b = TokenUsage {
            input_tokens: 20,
            output_tokens: 15,
            cached_tokens: 7,
            total_tokens: 42,
        };
        assert_eq!(
            a.saturating_add(&b),
            TokenUsage {
                input_tokens: u64::MAX,
                output_tokens: 25,
                cached_tokens: 7,
                total_tokens: u64::MAX,
            }
        );
    }

    #[test]
    fn is_safe_http_url_accepts_only_valid_http_schemes() {
        assert!(is_safe_http_url("http://127.0.0.1:4780/"));
        assert!(is_safe_http_url("https://example.com/docs?q=1#top"));
        assert!(is_safe_http_url("HTTPS://EXAMPLE.COM/path"));
        assert!(is_safe_http_url("http://[::1]:4780/health"));

        assert!(!is_safe_http_url(""));
        assert!(!is_safe_http_url("http://"));
        assert!(!is_safe_http_url("https://"));
        assert!(!is_safe_http_url("https:///path"));
        assert!(!is_safe_http_url("https://:443"));
        assert!(!is_safe_http_url("https://[::1]:abc"));
        assert!(!is_safe_http_url("https://user:pass@example.com"));
        assert!(!is_safe_http_url("https:\\\\evil.com"));
        assert!(!is_safe_http_url("javascript:alert(1)"));
        assert!(!is_safe_http_url(
            "data:text/html,<script>alert(1)</script>"
        ));
        assert!(!is_safe_http_url("file:///C:/Windows/System32"));
        assert!(!is_safe_http_url("ftp://example.com/file"));
        assert!(!is_safe_http_url("https://example.com\n"));
        assert!(!is_safe_http_url("https://exa mple.com"));
    }
}
