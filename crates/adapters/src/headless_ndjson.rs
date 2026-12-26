//! Adapter for headless `agy.exe --output-format stream-json` (`*.ndjson`) logs,
//! `running.lock` metadata, `BITACORA.md` summaries, and `agy usage --json` quota polling.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use acc_core::model::{
    AgentNode, AgentRole, AgentStatus, EventKind, NormalizedEvent, ProviderKind, QuotaBucket,
    StepItem, StepStatus, TaskRecord, TokenUsage, ToolActivity, is_safe_http_url,
};
use acc_core::policy::{Clock, HeadlessSourceConfig, SystemClock};
use acc_core::scrub::SecretScrubber;
use acc_core::verifier::LockSnapshot;
use notify_debouncer_mini::notify::RecursiveMode;
use notify_debouncer_mini::{DebounceEventResult, DebouncedEventBatch, new_debouncer};
use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::fs_safe::{
    FileCursor, ReadLineResult, canonicalize_allowed_root, file_mtime_ms, parse_rfc3339_to_ms,
    read_bounded_file, read_new_lines_bounded,
};
use crate::{AdapterError, AgentSourceAdapter, BoxFuture};

/// Maximum bytes read from `running.lock`.
const MAX_LOCK_FILE_BYTES: usize = 4 * 1024;
/// Maximum bytes read from `BITACORA.md`.
const MAX_BITACORA_BYTES: usize = 128 * 1024;
/// Maximum bytes accepted from `agy usage --json` stdout.
const MAX_USAGE_STDOUT_BYTES: usize = 64 * 1024;
/// Timeout for polling `agy usage --json`.
const USAGE_POLL_TIMEOUT: Duration = Duration::from_secs(15);
/// Bounded capacity for watcher-to-loop wake-up signals.
const WATCH_TRIGGER_CAPACITY: usize = 32;

/// Configuration for [`HeadlessNdjsonAdapter`].
#[derive(Debug, Clone)]
pub struct HeadlessAdapterConfig {
    /// Configured headless NDJSON sources from the immutable allowlist.
    pub sources: Vec<HeadlessSourceConfig>,
    /// Periodic fallback rescan interval (mitigates `ERROR_NOTIFY_ENUM_DIR`).
    pub rescan_interval: Duration,
    /// Debounce duration passed to `notify-debouncer-mini`.
    pub debounce_duration: Duration,
    /// Optional path to `agy.exe` used for periodic `agy usage --json` quota polling.
    pub agy_exe_path: Option<PathBuf>,
    /// Interval between `agy usage --json` invocations when `agy_exe_path` is set.
    pub usage_poll_interval: Duration,
}

impl HeadlessAdapterConfig {
    /// Builds a configuration with safe V1 polling and debounce defaults.
    #[must_use]
    pub fn new(sources: Vec<HeadlessSourceConfig>) -> Self {
        Self {
            sources,
            rescan_interval: Duration::from_secs(2),
            debounce_duration: Duration::from_millis(250),
            agy_exe_path: None,
            usage_poll_interval: Duration::from_secs(60),
        }
    }
}

/// Per-conversation parsing state tracked incrementally across streamed lines.
#[derive(Debug, Clone, Default)]
pub struct HeadlessConversationState {
    /// Stable agent identifier (`headless:<source_id>:<conversation_id>`).
    pub agent_id: String,
    /// Latest known lifecycle status.
    pub status: Option<AgentStatus>,
    /// Latest reported token usage snapshot.
    pub token_usage: TokenUsage,
    /// Whether an initial `AgentUpserted` event has already been emitted.
    pub announced: bool,
    /// Count of tool actions observed so far.
    pub action_count: u64,
    /// Active working directory reported by `init`.
    pub cwd: Option<String>,
}

/// Parses a single `agy.exe --output-format stream-json` NDJSON line into scrubbed
/// [`NormalizedEvent`] values.
pub fn parse_headless_ndjson_line(
    source: &HeadlessSourceConfig,
    line: &str,
    state: &mut HeadlessConversationState,
    scrubber: &SecretScrubber,
    now_ms: i64,
) -> Vec<NormalizedEvent> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(root) = serde_json::from_str::<Value>(trimmed) else {
        return Vec::new();
    };
    let Some(event_name) = root.get("event").and_then(Value::as_str) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    match event_name {
        "init" => handle_init(source, &root, state, scrubber, now_ms, &mut out),
        "step_update" => handle_step_update(source, &root, state, scrubber, now_ms, &mut out),
        "result" => handle_result(source, &root, state, scrubber, now_ms, &mut out),
        _ => {}
    }
    out
}

fn ensure_agent_id(
    source: &HeadlessSourceConfig,
    conv_id: &str,
    state: &mut HeadlessConversationState,
) {
    if state.agent_id.is_empty() {
        state.agent_id = format!("headless:{}:{}", source.id, conv_id);
    }
}

fn make_event(agent_id: &str, timestamp_ms: i64, kind: EventKind) -> NormalizedEvent {
    NormalizedEvent {
        seq: 0,
        timestamp_ms,
        provider: ProviderKind::HeadlessNdjson,
        agent_id: agent_id.to_owned(),
        kind,
    }
}

fn handle_init(
    source: &HeadlessSourceConfig,
    root: &Value,
    state: &mut HeadlessConversationState,
    scrubber: &SecretScrubber,
    now_ms: i64,
    out: &mut Vec<NormalizedEvent>,
) {
    let conv_id = root
        .get("conversation_id")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    ensure_agent_id(source, conv_id, state);
    state.status = Some(AgentStatus::Active);
    state.announced = true;
    state.cwd = root
        .get("init")
        .and_then(|init| init.get("cwd"))
        .and_then(Value::as_str)
        .map(|cwd| scrubber.scrub_text(cwd));

    let task_summary = state.cwd.clone().map(|cwd| format!("Session in {cwd}"));
    let task_history = task_summary
        .clone()
        .map(|summary| {
            vec![TaskRecord {
                summary,
                started_at_ms: now_ms,
                completed_at_ms: None,
                status: StepStatus::InProgress,
            }]
        })
        .unwrap_or_default();
    let node = AgentNode {
        id: state.agent_id.clone(),
        parent_id: None,
        name: scrubber.scrub_text(&source.label),
        role: AgentRole::Coordinator,
        provider: ProviderKind::HeadlessNdjson,
        status: AgentStatus::Active,
        current_task: task_summary,
        current_file: None,
        current_url: None,
        blocked_reason: None,
        steps: Vec::new(),
        task_history,
        action_count: state.action_count,
        current_tool: None,
        token_usage: state.token_usage,
        process: None,
        started_at_ms: now_ms,
        updated_at_ms: now_ms,
        completed_at_ms: None,
    };
    out.push(make_event(
        &state.agent_id,
        now_ms,
        EventKind::AgentUpserted {
            node: Box::new(node),
        },
    ));
}

fn handle_step_update(
    source: &HeadlessSourceConfig,
    root: &Value,
    state: &mut HeadlessConversationState,
    scrubber: &SecretScrubber,
    now_ms: i64,
    out: &mut Vec<NormalizedEvent>,
) {
    let Some(step) = root.get("step_update") else {
        return;
    };
    let conv_id = step
        .get("conversation_id")
        .and_then(Value::as_str)
        .or_else(|| root.get("conversation_id").and_then(Value::as_str))
        .unwrap_or("unknown");
    ensure_agent_id(source, conv_id, state);

    if !state.announced {
        handle_init(source, step, state, scrubber, now_ms, out);
    }

    let step_type = step.get("step_type").and_then(Value::as_str).unwrap_or("");
    let step_state = step.get("state").and_then(Value::as_str).unwrap_or("");

    if let Some(usage_val) = step.get("usage") {
        let usage = parse_usage_object(usage_val);
        if usage.total_tokens > 0 || usage.input_tokens > 0 || usage.output_tokens > 0 {
            state.token_usage = state.token_usage.saturating_add(&usage);
            out.push(make_event(
                &state.agent_id,
                now_ms,
                EventKind::TokenUsageUpdated {
                    usage: state.token_usage,
                },
            ));
        }
    }

    if step_type == "subagent"
        && let Some(subagents) = step
            .get("subagent_info")
            .and_then(|s| s.get("subagents"))
            .and_then(Value::as_array)
    {
        for sub in subagents {
            let Some(sub_conv_id) = sub.get("conversation_id").and_then(Value::as_str) else {
                continue;
            };
            let role_label = sub
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("Subagent");
            let type_name = sub
                .get("type_name")
                .and_then(Value::as_str)
                .unwrap_or("subagent");
            let child_node = AgentNode {
                id: format!("headless:{}:{}", source.id, sub_conv_id),
                parent_id: Some(state.agent_id.clone()),
                name: scrubber.scrub_text(role_label),
                role: infer_role(role_label, type_name),
                provider: ProviderKind::HeadlessNdjson,
                status: AgentStatus::Active,
                current_task: Some(scrubber.scrub_text(role_label)),
                current_file: None,
                current_url: None,
                blocked_reason: None,
                steps: Vec::new(),
                task_history: Vec::new(),
                action_count: 0,
                current_tool: None,
                token_usage: TokenUsage::default(),
                process: None,
                started_at_ms: now_ms,
                updated_at_ms: now_ms,
                completed_at_ms: None,
            };
            let child_agent_id = child_node.id.clone();
            out.push(make_event(
                &child_agent_id,
                now_ms,
                EventKind::AgentUpserted {
                    node: Box::new(child_node),
                },
            ));
        }
    }

    if step_type == "tool" {
        let tool_name = step
            .get("tool_name")
            .or_else(|| step.get("tool_info").and_then(|t| t.get("name")))
            .and_then(Value::as_str)
            .unwrap_or("tool");
        let params = step.get("tool_info").and_then(|t| t.get("parameters"));

        if tool_name == "update_steps"
            && let Some(steps_val) = params.and_then(|p| p.get("steps"))
        {
            let steps = parse_steps_array(steps_val, scrubber);
            if !steps.is_empty() {
                out.push(make_event(
                    &state.agent_id,
                    now_ms,
                    EventKind::StepsUpdated { steps },
                ));
            }
        } else if step_state == "ACTIVE" || (step_state == "DONE" && state.action_count == 0) {
            state.action_count = state.action_count.saturating_add(1);
            let target_path = params
                .and_then(|p| p.get("Path").or_else(|| p.get("path")))
                .and_then(Value::as_str)
                .map(|p| scrubber.scrub_text(p));
            let target_url = extract_safe_url(params, scrubber);
            let summary = build_tool_summary(tool_name, params, scrubber);
            out.push(make_event(
                &state.agent_id,
                now_ms,
                EventKind::ToolStarted {
                    activity: ToolActivity {
                        tool_name: scrubber.scrub_text(tool_name),
                        summary,
                        target_path,
                        target_url,
                        started_at_ms: now_ms,
                    },
                },
            ));
        }

        if let Some(output) = step
            .get("tool_info")
            .and_then(|t| t.get("output"))
            .and_then(Value::as_str)
        {
            if let Some(buckets) = try_extract_usage_buckets(output, now_ms) {
                out.push(make_event(
                    &state.agent_id,
                    now_ms,
                    EventKind::QuotaUpdated { buckets },
                ));
            }
            if looks_like_auth_error(output) {
                state.status = Some(AgentStatus::BlockedAuth);
                out.push(make_event(
                    &state.agent_id,
                    now_ms,
                    EventKind::StatusChanged {
                        status: AgentStatus::BlockedAuth,
                        reason: Some(scrubber.scrub_text(&truncate_chars(output, 240))),
                    },
                ));
            }
        }
    }
}

fn handle_result(
    source: &HeadlessSourceConfig,
    root: &Value,
    state: &mut HeadlessConversationState,
    scrubber: &SecretScrubber,
    now_ms: i64,
    out: &mut Vec<NormalizedEvent>,
) {
    let Some(res) = root.get("result") else {
        return;
    };
    let conv_id = res
        .get("conversation_id")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    ensure_agent_id(source, conv_id, state);

    if let Some(usage_val) = res.get("usage") {
        let usage = parse_usage_object(usage_val);
        if usage.total_tokens > 0 || usage.input_tokens > 0 || usage.output_tokens > 0 {
            state.token_usage = usage;
            out.push(make_event(
                &state.agent_id,
                now_ms,
                EventKind::TokenUsageUpdated { usage },
            ));
        }
    }

    let status_raw = res
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("UNKNOWN");
    let final_status = if status_raw.eq_ignore_ascii_case("SUCCESS") {
        AgentStatus::Completed
    } else {
        AgentStatus::Error
    };
    state.status = Some(final_status);

    let reason = if final_status == AgentStatus::Error {
        res.get("response")
            .and_then(Value::as_str)
            .map(|msg| scrubber.scrub_text(&truncate_chars(msg, 240)))
    } else {
        None
    };

    out.push(make_event(
        &state.agent_id,
        now_ms,
        EventKind::StatusChanged {
            status: final_status,
            reason,
        },
    ));

    if let Some(response) = res.get("response").and_then(Value::as_str)
        && !response.is_empty()
    {
        out.push(make_event(
            &state.agent_id,
            now_ms,
            EventKind::LogLine {
                message: scrubber.scrub_text(&truncate_chars(response, 320)),
            },
        ));
    }
}

/// Parses `agy usage --json` output into normalized [`QuotaBucket`] entries.
pub fn parse_agy_usage_json(raw: &str, now_ms: i64) -> Result<Vec<QuotaBucket>, AdapterError> {
    let parsed: Value = serde_json::from_str(raw.trim())
        .map_err(|err| AdapterError::Parse(format!("invalid agy usage JSON: {err}")))?;
    let Some(groups) = parsed
        .get("command")
        .and_then(|c| c.get("data"))
        .and_then(|d| d.get("groups"))
        .and_then(Value::as_array)
    else {
        return Err(AdapterError::Parse(
            "agy usage JSON missing command.data.groups".to_owned(),
        ));
    };

    let mut buckets = Vec::new();
    for group in groups {
        let Some(items) = group.get("buckets").and_then(Value::as_array) else {
            continue;
        };
        for item in items {
            let Some(id) = item.get("id").and_then(Value::as_str) else {
                continue;
            };
            let remaining_percent = item
                .get("remaining_fraction")
                .and_then(Value::as_f64)
                .map(|frac| (frac * 100.0).clamp(0.0, 100.0));
            let reset_at_ms = item
                .get("reset_time")
                .and_then(Value::as_str)
                .and_then(parse_rfc3339_to_ms);
            buckets.push(QuotaBucket {
                name: id.to_owned(),
                remaining_percent,
                reset_at_ms,
                updated_at_ms: now_ms,
            });
        }
    }
    Ok(buckets)
}

/// Reads `running.lock` inside `canonical_root` (bounded to 4 KiB) and builds a
/// [`LockSnapshot`] for [`acc_core::verifier::DeterministicVerifier`].
pub fn read_lock_snapshot(
    lock_path: &Path,
    canonical_root: &Path,
    agent_id: &str,
    now_ms: i64,
) -> Result<Option<LockSnapshot>, AdapterError> {
    if !lock_path.exists() {
        return Ok(None);
    }
    let _pid_raw = read_bounded_file(lock_path, canonical_root, MAX_LOCK_FILE_BYTES)?;
    let mtime = file_mtime_ms(lock_path, canonical_root).unwrap_or(now_ms);
    Ok(Some(LockSnapshot {
        agent_id: agent_id.to_owned(),
        acquired_at_ms: mtime,
        last_progress_ms: mtime,
    }))
}

/// Reads the latest non-empty summary line from `BITACORA.md` inside `canonical_root`,
/// scrubbed with MCP01 rules.
pub fn read_bitacora_latest_summary(
    bitacora_path: &Path,
    canonical_root: &Path,
    scrubber: &SecretScrubber,
) -> Result<Option<String>, AdapterError> {
    if !bitacora_path.exists() {
        return Ok(None);
    }
    let content = read_bounded_file(bitacora_path, canonical_root, MAX_BITACORA_BYTES)?;
    let latest = content
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with("---"));
    Ok(latest.map(|line| scrubber.scrub_text(&truncate_chars(line, 240))))
}

fn try_extract_usage_buckets(output: &str, now_ms: i64) -> Option<Vec<QuotaBucket>> {
    let start = output.find('{')?;
    let candidate = &output[start..];
    if !candidate.contains("\"buckets\"") {
        return None;
    }
    let buckets = parse_agy_usage_json(candidate, now_ms).ok()?;
    if buckets.is_empty() {
        None
    } else {
        Some(buckets)
    }
}

fn parse_usage_object(val: &Value) -> TokenUsage {
    TokenUsage {
        input_tokens: val.get("input_tokens").and_then(Value::as_u64).unwrap_or(0),
        output_tokens: val
            .get("output_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        cached_tokens: val
            .get("cache_read_tokens")
            .or_else(|| val.get("cached_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
        total_tokens: val.get("total_tokens").and_then(Value::as_u64).unwrap_or(0),
    }
}

fn parse_steps_array(val: &Value, scrubber: &SecretScrubber) -> Vec<StepItem> {
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            let title = item.get("title").and_then(Value::as_str)?;
            let status_raw = item.get("status").and_then(Value::as_str).unwrap_or("");
            let status = match status_raw {
                "in_progress" => StepStatus::InProgress,
                "done" => StepStatus::Done,
                "skipped" => StepStatus::Skipped,
                "failed" => StepStatus::Failed,
                _ => StepStatus::Pending,
            };
            Some(StepItem {
                title: scrubber.scrub_text(title),
                status,
            })
        })
        .collect()
}

fn infer_role(role_label: &str, type_name: &str) -> AgentRole {
    let lower = format!("{role_label} {type_name}").to_ascii_lowercase();
    if lower.contains("verif") || lower.contains("audit") {
        AgentRole::Verifier
    } else if lower.contains("scout") || lower.contains("research") {
        AgentRole::Scout
    } else if lower.contains("writ") || lower.contains("redact") {
        AgentRole::Writer
    } else if lower.contains("worker") {
        AgentRole::Worker
    } else {
        AgentRole::Subagent
    }
}

fn extract_safe_url(params: Option<&Value>, scrubber: &SecretScrubber) -> Option<String> {
    let params = params?;
    for key in ["url", "Url", "target_url", "query"] {
        if let Some(candidate) = params.get(key).and_then(Value::as_str)
            && is_safe_http_url(candidate)
        {
            return Some(scrubber.scrub_text(candidate));
        }
    }
    None
}

fn build_tool_summary(
    tool_name: &str,
    params: Option<&Value>,
    scrubber: &SecretScrubber,
) -> String {
    if let Some(summary) = params
        .and_then(|p| p.get("toolSummary").or_else(|| p.get("summary")))
        .and_then(Value::as_str)
    {
        return scrubber.scrub_text(&truncate_chars(summary, 160));
    }
    if let Some(path) = params
        .and_then(|p| p.get("Path").or_else(|| p.get("path")))
        .and_then(Value::as_str)
    {
        return scrubber.scrub_text(&truncate_chars(&format!("{tool_name} {path}"), 160));
    }
    if let Some(cmd) = params
        .and_then(|p| p.get("CommandLine"))
        .and_then(Value::as_str)
    {
        return scrubber.scrub_text(&truncate_chars(cmd, 160));
    }
    scrubber.scrub_text(tool_name)
}

fn looks_like_auth_error(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("401 unauthorized")
        || lower.contains("403 forbidden")
        || lower.contains("invalid api key")
        || lower.contains("authentication required")
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    text.chars().take(max_chars).collect()
}

#[derive(Default)]
struct ScanState {
    cursors: HashMap<PathBuf, FileCursor>,
    conversations: HashMap<PathBuf, HeadlessConversationState>,
}

/// Live adapter watching headless `*.ndjson` logs with `notify-debouncer-mini` plus periodic
/// offset-based fallback rescans (resilient against `ERROR_NOTIFY_ENUM_DIR`).
pub struct HeadlessNdjsonAdapter {
    config: HeadlessAdapterConfig,
    scrubber: Arc<SecretScrubber>,
    scan_state: Arc<Mutex<ScanState>>,
}

impl HeadlessNdjsonAdapter {
    /// Creates a new adapter instance with a compiled MCP01 [`SecretScrubber`].
    pub fn new(config: HeadlessAdapterConfig) -> Result<Self, AdapterError> {
        let scrubber = SecretScrubber::new()
            .map_err(|err| AdapterError::Config(format!("secret scrubber init failed: {err}")))?;
        Ok(Self {
            config,
            scrubber: Arc::new(scrubber),
            scan_state: Arc::new(Mutex::new(ScanState::default())),
        })
    }

    fn scan_once_blocking(&self, now_ms: i64) -> Vec<NormalizedEvent> {
        let mut events = Vec::new();
        let mut state = match self.scan_state.lock() {
            Ok(guard) => guard,
            Err(_) => {
                warn!("headless scan state mutex poisoned");
                return events;
            }
        };

        for source in &self.config.sources {
            let logs_dir = Path::new(&source.logs_dir);
            if !logs_dir.exists() {
                continue;
            }
            let canonical_root = match canonicalize_allowed_root(logs_dir) {
                Ok(root) => root,
                Err(err) => {
                    warn!(source = %source.id, error = %err, "skipping unsafe headless logs_dir");
                    continue;
                }
            };
            let entries = match fs::read_dir(&canonical_root) {
                Ok(read_dir) => read_dir,
                Err(err) => {
                    warn!(source = %source.id, error = %err, "failed to read headless logs_dir");
                    continue;
                }
            };

            let mut ndjson_files: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| {
                    path.extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("ndjson"))
                })
                .collect();
            ndjson_files.sort();

            for file_path in ndjson_files {
                let cursor = state.cursors.entry(file_path.clone()).or_default();
                let lines = match read_new_lines_bounded(
                    &file_path,
                    &canonical_root,
                    cursor,
                    source.max_line_bytes,
                ) {
                    Ok(lines) => lines,
                    Err(err) => {
                        debug!(file = %file_path.display(), error = %err, "skipping ndjson file");
                        continue;
                    }
                };
                if lines.is_empty() {
                    continue;
                }
                let conv_state = state.conversations.entry(file_path.clone()).or_default();
                for item in lines {
                    match item {
                        ReadLineResult::Line(line) => {
                            let parsed = parse_headless_ndjson_line(
                                source,
                                &line,
                                conv_state,
                                &self.scrubber,
                                now_ms,
                            );
                            events.extend(parsed);
                        }
                        ReadLineResult::OversizedDiscarded { bytes_skipped } => {
                            let agent_id = if conv_state.agent_id.is_empty() {
                                format!("headless:{}", source.id)
                            } else {
                                conv_state.agent_id.clone()
                            };
                            events.push(make_event(
                                &agent_id,
                                now_ms,
                                EventKind::LogLine {
                                    message: format!(
                                        "dropped oversized ndjson line ({bytes_skipped} bytes)"
                                    ),
                                },
                            ));
                        }
                    }
                }
            }
        }
        events
    }
}

/// Runs `agy usage --json` directly (no shell) with a hard stdout cap and timeout, returning
/// parsed global quota buckets.
pub async fn poll_agy_usage(agy_exe: &Path, now_ms: i64) -> Result<Vec<QuotaBucket>, AdapterError> {
    let mut cmd = Command::new(agy_exe);
    cmd.args(["usage", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|err| AdapterError::Process(format!("spawn agy usage failed: {err}")))?;
    let Some(stdout) = child.stdout.take() else {
        return Err(AdapterError::Process("missing stdout handle".to_owned()));
    };

    let read_fut = async {
        let mut buf = Vec::with_capacity(4096);
        let cap = u64::try_from(MAX_USAGE_STDOUT_BYTES).unwrap_or(u64::MAX);
        stdout
            .take(cap.saturating_add(1))
            .read_to_end(&mut buf)
            .await
            .map_err(|err| AdapterError::Process(format!("read agy usage stdout: {err}")))?;
        let status = child
            .wait()
            .await
            .map_err(|err| AdapterError::Process(format!("wait agy usage failed: {err}")))?;
        if !status.success() {
            return Err(AdapterError::Process(format!(
                "agy usage exited with status {status}"
            )));
        }
        if buf.len() > MAX_USAGE_STDOUT_BYTES {
            return Err(AdapterError::Process(
                "agy usage output exceeded byte cap".to_owned(),
            ));
        }
        let text = String::from_utf8_lossy(&buf);
        parse_agy_usage_json(&text, now_ms)
    };

    tokio::time::timeout(USAGE_POLL_TIMEOUT, read_fut)
        .await
        .map_err(|_| AdapterError::Process("agy usage timed out".to_owned()))?
}

impl AgentSourceAdapter for HeadlessNdjsonAdapter {
    fn name(&self) -> &'static str {
        "headless_ndjson"
    }

    fn provider(&self) -> ProviderKind {
        ProviderKind::HeadlessNdjson
    }

    fn run<'a>(
        &'a self,
        event_tx: mpsc::Sender<NormalizedEvent>,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<(), AdapterError>> {
        Box::pin(async move {
            let (trigger_tx, mut trigger_rx) = mpsc::channel::<()>(WATCH_TRIGGER_CAPACITY);
            let debouncer = {
                let tx = trigger_tx.clone();
                match new_debouncer(
                    self.config.debounce_duration,
                    move |res: DebounceEventResult| {
                        match res {
                            Ok(DebouncedEventBatch::Events(_))
                            | Ok(DebouncedEventBatch::Rescan)
                            | Ok(_)
                            | Err(_) => {
                                // Never block the notify OS thread when the queue is full.
                                let _ = tx.try_send(());
                            }
                        }
                    },
                ) {
                    Ok(mut deb) => {
                        for src in &self.config.sources {
                            let dir = Path::new(&src.logs_dir);
                            if dir.is_dir()
                                && let Ok(root) = canonicalize_allowed_root(dir)
                                && let Err(err) =
                                    deb.watcher().watch(&root, RecursiveMode::Recursive)
                            {
                                warn!(source = %src.id, error = %err, "watch registration failed; relying on periodic rescan");
                            }
                        }
                        Some(deb)
                    }
                    Err(err) => {
                        warn!(error = %err, "failed to create notify debouncer; using periodic rescan only");
                        None
                    }
                }
            };

            let clock = SystemClock;
            let mut rescan_tick =
                tokio::time::interval(self.config.rescan_interval.max(Duration::from_millis(100)));
            let mut usage_tick =
                tokio::time::interval(self.config.usage_poll_interval.max(Duration::from_secs(5)));

            // Initial scan immediately on startup.
            let initial_adapter = HeadlessNdjsonAdapter {
                config: self.config.clone(),
                scrubber: Arc::clone(&self.scrubber),
                scan_state: Arc::clone(&self.scan_state),
            };
            let initial_events = tokio::task::spawn_blocking(move || {
                initial_adapter.scan_once_blocking(clock.now_ms())
            })
            .await
            .unwrap_or_default();
            for event in initial_events {
                if event_tx.send(event).await.is_err() {
                    return Err(AdapterError::ChannelClosed);
                }
            }

            loop {
                tokio::select! {
                    () = cancel.cancelled() => {
                        drop(debouncer);
                        return Ok(());
                    }
                    maybe_trig = trigger_rx.recv() => {
                        if maybe_trig.is_none() {
                            return Ok(());
                        }
                    }
                    _ = rescan_tick.tick() => {}
                    _ = usage_tick.tick(), if self.config.agy_exe_path.is_some() => {
                        if let Some(agy_exe) = &self.config.agy_exe_path {
                            let now_ms = SystemClock.now_ms();
                            match poll_agy_usage(agy_exe, now_ms).await {
                                Ok(buckets) => {
                                    let event = make_event(
                                        "global:quota",
                                        now_ms,
                                        EventKind::QuotaUpdated { buckets },
                                    );
                                    if event_tx.send(event).await.is_err() {
                                        return Err(AdapterError::ChannelClosed);
                                    }
                                }
                                Err(err) => {
                                    debug!(error = %err, "agy usage poll skipped");
                                }
                            }
                        }
                        continue;
                    }
                }

                let runner = HeadlessNdjsonAdapter {
                    config: self.config.clone(),
                    scrubber: Arc::clone(&self.scrubber),
                    scan_state: Arc::clone(&self.scan_state),
                };
                let events = tokio::task::spawn_blocking(move || {
                    runner.scan_once_blocking(SystemClock.now_ms())
                })
                .await
                .unwrap_or_default();
                for event in events {
                    if event_tx.send(event).await.is_err() {
                        return Err(AdapterError::ChannelClosed);
                    }
                }
            }
        })
    }
}
