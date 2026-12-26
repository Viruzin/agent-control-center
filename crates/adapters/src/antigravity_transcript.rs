//! Adapter for Antigravity conversation logs (`<brain>/<uuid>/.system_generated/logs/transcript.jsonl`)
//! plus optional loopback-only enrichment via local `ConversationService` Connect HTTP+JSON RPC.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use acc_core::model::{
    AgentNode, AgentRole, AgentStatus, EventKind, NormalizedEvent, ProviderKind, StepItem,
    StepStatus, TaskRecord, TokenUsage, ToolActivity, is_safe_http_url,
};
use acc_core::policy::{Clock, SystemClock};
use acc_core::scrub::SecretScrubber;
use notify_debouncer_mini::notify::RecursiveMode;
use notify_debouncer_mini::{DebounceEventResult, DebouncedEventBatch, new_debouncer};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::fs_safe::{
    DEFAULT_MAX_LINE_BYTES, FileCursor, ReadLineResult, canonicalize_allowed_root,
    parse_rfc3339_to_ms, read_new_lines_bounded,
};
use crate::{AdapterError, AgentSourceAdapter, BoxFuture};

/// Hard cap on HTTP response bytes read from local `ConversationService` (1 MiB).
const MAX_RPC_RESPONSE_BYTES: usize = 1024 * 1024;
/// Bounded wake-up channel capacity for `notify-debouncer-mini`.
const WATCH_TRIGGER_CAPACITY: usize = 32;

/// Configuration for [`ConversationServiceClient`].
#[derive(Clone)]
pub struct ConversationServiceConfig {
    /// Loopback `host:port` (strictly `127.0.0.1:<port>`, `[::1]:<port>`, or `localhost:<port>`).
    pub ls_address: String,
    /// CSRF token forwarded via `x-antigravity-csrf-token`.
    pub csrf_token: String,
    /// Per-request timeout.
    pub timeout: Duration,
}

impl std::fmt::Debug for ConversationServiceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConversationServiceConfig")
            .field("ls_address", &self.ls_address)
            .field("csrf_token", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Summary metadata returned by local `ConversationService`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationSummary {
    /// Unique conversation UUID.
    pub id: String,
    /// Optional user-assigned title or auto-generated summary.
    pub title: Option<String>,
    /// Parent conversation UUID, if this is a child conversation.
    pub parent_conversation_id: Option<String>,
    /// Reported run state (`RUN_STATE_IDLE`, `RUN_STATE_RUNNING`, `RUN_STATE_CANCELLING`).
    pub run_state: Option<String>,
    /// Last update timestamp in Unix epoch milliseconds, if present.
    pub updated_at_ms: Option<i64>,
}

/// Minimal loopback-only Connect HTTP+JSON client for Antigravity `ConversationService`
/// (zero `reqwest`, strict anti-SSRF validation).
#[derive(Clone)]
pub struct ConversationServiceClient {
    host_header: String,
    connect_addr: String,
    csrf_token: String,
    timeout: Duration,
}

impl std::fmt::Debug for ConversationServiceClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConversationServiceClient")
            .field("host_header", &self.host_header)
            .field("connect_addr", &self.connect_addr)
            .field("csrf_token", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl ConversationServiceClient {
    /// Validates that `config.ls_address` points strictly to loopback before building a client.
    pub fn new(config: ConversationServiceConfig) -> Result<Self, AdapterError> {
        let (connect_addr, host_header) = validate_loopback_address(&config.ls_address)?;
        if config.csrf_token.contains('\r') || config.csrf_token.contains('\n') {
            return Err(AdapterError::SecurityViolation(
                "CSRF token contains forbidden control characters".to_owned(),
            ));
        }
        Ok(Self {
            host_header,
            connect_addr,
            csrf_token: config.csrf_token,
            timeout: config.timeout.max(Duration::from_millis(100)),
        })
    }

    /// Calls `product.v1.ConversationService/ListConversations`.
    pub async fn list_conversations(
        &self,
        page_size: usize,
    ) -> Result<Vec<ConversationSummary>, AdapterError> {
        let body = json!({
            "pageSize": page_size.clamp(1, 100),
            "includeArchived": false
        });
        let value = self.post_json("ListConversations", &body).await?;
        let items = value
            .get("conversations")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(items
            .iter()
            .filter_map(parse_conversation_summary)
            .collect())
    }

    /// Calls `product.v1.ConversationService/GetConversation`.
    pub async fn get_conversation(
        &self,
        conversation_id: &str,
    ) -> Result<Option<ConversationSummary>, AdapterError> {
        let body = json!({ "conversationId": conversation_id });
        let value = self.post_json("GetConversation", &body).await?;
        Ok(value
            .get("conversation")
            .and_then(parse_conversation_summary))
    }

    async fn post_json(&self, method: &str, body: &Value) -> Result<Value, AdapterError> {
        let payload = serde_json::to_string(body)
            .map_err(|err| AdapterError::Http(format!("serialize request body: {err}")))?;
        let request = format!(
            "POST /product.v1.ConversationService/{method} HTTP/1.1\r\n\
             Host: {}\r\n\
             Content-Type: application/json\r\n\
             Connect-Protocol-Version: 1\r\n\
             x-antigravity-csrf-token: {}\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n\
             {payload}",
            self.host_header,
            self.csrf_token,
            payload.len()
        );

        let rpc_fut = async {
            let mut stream = TcpStream::connect(&self.connect_addr)
                .await
                .map_err(|err| {
                    AdapterError::Http(format!("connect {}: {err}", self.connect_addr))
                })?;
            stream
                .write_all(request.as_bytes())
                .await
                .map_err(|err| AdapterError::Http(format!("write request: {err}")))?;

            let mut raw = Vec::with_capacity(4096);
            let cap = u64::try_from(MAX_RPC_RESPONSE_BYTES).unwrap_or(u64::MAX);
            stream
                .take(cap.saturating_add(1))
                .read_to_end(&mut raw)
                .await
                .map_err(|err| AdapterError::Http(format!("read response: {err}")))?;
            if raw.len() > MAX_RPC_RESPONSE_BYTES {
                return Err(AdapterError::Http(
                    "ConversationService response exceeded 1 MiB cap".to_owned(),
                ));
            }

            let body_bytes = parse_http_response_body(&raw)?;
            serde_json::from_slice::<Value>(&body_bytes)
                .map_err(|err| AdapterError::Parse(format!("invalid RPC JSON: {err}")))
        };

        tokio::time::timeout(self.timeout, rpc_fut)
            .await
            .map_err(|_| AdapterError::Http("ConversationService request timed out".to_owned()))?
    }
}

fn validate_loopback_address(addr: &str) -> Result<(String, String), AdapterError> {
    let trimmed = addr.trim();
    if trimmed.is_empty() || trimmed.contains(['/', '?', '#', '@', '\\', '\r', '\n']) {
        return Err(AdapterError::SecurityViolation(format!(
            "invalid loopback ls_address: '{trimmed}'"
        )));
    }

    if let Some(rest) = trimmed.strip_prefix("[::1]:") {
        let port = parse_valid_port(rest)?;
        return Ok((format!("[::1]:{port}"), format!("[::1]:{port}")));
    }
    if let Some(rest) = trimmed.strip_prefix("127.0.0.1:") {
        let port = parse_valid_port(rest)?;
        return Ok((format!("127.0.0.1:{port}"), format!("127.0.0.1:{port}")));
    }
    if let Some(rest) = trimmed.strip_prefix("localhost:") {
        let port = parse_valid_port(rest)?;
        return Ok((format!("127.0.0.1:{port}"), format!("localhost:{port}")));
    }

    Err(AdapterError::SecurityViolation(format!(
        "non-loopback ls_address rejected (SSRF protection): '{trimmed}'"
    )))
}

fn parse_valid_port(raw: &str) -> Result<u16, AdapterError> {
    let port: u16 = raw
        .parse()
        .map_err(|_| AdapterError::SecurityViolation(format!("invalid port '{raw}'")))?;
    if port == 0 {
        return Err(AdapterError::SecurityViolation(
            "port 0 is invalid".to_owned(),
        ));
    }
    Ok(port)
}

fn parse_http_response_body(raw: &[u8]) -> Result<Vec<u8>, AdapterError> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            AdapterError::Http("malformed HTTP response (missing header end)".to_owned())
        })?;
    let header_text = String::from_utf8_lossy(&raw[..sep]);
    let body = &raw[sep.saturating_add(4)..];

    let mut lines = header_text.lines();
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| AdapterError::Http(format!("invalid HTTP status line: {status_line}")))?;
    if !(200..300).contains(&status_code) {
        return Err(AdapterError::Http(format!(
            "ConversationService returned HTTP {status_code}"
        )));
    }

    let is_chunked = lines.any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    if is_chunked {
        decode_chunked_body(body)
    } else {
        Ok(body.to_vec())
    }
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, AdapterError> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err(AdapterError::Http("truncated chunked header".to_owned()));
        };
        let size_line = std::str::from_utf8(&input[..pos])
            .map_err(|_| AdapterError::Http("non-UTF8 chunk size".to_owned()))?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16)
            .map_err(|_| AdapterError::Http(format!("invalid chunk size '{hex}'")))?;
        input = &input[pos.saturating_add(2)..];
        if size == 0 {
            break;
        }
        if input.len() < size.saturating_add(2) {
            return Err(AdapterError::Http("truncated chunk payload".to_owned()));
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size.saturating_add(2)..];
    }
    Ok(out)
}

fn parse_conversation_summary(val: &Value) -> Option<ConversationSummary> {
    let id = val.get("id")?.as_str()?.to_owned();
    let title = val
        .get("annotations")
        .and_then(|a| a.get("title"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            val.get("state")
                .and_then(|s| s.get("summary"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .map(ToOwned::to_owned);
    let parent_conversation_id = val
        .get("metadata")
        .and_then(|m| m.get("parentConversationId"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let run_state = val
        .get("state")
        .and_then(|s| s.get("runState"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let updated_at_ms = val
        .get("state")
        .and_then(|s| s.get("updateTime"))
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_to_ms);
    Some(ConversationSummary {
        id,
        title,
        parent_conversation_id,
        run_state,
        updated_at_ms,
    })
}

/// Configuration for [`AntigravityTranscriptAdapter`].
#[derive(Debug, Clone)]
pub struct TranscriptAdapterConfig {
    /// Root path to `<appDataDir>\brain`.
    pub brain_dir: PathBuf,
    /// Hard byte cap per JSONL line.
    pub max_line_bytes: usize,
    /// Periodic fallback rescan interval.
    pub rescan_interval: Duration,
    /// Debounce duration passed to `notify-debouncer-mini`.
    pub debounce_duration: Duration,
    /// Age threshold on initial backfill above which inactive transcripts compact to `Completed`.
    pub historical_completed_after: Duration,
    /// Inactivity threshold closing live `Idle` conversations to `Completed`.
    pub idle_completed_after: Duration,
    /// Optional local `ConversationService` endpoint configuration.
    pub conversation_service: Option<ConversationServiceConfig>,
}

impl TranscriptAdapterConfig {
    /// Builds a configuration with safe V1 defaults targeting `brain_dir`.
    #[must_use]
    pub fn new(brain_dir: impl Into<PathBuf>) -> Self {
        Self {
            brain_dir: brain_dir.into(),
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            rescan_interval: Duration::from_secs(2),
            debounce_duration: Duration::from_millis(300),
            historical_completed_after: Duration::from_secs(15 * 60),
            idle_completed_after: Duration::from_secs(30 * 60),
            conversation_service: None,
        }
    }
}

/// Per-conversation incremental parsing state for `transcript.jsonl`.
#[derive(Debug, Clone)]
pub struct TranscriptConversationState {
    /// Whether an initial `AgentUpserted` event has been emitted.
    pub announced: bool,
    /// Cumulative observed token usage.
    pub token_usage: TokenUsage,
    /// Total observed tool invocations.
    pub action_count: u64,
    /// Role pending creation when the next `invoke_subagent` result reports a `conversationId`.
    pub pending_subagent_role: Option<String>,
    /// Last tracked lifecycle status.
    pub last_status: AgentStatus,
    /// Earliest observed timestamp in Unix epoch milliseconds.
    pub started_at_ms: i64,
    /// Most recent observed timestamp in Unix epoch milliseconds.
    pub last_activity_ms: i64,
    /// First clean user request summary used as `current_task`.
    pub current_task: Option<String>,
    /// Most recent tool target path.
    pub current_file: Option<String>,
    /// Most recent safe tool target URL.
    pub current_url: Option<String>,
    /// Most recent tool activity.
    pub current_tool: Option<ToolActivity>,
    /// Latest blocking reason (if `OpenQuestion` / `BlockedAuth`).
    pub blocked_reason: Option<String>,
    /// Latest reported checklist steps.
    pub steps: Vec<StepItem>,
    /// Chronological history of substantive tasks requested/performed.
    pub task_history: Vec<TaskRecord>,
    /// Timestamp when the conversation transitioned to `Completed`/`Stopped`.
    pub completed_at_ms: Option<i64>,
    /// Guards against re-emitting `Completed` on every periodic rescan.
    pub completed_emitted: bool,
    /// Optional parent agent ID discovered from `invoke_subagent` output.
    pub parent_id: Option<String>,
    /// Inferred agent role.
    pub role: AgentRole,
    /// Optional descriptive name (e.g., subagent role label).
    pub name: Option<String>,
    /// Deadline (Unix epoch ms) of an active one-shot `schedule` timer, if any.
    pub pending_timer_until_ms: Option<i64>,
    /// Background task IDs associated with pending `schedule` timers.
    pub pending_timer_task_ids: HashSet<String>,
}

impl Default for TranscriptConversationState {
    fn default() -> Self {
        Self {
            announced: false,
            token_usage: TokenUsage::default(),
            action_count: 0,
            pending_subagent_role: None,
            last_status: AgentStatus::Active,
            started_at_ms: 0,
            last_activity_ms: 0,
            current_task: None,
            current_file: None,
            current_url: None,
            current_tool: None,
            blocked_reason: None,
            steps: Vec::new(),
            task_history: Vec::new(),
            completed_at_ms: None,
            completed_emitted: false,
            parent_id: None,
            role: AgentRole::Coordinator,
            name: None,
            pending_timer_until_ms: None,
            pending_timer_task_ids: HashSet::new(),
        }
    }
}

impl TranscriptConversationState {
    fn to_node(&self, conversation_id: &str, fallback_ts_ms: i64) -> AgentNode {
        let updated_at_ms = if self.last_activity_ms > 0 {
            self.last_activity_ms
        } else {
            fallback_ts_ms
        };
        let started_at_ms = if self.started_at_ms > 0 {
            self.started_at_ms
        } else {
            updated_at_ms
        };
        AgentNode {
            id: format!("ag:{conversation_id}"),
            parent_id: self.parent_id.clone(),
            name: self
                .name
                .clone()
                .unwrap_or_else(|| format!("Antigravity {}", short_id(conversation_id))),
            role: self.role,
            provider: ProviderKind::AntigravityTranscript,
            status: self.last_status,
            current_task: self.current_task.clone(),
            current_file: self.current_file.clone(),
            current_url: self.current_url.clone(),
            blocked_reason: self.blocked_reason.clone(),
            steps: self.steps.clone(),
            task_history: self.task_history.clone(),
            action_count: self.action_count,
            current_tool: self.current_tool.clone(),
            token_usage: self.token_usage,
            process: None,
            started_at_ms,
            updated_at_ms,
            completed_at_ms: self.completed_at_ms,
        }
    }
}

/// Decodes a `tool_calls[].args` field that may be either a direct JSON value or a
/// double-encoded JSON string (e.g., `"\"C:\\\\path\""` or `"[{...}]"`).
#[must_use]
pub fn decode_arg_value(val: &Value) -> Value {
    if let Some(raw) = val.as_str()
        && let Ok(parsed) = serde_json::from_str::<Value>(raw)
    {
        return parsed;
    }
    val.clone()
}

/// Parses a single `transcript.jsonl` line into scrubbed [`NormalizedEvent`] values.
pub fn parse_transcript_line(
    conversation_id: &str,
    line: &str,
    state: &mut TranscriptConversationState,
    scrubber: &SecretScrubber,
    now_ms: i64,
) -> Vec<NormalizedEvent> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(entry) = serde_json::from_str::<Value>(trimmed) else {
        return Vec::new();
    };
    let agent_id = format!("ag:{conversation_id}");
    let entry_type = entry.get("type").and_then(Value::as_str).unwrap_or("");
    let entry_status = entry.get("status").and_then(Value::as_str).unwrap_or("");
    let ts_ms = entry
        .get("created_at")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_to_ms)
        .unwrap_or(now_ms);
    if state.started_at_ms == 0 || ts_ms < state.started_at_ms {
        state.started_at_ms = ts_ms;
    }
    state.last_activity_ms = state.last_activity_ms.max(ts_ms);
    let mut out = Vec::new();

    if !state.announced {
        state.announced = true;
        let node = state.to_node(conversation_id, ts_ms);
        out.push(make_event(
            &agent_id,
            ts_ms,
            EventKind::AgentUpserted {
                node: Box::new(node),
            },
        ));
    }

    let input_tokens = entry
        .get("input_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output_tokens = entry
        .get("output_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cached_tokens = entry
        .get("cache_read_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if input_tokens > 0 || output_tokens > 0 || cached_tokens > 0 {
        let delta = TokenUsage {
            input_tokens,
            output_tokens,
            cached_tokens,
            total_tokens: input_tokens.saturating_add(output_tokens),
        };
        state.token_usage = state.token_usage.saturating_add(&delta);
        out.push(make_event(
            &agent_id,
            ts_ms,
            EventKind::TokenUsageUpdated {
                usage: state.token_usage,
            },
        ));
    }

    if entry_type == "USER_INPUT" {
        let mut task_updated = false;
        if let Some(content) = entry.get("content").and_then(Value::as_str)
            && let Some(summary) = extract_task_summary(content, scrubber)
        {
            let should_replace = state.current_task.is_none() || summary.chars().count() >= 16;
            if should_replace && state.current_task.as_deref() != Some(summary.as_str()) {
                state.current_task = Some(summary.clone());
                record_task(&mut state.task_history, summary.clone(), ts_ms);
                task_updated = true;
            }
            out.push(make_event(
                &agent_id,
                ts_ms,
                EventKind::LogLine { message: summary },
            ));
        }
        if state.last_status != AgentStatus::Active {
            state.last_status = AgentStatus::Active;
            state.blocked_reason = None;
            state.completed_at_ms = None;
            state.completed_emitted = false;
            out.push(make_event(
                &agent_id,
                ts_ms,
                EventKind::StatusChanged {
                    status: AgentStatus::Active,
                    reason: None,
                },
            ));
        }
        if task_updated {
            out.push(make_event(
                &agent_id,
                ts_ms,
                EventKind::AgentUpserted {
                    node: Box::new(state.to_node(conversation_id, ts_ms)),
                },
            ));
        }
        return out;
    }

    if entry_type == "SYSTEM_MESSAGE" {
        if let Some(content) = entry.get("content").and_then(Value::as_str) {
            if !state.pending_timer_task_ids.is_empty() {
                state.pending_timer_task_ids.retain(|task_id| {
                    let is_sender = content.contains(&format!("sender={task_id}"));
                    let is_canceled = content.contains(task_id) && content.contains("was canceled");
                    !(is_sender || is_canceled)
                });
                if state.pending_timer_task_ids.is_empty() {
                    state.pending_timer_until_ms = None;
                }
            }
            if state.parent_id.is_some()
                && content.contains("[Message]")
                && state.last_status != AgentStatus::Active
            {
                state.last_status = AgentStatus::Active;
                state.blocked_reason = None;
                state.completed_at_ms = None;
                state.completed_emitted = false;
                out.push(make_event(
                    &agent_id,
                    ts_ms,
                    EventKind::StatusChanged {
                        status: AgentStatus::Active,
                        reason: None,
                    },
                ));
            }
        }
        return out;
    }

    let mut has_ask_question = false;
    let mut ask_question_reason: Option<String> = None;
    let mut has_other_tools = false;

    if let Some(tool_calls) = entry.get("tool_calls").and_then(Value::as_array) {
        for call in tool_calls {
            let Some(tool_name) = call.get("name").and_then(Value::as_str) else {
                continue;
            };
            let args = call.get("args");

            match tool_name {
                "update_steps" => {
                    has_other_tools = true;
                    if let Some(raw_steps) = args.and_then(|a| a.get("steps")) {
                        let decoded = decode_arg_value(raw_steps);
                        let steps = parse_steps(&decoded, scrubber);
                        if !steps.is_empty() {
                            state.steps = steps.clone();
                            out.push(make_event(
                                &agent_id,
                                ts_ms,
                                EventKind::StepsUpdated { steps },
                            ));
                        }
                    }
                }
                "ask_question" => {
                    has_ask_question = true;
                    let question = args
                        .and_then(|a| a.get("questions"))
                        .map(decode_arg_value)
                        .and_then(|q| {
                            q.as_array()
                                .and_then(|arr| arr.first())
                                .and_then(|item| item.get("question"))
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned)
                        })
                        .unwrap_or_else(|| "Open question awaiting user response".to_owned());
                    ask_question_reason = Some(scrubber.scrub_text(&question));
                }
                "invoke_subagent" => {
                    has_other_tools = true;
                    let role = args
                        .and_then(|a| a.get("Role"))
                        .map(decode_arg_value)
                        .and_then(|v| v.as_str().map(ToOwned::to_owned))
                        .unwrap_or_else(|| "Subagent".to_owned());
                    state.pending_subagent_role = Some(role);
                    state.action_count = state.action_count.saturating_add(1);
                }
                "schedule" => {
                    has_other_tools = true;
                    state.action_count = state.action_count.saturating_add(1);
                    let duration_secs = args
                        .and_then(|a| a.get("DurationSeconds"))
                        .map(decode_arg_value)
                        .and_then(|v| {
                            v.as_i64()
                                .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
                                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
                        });
                    let summary = if let Some(secs) = duration_secs.filter(|s| *s > 0) {
                        let clamped = secs.min(3600);
                        state.pending_timer_until_ms =
                            Some(ts_ms.saturating_add(clamped.saturating_mul(1000)));
                        format!("Esperando temporizador ({clamped}s)")
                    } else {
                        "schedule".to_owned()
                    };
                    let activity = ToolActivity {
                        tool_name: "schedule".to_owned(),
                        summary,
                        target_path: None,
                        target_url: None,
                        started_at_ms: ts_ms,
                    };
                    state.current_tool = Some(activity.clone());
                    out.push(make_event(
                        &agent_id,
                        ts_ms,
                        EventKind::ToolStarted { activity },
                    ));
                }
                _ => {
                    has_other_tools = true;
                    state.action_count = state.action_count.saturating_add(1);
                    let target_path = args
                        .and_then(|a| a.get("Path").or_else(|| a.get("path")))
                        .map(decode_arg_value)
                        .and_then(|v| v.as_str().map(|s| scrubber.scrub_text(s)));
                    let target_url = args
                        .and_then(|a| a.get("url").or_else(|| a.get("Url")))
                        .map(decode_arg_value)
                        .and_then(|v| v.as_str().map(ToOwned::to_owned))
                        .filter(|url| is_safe_http_url(url))
                        .map(|url| scrubber.scrub_text(&url));
                    if let Some(p) = &target_path {
                        state.current_file = Some(p.clone());
                    }
                    if let Some(u) = &target_url {
                        state.current_url = Some(u.clone());
                    }
                    let summary = target_path
                        .as_deref()
                        .map(|p| format!("{tool_name} {p}"))
                        .unwrap_or_else(|| tool_name.to_owned());
                    let activity = ToolActivity {
                        tool_name: scrubber.scrub_text(tool_name),
                        summary: scrubber.scrub_text(&truncate_chars(&summary, 180)),
                        target_path,
                        target_url,
                        started_at_ms: ts_ms,
                    };
                    state.current_tool = Some(activity.clone());
                    out.push(make_event(
                        &agent_id,
                        ts_ms,
                        EventKind::ToolStarted { activity },
                    ));
                }
            }
        }
    }

    if entry_type == "PLANNER_RESPONSE" {
        if has_ask_question {
            state.last_status = AgentStatus::OpenQuestion;
            state.blocked_reason = ask_question_reason.clone();
            state.completed_at_ms = None;
            state.completed_emitted = false;
            out.push(make_event(
                &agent_id,
                ts_ms,
                EventKind::StatusChanged {
                    status: AgentStatus::OpenQuestion,
                    reason: ask_question_reason,
                },
            ));
        } else if has_other_tools {
            if state.last_status != AgentStatus::Active {
                state.last_status = AgentStatus::Active;
                state.blocked_reason = None;
                state.completed_at_ms = None;
                state.completed_emitted = false;
                out.push(make_event(
                    &agent_id,
                    ts_ms,
                    EventKind::StatusChanged {
                        status: AgentStatus::Active,
                        reason: None,
                    },
                ));
            }
        } else if entry_status.eq_ignore_ascii_case("DONE") {
            let timer_pending = state
                .pending_timer_until_ms
                .is_some_and(|until| ts_ms < until.saturating_add(15_000))
                || !state.pending_timer_task_ids.is_empty();
            if timer_pending {
                if state.last_status != AgentStatus::Active {
                    state.last_status = AgentStatus::Active;
                    state.blocked_reason = None;
                    state.completed_at_ms = None;
                    state.completed_emitted = false;
                    out.push(make_event(
                        &agent_id,
                        ts_ms,
                        EventKind::StatusChanged {
                            status: AgentStatus::Active,
                            reason: None,
                        },
                    ));
                }
            } else if state.parent_id.is_some() {
                if !matches!(
                    state.last_status,
                    AgentStatus::Completed | AgentStatus::Stopped
                ) {
                    state.last_status = AgentStatus::Completed;
                    state.completed_at_ms = Some(ts_ms);
                    state.completed_emitted = true;
                    state.blocked_reason = None;
                    complete_open_tasks(&mut state.task_history, ts_ms);
                    out.push(make_event(
                        &agent_id,
                        ts_ms,
                        EventKind::StatusChanged {
                            status: AgentStatus::Completed,
                            reason: None,
                        },
                    ));
                }
            } else if !matches!(
                state.last_status,
                AgentStatus::Idle | AgentStatus::Completed | AgentStatus::Stopped
            ) {
                state.last_status = AgentStatus::Idle;
                state.blocked_reason = None;
                out.push(make_event(
                    &agent_id,
                    ts_ms,
                    EventKind::StatusChanged {
                        status: AgentStatus::Idle,
                        reason: None,
                    },
                ));
            }
        }
    } else if has_ask_question {
        state.last_status = AgentStatus::OpenQuestion;
        state.blocked_reason = ask_question_reason.clone();
        out.push(make_event(
            &agent_id,
            ts_ms,
            EventKind::StatusChanged {
                status: AgentStatus::OpenQuestion,
                reason: ask_question_reason,
            },
        ));
    }

    if let Some(content) = entry.get("content").and_then(Value::as_str) {
        if entry_type == "GENERIC"
            && entry_status.eq_ignore_ascii_case("RUNNING")
            && state.pending_timer_until_ms.is_some()
            && let Some(task_id) = extract_running_task_id(content)
        {
            state.pending_timer_task_ids.insert(task_id);
        }

        if let Some(child_id) = extract_spawned_conversation_id(content) {
            let role_label = state
                .pending_subagent_role
                .take()
                .unwrap_or_else(|| "Subagent".to_owned());
            let clean_role = scrubber.scrub_text(&role_label);
            let child_node = AgentNode {
                id: format!("ag:{child_id}"),
                parent_id: Some(agent_id.clone()),
                name: clean_role.clone(),
                role: infer_role(&role_label),
                provider: ProviderKind::AntigravityTranscript,
                status: AgentStatus::Active,
                current_task: Some(clean_role),
                current_file: None,
                current_url: None,
                blocked_reason: None,
                steps: Vec::new(),
                task_history: Vec::new(),
                action_count: 0,
                current_tool: None,
                token_usage: TokenUsage::default(),
                process: None,
                started_at_ms: ts_ms,
                updated_at_ms: ts_ms,
                completed_at_ms: None,
            };
            let child_agent_id = child_node.id.clone();
            out.push(make_event(
                &child_agent_id,
                ts_ms,
                EventKind::AgentUpserted {
                    node: Box::new(child_node),
                },
            ));
        }

        // Only evaluate auth errors and emit GENERIC LogLines on failed tool/command entries so
        // reading source code containing "403 Forbidden" never triggers false `BlockedAuth` alerts.
        if entry_type == "GENERIC" && is_failed_entry(&entry) {
            let scrubbed_msg = scrubber.scrub_text(&truncate_chars(content, 240));
            if looks_like_auth_failure(content) {
                state.last_status = AgentStatus::BlockedAuth;
                state.blocked_reason = Some(scrubbed_msg.clone());
                state.completed_at_ms = None;
                state.completed_emitted = false;
                out.push(make_event(
                    &agent_id,
                    ts_ms,
                    EventKind::StatusChanged {
                        status: AgentStatus::BlockedAuth,
                        reason: Some(scrubbed_msg.clone()),
                    },
                ));
            }
            out.push(make_event(
                &agent_id,
                ts_ms,
                EventKind::LogLine {
                    message: scrubbed_msg,
                },
            ));
        }
    }

    out
}

fn make_event(agent_id: &str, timestamp_ms: i64, kind: EventKind) -> NormalizedEvent {
    NormalizedEvent {
        seq: 0,
        timestamp_ms,
        provider: ProviderKind::AntigravityTranscript,
        agent_id: agent_id.to_owned(),
        kind,
    }
}

fn parse_steps(val: &Value, scrubber: &SecretScrubber) -> Vec<StepItem> {
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            let title = item.get("title").and_then(Value::as_str)?;
            let status = match item.get("status").and_then(Value::as_str).unwrap_or("") {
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

fn is_failed_entry(entry: &Value) -> bool {
    let bad_exit = entry
        .get("exit_code")
        .and_then(Value::as_i64)
        .is_some_and(|code| code != 0);
    let bad_status = entry
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("ERROR") || s.eq_ignore_ascii_case("FAILED"));
    bad_exit || bad_status
}

fn strip_tag_block(input: &str, open_tag: &str, close_tag: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find(open_tag) {
        out.push_str(&rest[..start]);
        let after_open = &rest[start.saturating_add(open_tag.len())..];
        if let Some(end) = after_open.find(close_tag) {
            rest = &after_open[end.saturating_add(close_tag.len())..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

/// Extracts a concise, MCP01-scrubbed task title from raw `USER_INPUT` content.
#[must_use]
pub fn extract_task_summary(raw: &str, scrubber: &SecretScrubber) -> Option<String> {
    let without_meta = strip_tag_block(raw, "<ADDITIONAL_METADATA>", "</ADDITIONAL_METADATA>");
    let without_ctx = strip_tag_block(&without_meta, "<CONTEXT_SUMMARY>", "</CONTEXT_SUMMARY>");
    let body = if let Some(start) = without_ctx.find("<USER_REQUEST>") {
        let inner = &without_ctx[start.saturating_add("<USER_REQUEST>".len())..];
        match inner.find("</USER_REQUEST>") {
            Some(end) => &inner[..end],
            None => inner,
        }
    } else {
        without_ctx.as_str()
    };

    let mut fallback: Option<&str> = None;
    let mut chosen: Option<&str> = None;
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if fallback.is_none() {
            fallback = Some(trimmed);
        }
        let is_bare_slash = trimmed.starts_with('/') && !trimmed.contains(' ');
        if !is_bare_slash {
            chosen = Some(trimmed);
            break;
        }
    }
    let selected = chosen.or(fallback)?;
    Some(scrubber.scrub_text(&truncate_chars(selected, 120)))
}

fn extract_running_task_id(content: &str) -> Option<String> {
    let idx = content.find("task id: ")?;
    let rest = &content[idx.saturating_add("task id: ".len())..];
    let token: String = rest
        .chars()
        .take_while(|c| !c.is_whitespace() && *c != ',' && *c != ';' && *c != ')')
        .collect();
    if token.is_empty() { None } else { Some(token) }
}

fn extract_spawned_conversation_id(content: &str) -> Option<String> {
    for marker in ["\"conversationId\"", "conversationId"] {
        let mut search = content;
        while let Some(idx) = search.find(marker) {
            let after_marker = &search[idx.saturating_add(marker.len())..];
            let trimmed = after_marker.trim_start();
            if let Some(after_colon) = trimmed.strip_prefix(':') {
                let value_start = after_colon.trim_start();
                let value_start = value_start.strip_prefix('"').unwrap_or(value_start);
                let token: String = value_start
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
                if token.len() >= 8 {
                    return Some(token);
                }
            }
            search = after_marker;
        }
    }
    None
}

fn infer_role(label: &str) -> AgentRole {
    let lower = label.to_ascii_lowercase();
    if lower.contains("verif") || lower.contains("audit") {
        AgentRole::Verifier
    } else if lower.contains("scout") || lower.contains("research") {
        AgentRole::Scout
    } else if lower.contains("writ") {
        AgentRole::Writer
    } else if lower.contains("worker") {
        AgentRole::Worker
    } else {
        AgentRole::Subagent
    }
}

fn looks_like_auth_failure(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("401 unauthorized")
        || lower.contains("403 forbidden")
        || lower.contains("authentication required")
}

fn short_id(id: &str) -> &str {
    if id.len() > 8 { &id[..8] } else { id }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    text.chars().take(max_chars).collect()
}

#[derive(Default)]
struct TranscriptScanState {
    cursors: HashMap<PathBuf, FileCursor>,
    conversations: HashMap<String, TranscriptConversationState>,
    spawned_children: HashMap<String, (String, String)>,
}

/// Live adapter tailing Antigravity `transcript.jsonl` files under `brain_dir` with
/// `notify-debouncer-mini` plus periodic offset-based fallback rescans.
pub struct AntigravityTranscriptAdapter {
    config: TranscriptAdapterConfig,
    scrubber: Arc<SecretScrubber>,
    scan_state: Arc<Mutex<TranscriptScanState>>,
    rpc_client: Option<ConversationServiceClient>,
}

impl AntigravityTranscriptAdapter {
    /// Builds a new adapter, validating `conversation_service.ls_address` as loopback if set.
    pub fn new(config: TranscriptAdapterConfig) -> Result<Self, AdapterError> {
        let scrubber = SecretScrubber::new()
            .map_err(|err| AdapterError::Config(format!("secret scrubber init failed: {err}")))?;
        let rpc_client = match &config.conversation_service {
            Some(cfg) => Some(ConversationServiceClient::new(cfg.clone())?),
            None => None,
        };
        Ok(Self {
            config,
            scrubber: Arc::new(scrubber),
            scan_state: Arc::new(Mutex::new(TranscriptScanState::default())),
            rpc_client,
        })
    }

    fn scan_once_blocking(&self, now_ms: i64) -> Vec<NormalizedEvent> {
        let mut events = Vec::new();
        if !self.config.brain_dir.exists() {
            return events;
        }
        let canonical_root = match canonicalize_allowed_root(&self.config.brain_dir) {
            Ok(root) => root,
            Err(err) => {
                warn!(error = %err, "skipping unsafe Antigravity brain_dir");
                return events;
            }
        };
        let entries = match fs::read_dir(&canonical_root) {
            Ok(read_dir) => read_dir,
            Err(err) => {
                warn!(error = %err, "failed to enumerate brain_dir");
                return events;
            }
        };

        let mut state = match self.scan_state.lock() {
            Ok(guard) => guard,
            Err(_) => {
                warn!("transcript scan state mutex poisoned");
                return events;
            }
        };

        let mut dir_entries: Vec<(String, PathBuf)> = entries
            .filter_map(Result::ok)
            .map(|entry| {
                let conv_id = entry.file_name().to_string_lossy().into_owned();
                let path = entry
                    .path()
                    .join(".system_generated")
                    .join("logs")
                    .join("transcript.jsonl");
                (conv_id, path)
            })
            .filter(|(_, path)| path.exists())
            .collect();
        dir_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let historical_ms =
            i64::try_from(self.config.historical_completed_after.as_millis()).unwrap_or(i64::MAX);
        let idle_completed_ms =
            i64::try_from(self.config.idle_completed_after.as_millis()).unwrap_or(i64::MAX);
        let mut initial_conv_ids = Vec::new();
        let mut live_events = Vec::new();

        for (conv_id, transcript_path) in dir_entries {
            let cursor = state.cursors.entry(transcript_path.clone()).or_default();
            let is_initial_read = cursor.offset == 0;
            let lines = match read_new_lines_bounded(
                &transcript_path,
                &canonical_root,
                cursor,
                self.config.max_line_bytes,
            ) {
                Ok(lines) => lines,
                Err(err) => {
                    debug!(file = %transcript_path.display(), error = %err, "skipping transcript.jsonl");
                    continue;
                }
            };
            if lines.is_empty() {
                continue;
            }
            let conv_state = state.conversations.entry(conv_id.clone()).or_default();
            let mut discovered_children = Vec::new();
            for item in lines {
                match item {
                    ReadLineResult::Line(line) => {
                        let parsed = parse_transcript_line(
                            &conv_id,
                            &line,
                            conv_state,
                            &self.scrubber,
                            now_ms,
                        );
                        for ev in parsed {
                            if let EventKind::AgentUpserted { node } = &ev.kind
                                && let Some(parent_id) = &node.parent_id
                                && let Some(child_conv_id) = node.id.strip_prefix("ag:")
                            {
                                discovered_children.push((
                                    child_conv_id.to_owned(),
                                    parent_id.clone(),
                                    node.name.clone(),
                                ));
                            }
                            if !is_initial_read {
                                live_events.push(ev);
                            }
                        }
                    }
                    ReadLineResult::OversizedDiscarded { bytes_skipped } => {
                        if !is_initial_read {
                            live_events.push(make_event(
                                &format!("ag:{conv_id}"),
                                now_ms,
                                EventKind::LogLine {
                                    message: format!(
                                        "dropped oversized transcript line ({bytes_skipped} bytes)"
                                    ),
                                },
                            ));
                        }
                    }
                }
            }
            let was_announced = conv_state.announced;
            for (child_conv_id, parent_id, role_label) in discovered_children {
                state
                    .spawned_children
                    .entry(child_conv_id)
                    .or_insert((parent_id, role_label));
            }
            if is_initial_read && was_announced {
                initial_conv_ids.push(conv_id);
            }
        }

        // Apply discovered parent→child metadata regardless of directory scan order, including
        // live-spawned subagents already present in `state.conversations`.
        let spawned_snapshot = state.spawned_children.clone();
        for (child_id, (parent_id, role_label)) in &spawned_snapshot {
            if let Some(conv_state) = state.conversations.get_mut(child_id)
                && conv_state.parent_id.is_none()
            {
                conv_state.parent_id = Some(parent_id.clone());
                conv_state.role = infer_role(role_label);
                conv_state.name = Some(role_label.clone());
            }
        }
        for conv_id in &initial_conv_ids {
            if let Some(conv_state) = state.conversations.get_mut(conv_id) {
                if let Some((parent_id, role_label)) = spawned_snapshot.get(conv_id) {
                    conv_state.parent_id = Some(parent_id.clone());
                    conv_state.role = infer_role(role_label);
                    conv_state.name = Some(role_label.clone());
                }
                if conv_state
                    .pending_timer_until_ms
                    .is_some_and(|until| now_ms > until.saturating_add(15_000))
                {
                    conv_state.pending_timer_until_ms = None;
                    conv_state.pending_timer_task_ids.clear();
                    if conv_state.last_status == AgentStatus::Active {
                        conv_state.last_status = if conv_state.parent_id.is_some() {
                            AgentStatus::Completed
                        } else {
                            AgentStatus::Idle
                        };
                    }
                }
                if conv_state.parent_id.is_some() && conv_state.last_status == AgentStatus::Idle {
                    let done_ts = if conv_state.last_activity_ms > 0 {
                        conv_state.last_activity_ms
                    } else {
                        now_ms
                    };
                    conv_state.last_status = AgentStatus::Completed;
                    conv_state.completed_at_ms = Some(done_ts);
                    conv_state.completed_emitted = true;
                    conv_state.blocked_reason = None;
                    complete_open_tasks(&mut conv_state.task_history, done_ts);
                }
                let age_ms = now_ms.saturating_sub(conv_state.last_activity_ms);
                if conv_state.last_activity_ms > 0 && age_ms > historical_ms {
                    conv_state.last_status = AgentStatus::Completed;
                    conv_state.completed_at_ms = Some(conv_state.last_activity_ms);
                    conv_state.completed_emitted = true;
                    conv_state.blocked_reason = None;
                    complete_open_tasks(&mut conv_state.task_history, conv_state.last_activity_ms);
                }
                let node = conv_state.to_node(conv_id, now_ms);
                let ts_ms = node.updated_at_ms;
                events.push(make_event(
                    &node.id.clone(),
                    ts_ms,
                    EventKind::AgentUpserted {
                        node: Box::new(node),
                    },
                ));
            }
        }

        events.extend(live_events);

        // Expire overdue `schedule` timers and close finished subagents/idle conversations cleanly.
        for (conv_id, conv_state) in &mut state.conversations {
            if !conv_state.announced {
                continue;
            }
            if conv_state
                .pending_timer_until_ms
                .is_some_and(|until| now_ms > until.saturating_add(15_000))
            {
                conv_state.pending_timer_until_ms = None;
                conv_state.pending_timer_task_ids.clear();
                if conv_state.last_status == AgentStatus::Active {
                    let ts_ms = if conv_state.last_activity_ms > 0 {
                        conv_state.last_activity_ms
                    } else {
                        now_ms
                    };
                    if conv_state.parent_id.is_some() {
                        conv_state.last_status = AgentStatus::Completed;
                        conv_state.completed_at_ms = Some(ts_ms);
                        conv_state.completed_emitted = true;
                        conv_state.blocked_reason = None;
                        complete_open_tasks(&mut conv_state.task_history, ts_ms);
                        events.push(make_event(
                            &format!("ag:{conv_id}"),
                            ts_ms,
                            EventKind::StatusChanged {
                                status: AgentStatus::Completed,
                                reason: None,
                            },
                        ));
                    } else {
                        conv_state.last_status = AgentStatus::Idle;
                        conv_state.blocked_reason = None;
                        events.push(make_event(
                            &format!("ag:{conv_id}"),
                            ts_ms,
                            EventKind::StatusChanged {
                                status: AgentStatus::Idle,
                                reason: None,
                            },
                        ));
                    }
                    continue;
                }
            }
            if conv_state.parent_id.is_some()
                && conv_state.last_status == AgentStatus::Idle
                && !conv_state.completed_emitted
            {
                let done_ts = if conv_state.last_activity_ms > 0 {
                    conv_state.last_activity_ms
                } else {
                    now_ms
                };
                conv_state.last_status = AgentStatus::Completed;
                conv_state.completed_at_ms = Some(done_ts);
                conv_state.completed_emitted = true;
                conv_state.blocked_reason = None;
                complete_open_tasks(&mut conv_state.task_history, done_ts);
                events.push(make_event(
                    &format!("ag:{conv_id}"),
                    done_ts,
                    EventKind::StatusChanged {
                        status: AgentStatus::Completed,
                        reason: None,
                    },
                ));
                continue;
            }
            if conv_state.last_status == AgentStatus::Idle
                && !conv_state.completed_emitted
                && conv_state.last_activity_ms > 0
                && now_ms.saturating_sub(conv_state.last_activity_ms) >= idle_completed_ms
            {
                conv_state.last_status = AgentStatus::Completed;
                conv_state.completed_at_ms = Some(conv_state.last_activity_ms);
                conv_state.completed_emitted = true;
                conv_state.blocked_reason = None;
                complete_open_tasks(&mut conv_state.task_history, conv_state.last_activity_ms);
                events.push(make_event(
                    &format!("ag:{conv_id}"),
                    conv_state.last_activity_ms,
                    EventKind::StatusChanged {
                        status: AgentStatus::Completed,
                        reason: None,
                    },
                ));
            }
        }

        events
    }

    async fn enrich_from_service(&self, now_ms: i64) -> Vec<NormalizedEvent> {
        let Some(client) = &self.rpc_client else {
            return Vec::new();
        };
        let summaries = match client.list_conversations(50).await {
            Ok(list) => list,
            Err(err) => {
                debug!(error = %err, "ConversationService enrichment unavailable");
                return Vec::new();
            }
        };
        summaries
            .into_iter()
            .map(|summary| {
                let status = match summary.run_state.as_deref() {
                    Some("RUN_STATE_RUNNING") => AgentStatus::Active,
                    Some("RUN_STATE_CANCELLING") => AgentStatus::Stopped,
                    _ => AgentStatus::Idle,
                };
                let agent_id = format!("ag:{}", summary.id);
                let node = AgentNode {
                    id: agent_id.clone(),
                    parent_id: summary.parent_conversation_id.map(|p| format!("ag:{p}")),
                    name: summary
                        .title
                        .as_deref()
                        .map(|t| self.scrubber.scrub_text(t))
                        .unwrap_or_else(|| format!("Antigravity {}", short_id(&summary.id))),
                    role: AgentRole::Coordinator,
                    provider: ProviderKind::AntigravityTranscript,
                    status,
                    current_task: summary.title.map(|t| self.scrubber.scrub_text(&t)),
                    current_file: None,
                    current_url: None,
                    blocked_reason: None,
                    steps: Vec::new(),
                    task_history: Vec::new(),
                    action_count: 0,
                    current_tool: None,
                    token_usage: TokenUsage::default(),
                    process: None,
                    started_at_ms: summary.updated_at_ms.unwrap_or(now_ms),
                    updated_at_ms: summary.updated_at_ms.unwrap_or(now_ms),
                    completed_at_ms: None,
                };
                make_event(
                    &agent_id,
                    node.updated_at_ms,
                    EventKind::AgentUpserted {
                        node: Box::new(node),
                    },
                )
            })
            .collect()
    }
}

impl AgentSourceAdapter for AntigravityTranscriptAdapter {
    fn name(&self) -> &'static str {
        "antigravity_transcript"
    }

    fn provider(&self) -> ProviderKind {
        ProviderKind::AntigravityTranscript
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
                    move |res: DebounceEventResult| match res {
                        Ok(DebouncedEventBatch::Events(_))
                        | Ok(DebouncedEventBatch::Rescan)
                        | Ok(_)
                        | Err(_) => {
                            let _ = tx.try_send(());
                        }
                    },
                ) {
                    Ok(mut deb) => {
                        if self.config.brain_dir.is_dir()
                            && let Ok(root) = canonicalize_allowed_root(&self.config.brain_dir)
                            && let Err(err) = deb.watcher().watch(&root, RecursiveMode::Recursive)
                        {
                            warn!(error = %err, "brain_dir watch registration failed; relying on periodic rescan");
                        }
                        Some(deb)
                    }
                    Err(err) => {
                        warn!(error = %err, "failed to create transcript notify debouncer");
                        None
                    }
                }
            };

            let mut rescan_tick =
                tokio::time::interval(self.config.rescan_interval.max(Duration::from_millis(100)));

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
                    _ = rescan_tick.tick() => {
                        let enriched = self.enrich_from_service(SystemClock.now_ms()).await;
                        for event in enriched {
                            if event_tx.send(event).await.is_err() {
                                return Err(AdapterError::ChannelClosed);
                            }
                        }
                    }
                }

                let runner = AntigravityTranscriptAdapter {
                    config: self.config.clone(),
                    scrubber: Arc::clone(&self.scrubber),
                    scan_state: Arc::clone(&self.scan_state),
                    rpc_client: None,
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

fn record_task(tasks: &mut Vec<TaskRecord>, summary: String, ts_ms: i64) {
    complete_open_tasks(tasks, ts_ms);
    tasks.push(TaskRecord {
        summary,
        started_at_ms: ts_ms,
        completed_at_ms: None,
        status: StepStatus::InProgress,
    });
    if tasks.len() > 30 {
        let drain = tasks.len().saturating_sub(30);
        let _ = tasks.drain(..drain);
    }
}

fn complete_open_tasks(tasks: &mut [TaskRecord], completed_at_ms: i64) {
    for task in tasks {
        if task.status == StepStatus::InProgress {
            task.status = StepStatus::Done;
            task.completed_at_ms = Some(completed_at_ms);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_csrf_token_in_debug_output() -> Result<(), AdapterError> {
        let secret = "csrf-super-secret-value-98765";
        let cfg = ConversationServiceConfig {
            ls_address: "127.0.0.1:41234".to_owned(),
            csrf_token: secret.to_owned(),
            timeout: Duration::from_secs(2),
        };
        let cfg_debug = format!("{cfg:?}");
        assert!(!cfg_debug.contains(secret));
        assert!(cfg_debug.contains("[REDACTED]"));

        let client = ConversationServiceClient::new(cfg)?;
        let client_debug = format!("{client:?}");
        assert!(!client_debug.contains(secret));
        assert!(client_debug.contains("[REDACTED]"));
        Ok(())
    }

    #[test]
    fn extracts_json_quoted_and_plain_spawned_conversation_id() {
        let json_like = "Created subagent: {\n  \"conversationId\":  \"d061257d-9474-4c36-91a4-fc4132d5459c\"\n}";
        assert_eq!(
            extract_spawned_conversation_id(json_like).as_deref(),
            Some("d061257d-9474-4c36-91a4-fc4132d5459c")
        );
        let plain = "Launched subagent with conversationId: fixture-child-uuid-999";
        assert_eq!(
            extract_spawned_conversation_id(plain).as_deref(),
            Some("fixture-child-uuid-999")
        );
    }

    #[test]
    fn transitions_user_input_to_active_and_final_planner_response_to_idle()
    -> Result<(), AdapterError> {
        let scrubber = SecretScrubber::new().map_err(|e| AdapterError::Config(e.to_string()))?;
        let mut state = TranscriptConversationState::default();

        let user = r#"{"type":"USER_INPUT","status":"DONE","created_at":"2026-12-26T10:00:00Z","content":"<USER_REQUEST>\nFix dashboard telemetry\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nignored\n</ADDITIONAL_METADATA>"}"#;
        let _ = parse_transcript_line("conv-1", user, &mut state, &scrubber, 1_798_279_200_000);
        assert_eq!(
            state.current_task.as_deref(),
            Some("Fix dashboard telemetry")
        );
        assert_eq!(state.last_status, AgentStatus::Active);

        let tool_turn = r#"{"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-26T10:00:05Z","tool_calls":[{"name":"read_file","args":{"Path":"\"Cargo.toml\""}}]}"#;
        let _ = parse_transcript_line(
            "conv-1",
            tool_turn,
            &mut state,
            &scrubber,
            1_798_279_205_000,
        );
        assert_eq!(state.last_status, AgentStatus::Active);
        assert_eq!(state.current_file.as_deref(), Some("Cargo.toml"));

        let final_turn = r#"{"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-26T10:00:10Z","content":"Done"}"#;
        let evs = parse_transcript_line(
            "conv-1",
            final_turn,
            &mut state,
            &scrubber,
            1_798_279_210_000,
        );
        assert_eq!(state.last_status, AgentStatus::Idle);
        assert!(evs.iter().any(|ev| matches!(
            ev.kind,
            EventKind::StatusChanged {
                status: AgentStatus::Idle,
                ..
            }
        )));
        Ok(())
    }

    #[test]
    fn open_question_takes_precedence_over_active_tool_calls() -> Result<(), AdapterError> {
        let scrubber = SecretScrubber::new().map_err(|e| AdapterError::Config(e.to_string()))?;
        let mut state = TranscriptConversationState::default();
        let line = r#"{"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-26T10:00:05Z","tool_calls":[{"name":"read_file","args":{"Path":"\"a.rs\""}},{"name":"ask_question","args":{"questions":[{"question":"Proceed?"}]}}]}"#;
        let evs = parse_transcript_line("conv-q", line, &mut state, &scrubber, 1_798_279_205_000);
        assert_eq!(state.last_status, AgentStatus::OpenQuestion);
        assert!(evs.iter().any(|ev| matches!(
            &ev.kind,
            EventKind::StatusChanged {
                status: AgentStatus::OpenQuestion,
                reason: Some(r),
            } if r == "Proceed?"
        )));
        Ok(())
    }

    #[test]
    fn ignores_403_text_inside_successful_read_file_generic_output() -> Result<(), AdapterError> {
        let scrubber = SecretScrubber::new().map_err(|e| AdapterError::Config(e.to_string()))?;
        let mut state = TranscriptConversationState::default();
        let line = r#"{"type":"GENERIC","status":"DONE","created_at":"2026-12-26T10:00:05Z","content":"assert_eq!(status, 403); // 403 Forbidden in web.rs"}"#;
        let evs = parse_transcript_line("conv-ok", line, &mut state, &scrubber, 1_798_279_205_000);
        assert_eq!(state.last_status, AgentStatus::Active);
        assert!(!evs.iter().any(|ev| matches!(
            ev.kind,
            EventKind::StatusChanged {
                status: AgentStatus::BlockedAuth,
                ..
            } | EventKind::LogLine { .. }
        )));
        Ok(())
    }

    #[test]
    fn initial_backfill_compacts_old_transcript_and_closes_idle_once()
    -> Result<(), Box<dyn std::error::Error>> {
        let root =
            std::env::temp_dir().join(format!("acc-transcript-backfill-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let parent_dir = root
            .join("aaaa-parent")
            .join(".system_generated")
            .join("logs");
        let child_dir = root
            .join("0000-child-12345")
            .join(".system_generated")
            .join("logs");
        fs::create_dir_all(&parent_dir)?;
        fs::create_dir_all(&child_dir)?;

        let parent_log = [
            r#"{"type":"USER_INPUT","status":"DONE","created_at":"2026-12-20T10:00:00Z","content":"Coordinate fix"}"#,
            r#"{"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-20T10:00:05Z","tool_calls":[{"name":"invoke_subagent","args":{"Role":"\"Plan Verifier\""}}]}"#,
            r#"{"type":"GENERIC","status":"DONE","created_at":"2026-12-20T10:00:06Z","content":"{\"conversationId\": \"0000-child-12345\"}"}"#,
            r#"{"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-20T10:00:10Z","content":"All done"}"#,
        ]
        .join("\n")
            + "\n";
        let child_log = [
            r#"{"type":"USER_INPUT","status":"DONE","created_at":"2026-12-20T10:00:07Z","content":"Audit"}"#,
            r#"{"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-20T10:00:09Z","content":"PASS"}"#,
        ]
        .join("\n")
            + "\n";

        fs::write(parent_dir.join("transcript.jsonl"), parent_log)?;
        fs::write(child_dir.join("transcript.jsonl"), child_log)?;

        let adapter = AntigravityTranscriptAdapter::new(TranscriptAdapterConfig::new(&root))?;
        let now_ms = parse_rfc3339_to_ms("2026-12-26T10:00:00Z").ok_or("bad ts")?;
        let events = adapter.scan_once_blocking(now_ms);
        assert_eq!(
            events.len(),
            2,
            "must compact each initial transcript into 1 AgentUpserted"
        );

        let child_node = events
            .iter()
            .find_map(|ev| match &ev.kind {
                EventKind::AgentUpserted { node } if node.id == "ag:0000-child-12345" => Some(node),
                _ => None,
            })
            .ok_or("missing child node")?;
        assert_eq!(child_node.parent_id.as_deref(), Some("ag:aaaa-parent"));
        assert_eq!(child_node.role, AgentRole::Verifier);
        assert_eq!(child_node.status, AgentStatus::Completed);
        assert!(child_node.completed_at_ms.is_some());

        // Test live idle -> completed fires once
        let live_dir = root
            .join("live-idle")
            .join(".system_generated")
            .join("logs");
        fs::create_dir_all(&live_dir)?;
        let live_log = live_dir.join("transcript.jsonl");
        let start_ms = parse_rfc3339_to_ms("2026-12-26T09:58:00Z").ok_or("bad ts")?;
        fs::write(
            &live_log,
            r#"{"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-26T09:58:00Z","content":"Waiting"}"#.to_owned() + "\n",
        )?;
        let evs_init = adapter.scan_once_blocking(start_ms + 60_000);
        assert!(evs_init.iter().any(|ev| matches!(
            &ev.kind,
            EventKind::AgentUpserted { node } if node.id == "ag:live-idle" && node.status == AgentStatus::Idle
        )));
        let later_ms = start_ms + 31 * 60_000;
        let evs_close = adapter.scan_once_blocking(later_ms);
        assert_eq!(evs_close.len(), 1);
        assert!(matches!(
            &evs_close[0].kind,
            EventKind::StatusChanged { status: AgentStatus::Completed, .. } if evs_close[0].agent_id == "ag:live-idle"
        ));
        let evs_repeat = adapter.scan_once_blocking(later_ms + 60_000);
        assert!(
            evs_repeat.is_empty(),
            "must not re-emit Completed on subsequent rescans"
        );

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn short_user_reply_preserves_descriptive_current_task() -> Result<(), AdapterError> {
        let scrubber = SecretScrubber::new().map_err(|e| AdapterError::Config(e.to_string()))?;
        let mut state = TranscriptConversationState::default();

        let initial = r#"{"type":"USER_INPUT","status":"DONE","created_at":"2026-12-26T10:00:00Z","content":"<USER_REQUEST>\nRefactor live telemetry pipeline\n</USER_REQUEST>"}"#;
        let _ = parse_transcript_line(
            "conv-task",
            initial,
            &mut state,
            &scrubber,
            1_798_279_200_000,
        );
        assert_eq!(
            state.current_task.as_deref(),
            Some("Refactor live telemetry pipeline")
        );

        let short_reply = r#"{"type":"USER_INPUT","status":"DONE","created_at":"2026-12-26T10:01:00Z","content":"<USER_REQUEST>\nGo\n</USER_REQUEST>"}"#;
        let short_evs = parse_transcript_line(
            "conv-task",
            short_reply,
            &mut state,
            &scrubber,
            1_798_279_260_000,
        );
        assert_eq!(
            state.current_task.as_deref(),
            Some("Refactor live telemetry pipeline")
        );
        assert!(
            short_evs
                .iter()
                .any(|ev| matches!(&ev.kind, EventKind::LogLine { message } if message == "Go"))
        );

        let longer_followup = r#"{"type":"USER_INPUT","status":"DONE","created_at":"2026-12-26T10:02:00Z","content":"<USER_REQUEST>\nSeparate active agents from history archive\n</USER_REQUEST>"}"#;
        let _ = parse_transcript_line(
            "conv-task",
            longer_followup,
            &mut state,
            &scrubber,
            1_798_279_320_000,
        );
        assert_eq!(
            state.current_task.as_deref(),
            Some("Separate active agents from history archive")
        );
        assert_eq!(state.task_history.len(), 2);
        assert_eq!(state.task_history[0].status, StepStatus::Done);
        assert_eq!(
            state.task_history[0].completed_at_ms,
            Some(1_798_279_320_000)
        );
        assert_eq!(state.task_history[1].status, StepStatus::InProgress);
        assert!(state.task_history[1].completed_at_ms.is_none());

        complete_open_tasks(&mut state.task_history, 1_798_279_400_000);
        assert_eq!(state.task_history[1].status, StepStatus::Done);
        assert_eq!(
            state.task_history[1].completed_at_ms,
            Some(1_798_279_400_000)
        );
        Ok(())
    }

    #[test]
    fn schedule_timer_keeps_agent_active_until_wakeup_message_arrives() -> Result<(), AdapterError>
    {
        let scrubber = SecretScrubber::new().map_err(|e| AdapterError::Config(e.to_string()))?;
        let mut state = TranscriptConversationState::default();

        let sched = r#"{"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-26T17:23:17Z","tool_calls":[{"name":"schedule","args":{"DurationSeconds":"30","Prompt":"\"Say hi\""}}]}"#;
        let _ = parse_transcript_line(
            "conv-timer",
            sched,
            &mut state,
            &scrubber,
            1_798_305_797_000,
        );
        assert_eq!(state.last_status, AgentStatus::Active);
        assert_eq!(
            state.current_tool.as_ref().map(|t| t.summary.as_str()),
            Some("Esperando temporizador (30s)")
        );
        assert!(state.pending_timer_until_ms.is_some());

        let running = r#"{"type":"GENERIC","status":"RUNNING","created_at":"2026-12-26T17:23:29Z","content":"Tool is running as a background task with task id: conv-timer/task-695\nTask Description: Timer: 30s"}"#;
        let _ = parse_transcript_line(
            "conv-timer",
            running,
            &mut state,
            &scrubber,
            1_798_305_809_000,
        );
        assert!(state.pending_timer_task_ids.contains("conv-timer/task-695"));

        let waiting = r#"{"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-26T17:23:30Z","content":"Esperando 30 segundos..."}"#;
        let _ = parse_transcript_line(
            "conv-timer",
            waiting,
            &mut state,
            &scrubber,
            1_798_305_810_000,
        );
        assert_eq!(
            state.last_status,
            AgentStatus::Active,
            "agent waiting on active schedule timer must stay Active"
        );

        let wakeup = r#"{"type":"SYSTEM_MESSAGE","status":"DONE","created_at":"2026-12-26T17:24:00Z","content":"<SYSTEM_MESSAGE>\n[Message] timestamp=2026-12-26T17:23:59Z sender=conv-timer/task-695 priority=MESSAGE_PRIORITY_HIGH content=Say hi\n</SYSTEM_MESSAGE>"}"#;
        let _ = parse_transcript_line(
            "conv-timer",
            wakeup,
            &mut state,
            &scrubber,
            1_798_305_840_000,
        );
        assert!(state.pending_timer_task_ids.is_empty());
        assert!(state.pending_timer_until_ms.is_none());

        let reply = r#"{"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-26T17:24:00Z","content":"Hola"}"#;
        let _ = parse_transcript_line(
            "conv-timer",
            reply,
            &mut state,
            &scrubber,
            1_798_305_840_000,
        );
        assert_eq!(state.last_status, AgentStatus::Idle);
        Ok(())
    }

    #[test]
    fn finished_subagent_transitions_directly_to_completed_not_idle() -> Result<(), AdapterError> {
        let scrubber = SecretScrubber::new().map_err(|e| AdapterError::Config(e.to_string()))?;
        let mut state = TranscriptConversationState {
            parent_id: Some("ag:root-1".to_owned()),
            role: AgentRole::Verifier,
            ..Default::default()
        };

        let task = r#"{"type":"USER_INPUT","status":"DONE","created_at":"2026-12-26T17:20:00Z","content":"Audit branch"}"#;
        let _ = parse_transcript_line("sub-1", task, &mut state, &scrubber, 1_798_305_600_000);
        assert_eq!(state.last_status, AgentStatus::Active);

        let done = r#"{"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-26T17:22:00Z","content":"VEREDICTO: PASS"}"#;
        let evs = parse_transcript_line("sub-1", done, &mut state, &scrubber, 1_798_305_720_000);
        assert_eq!(state.last_status, AgentStatus::Completed);
        assert_eq!(state.completed_at_ms, Some(1_798_305_720_000));
        assert!(state.completed_emitted);
        assert!(evs.iter().any(|ev| matches!(
            ev.kind,
            EventKind::StatusChanged {
                status: AgentStatus::Completed,
                ..
            }
        )));

        // A follow-up message from the parent wakes the subagent back to Active.
        let wake = r#"{"type":"SYSTEM_MESSAGE","status":"DONE","created_at":"2026-12-26T17:23:00Z","content":"<SYSTEM_MESSAGE>\n[Message] sender=ag:root-1 content=Round 2\n</SYSTEM_MESSAGE>"}"#;
        let wake_evs =
            parse_transcript_line("sub-1", wake, &mut state, &scrubber, 1_798_305_780_000);
        assert_eq!(state.last_status, AgentStatus::Active);
        assert!(state.completed_at_ms.is_none());
        assert!(!state.completed_emitted);
        assert!(wake_evs.iter().any(|ev| matches!(
            ev.kind,
            EventKind::StatusChanged {
                status: AgentStatus::Active,
                ..
            }
        )));
        Ok(())
    }
}
