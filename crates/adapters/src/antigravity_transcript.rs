//! Adapter for Antigravity conversation logs (`<brain>/<uuid>/.system_generated/logs/transcript.jsonl`)
//! plus optional loopback-only enrichment via local `ConversationService` Connect HTTP+JSON RPC.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use acc_core::model::{
    AgentNode, AgentRole, AgentStatus, EventKind, NormalizedEvent, ProviderKind, StepItem,
    StepStatus, TokenUsage, ToolActivity, is_safe_http_url,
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
            conversation_service: None,
        }
    }
}

/// Per-conversation incremental parsing state for `transcript.jsonl`.
#[derive(Debug, Clone, Default)]
pub struct TranscriptConversationState {
    /// Whether an initial `AgentUpserted` event has been emitted.
    pub announced: bool,
    /// Cumulative observed token usage.
    pub token_usage: TokenUsage,
    /// Total observed tool invocations.
    pub action_count: u64,
    /// Role pending creation when the next `invoke_subagent` result reports a `conversationId`.
    pub pending_subagent_role: Option<String>,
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
    let ts_ms = entry
        .get("created_at")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_to_ms)
        .unwrap_or(now_ms);
    let mut out = Vec::new();

    if !state.announced {
        state.announced = true;
        let node = AgentNode {
            id: agent_id.clone(),
            parent_id: None,
            name: format!("Antigravity {}", short_id(conversation_id)),
            role: AgentRole::Coordinator,
            provider: ProviderKind::AntigravityTranscript,
            status: AgentStatus::Active,
            current_task: None,
            current_file: None,
            current_url: None,
            blocked_reason: None,
            steps: Vec::new(),
            action_count: 0,
            current_tool: None,
            token_usage: TokenUsage::default(),
            process: None,
            started_at_ms: ts_ms,
            updated_at_ms: ts_ms,
            completed_at_ms: None,
        };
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

    if let Some(tool_calls) = entry.get("tool_calls").and_then(Value::as_array) {
        for call in tool_calls {
            let Some(tool_name) = call.get("name").and_then(Value::as_str) else {
                continue;
            };
            let args = call.get("args");

            match tool_name {
                "update_steps" => {
                    if let Some(raw_steps) = args.and_then(|a| a.get("steps")) {
                        let decoded = decode_arg_value(raw_steps);
                        let steps = parse_steps(&decoded, scrubber);
                        if !steps.is_empty() {
                            out.push(make_event(
                                &agent_id,
                                ts_ms,
                                EventKind::StepsUpdated { steps },
                            ));
                        }
                    }
                }
                "ask_question" => {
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
                    out.push(make_event(
                        &agent_id,
                        ts_ms,
                        EventKind::StatusChanged {
                            status: AgentStatus::OpenQuestion,
                            reason: Some(scrubber.scrub_text(&question)),
                        },
                    ));
                }
                "invoke_subagent" => {
                    let role = args
                        .and_then(|a| a.get("Role"))
                        .map(decode_arg_value)
                        .and_then(|v| v.as_str().map(ToOwned::to_owned))
                        .unwrap_or_else(|| "Subagent".to_owned());
                    state.pending_subagent_role = Some(role);
                    state.action_count = state.action_count.saturating_add(1);
                }
                _ => {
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
                    let summary = target_path
                        .as_deref()
                        .map(|p| format!("{tool_name} {p}"))
                        .unwrap_or_else(|| tool_name.to_owned());
                    out.push(make_event(
                        &agent_id,
                        ts_ms,
                        EventKind::ToolStarted {
                            activity: ToolActivity {
                                tool_name: scrubber.scrub_text(tool_name),
                                summary: scrubber.scrub_text(&truncate_chars(&summary, 180)),
                                target_path,
                                target_url,
                                started_at_ms: ts_ms,
                            },
                        },
                    ));
                }
            }
        }
    }

    if let Some(content) = entry.get("content").and_then(Value::as_str) {
        if let Some(child_id) = extract_spawned_conversation_id(content) {
            let role_label = state
                .pending_subagent_role
                .take()
                .unwrap_or_else(|| "Subagent".to_owned());
            let child_node = AgentNode {
                id: format!("ag:{child_id}"),
                parent_id: Some(agent_id.clone()),
                name: scrubber.scrub_text(&role_label),
                role: infer_role(&role_label),
                provider: ProviderKind::AntigravityTranscript,
                status: AgentStatus::Active,
                current_task: Some(scrubber.scrub_text(&role_label)),
                current_file: None,
                current_url: None,
                blocked_reason: None,
                steps: Vec::new(),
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

        if looks_like_auth_failure(content) {
            out.push(make_event(
                &agent_id,
                ts_ms,
                EventKind::StatusChanged {
                    status: AgentStatus::BlockedAuth,
                    reason: Some(scrubber.scrub_text(&truncate_chars(content, 240))),
                },
            ));
        }

        if entry.get("type").and_then(Value::as_str) == Some("USER_INPUT")
            || entry.get("type").and_then(Value::as_str) == Some("GENERIC")
        {
            out.push(make_event(
                &agent_id,
                ts_ms,
                EventKind::LogLine {
                    message: scrubber.scrub_text(&truncate_chars(content, 280)),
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

fn extract_spawned_conversation_id(content: &str) -> Option<String> {
    let marker = "conversationId:";
    let idx = content.find(marker)?;
    let rest = content[idx.saturating_add(marker.len())..].trim_start();
    let token: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if token.len() >= 8 { Some(token) } else { None }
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

        for entry in entries.filter_map(Result::ok) {
            let conv_id = entry.file_name().to_string_lossy().into_owned();
            let transcript_path = entry
                .path()
                .join(".system_generated")
                .join("logs")
                .join("transcript.jsonl");
            if !transcript_path.exists() {
                continue;
            }
            let cursor = state.cursors.entry(transcript_path.clone()).or_default();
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
            for item in lines {
                match item {
                    ReadLineResult::Line(line) => {
                        events.extend(parse_transcript_line(
                            &conv_id,
                            &line,
                            conv_state,
                            &self.scrubber,
                            now_ms,
                        ));
                    }
                    ReadLineResult::OversizedDiscarded { bytes_skipped } => {
                        events.push(make_event(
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
}
