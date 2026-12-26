#![forbid(unsafe_code)]

//! Thin MCP proxy built on the official `rmcp 3.17` SDK (`transport-io`).
//!
//! Never writes to `stdout` outside `rmcp` framing: zero `println!` / `print!`.
//! Exposes `ui://control-center/app.html` (`text/html;profile=mcp-app`), the `open_control_center`
//! entrypoint (`aux_pane` with `hideFloatingComposer: true` + `global`), read/bounded-control
//! tools, and app-only tools annotated with `_meta.ui.visibility = ["app"]`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use acc_core::model::CanvasNodeState;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolResult, ContentBlock, ListResourcesResult, ListToolsResult, MetaObject,
    PaginatedRequestParams, ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult,
    Resource, ResourceContents, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::RequestContext;
use rmcp::transport::io::stdio;
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::config::ServerError;
use crate::ipc::{IpcClient, IpcOp};

/// Canonical MCP App resource URI served by `list_resources` / `read_resource`.
pub const APP_RESOURCE_URI: &str = "ui://control-center/app.html";
/// Required MIME type for SEP-1865 MCP Apps.
pub const APP_RESOURCE_MIME_TYPE: &str = "text/html;profile=mcp-app";
/// Hard cap on serialized tool result payloads returned to MCP clients (1 MiB).
pub const MAX_MCP_TOOL_RESULT_BYTES: usize = 1024 * 1024;

/// Placeholder self-contained HTML served until Phase 3 embeds the Preact single-file bundle.
const PLACEHOLDER_MCP_APP_HTML: &str = r#"<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>Agent Control Center</title>
<style>
  body { margin:0; padding:16px; font-family:system-ui,sans-serif; background:#0b1017; color:#e5ecf5; }
  h1 { margin:0 0 8px; font-size:16px; }
  p { margin:0; color:#9fb0c6; font-size:13px; }
</style>
</head>
<body>
  <h1>Agent Control Center</h1>
  <p>Daemon activo. La interfaz Preact autocontenida se incrustara en la Fase 3.</p>
</body>
</html>"#;

/// Async backend abstraction allowing `McpProxy` to be tested against both live Named Pipes
/// and in-memory mocks.
pub trait McpBackend: Send + Sync {
    /// Forwards an [`IpcOp`] to the daemon core and returns the JSON payload.
    fn execute<'a>(
        &'a self,
        op: IpcOp,
    ) -> Pin<Box<dyn Future<Output = Result<Value, ServerError>> + Send + 'a>>;
}

/// Production [`McpBackend`] forwarding calls over the owner-only Windows Named Pipe.
#[derive(Debug, Clone)]
pub struct IpcMcpBackend {
    client: IpcClient,
}

impl IpcMcpBackend {
    /// Targets the given canonical Named Pipe path.
    #[must_use]
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            client: IpcClient::new(pipe_name),
        }
    }
}

impl McpBackend for IpcMcpBackend {
    fn execute<'a>(
        &'a self,
        op: IpcOp,
    ) -> Pin<Box<dyn Future<Output = Result<Value, ServerError>> + Send + 'a>> {
        Box::pin(async move { self.client.call(op).await })
    }
}

/// Optional arguments for `open_control_center` (all optional so host entrypoints pass `{}`).
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(default)]
pub struct OpenControlCenterArgs {
    /// Optional tab selector (`canvas`, `history`, `tasks`).
    pub tab: Option<String>,
    /// Optional agent ID to focus immediately.
    pub focus_agent_id: Option<String>,
}

/// Parameters for `get_agent_detail`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AgentIdArgs {
    /// Stable agent identifier.
    pub agent_id: String,
}

/// Parameters for `get_timeline`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct TimelineArgs {
    /// Stable agent identifier.
    pub agent_id: String,
    /// Optional max events (clamped to `1..=200`).
    pub limit: Option<usize>,
}

/// Parameters for `get_alerts`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AlertsArgs {
    /// Filter to unacknowledged alerts when `true`.
    pub only_unacked: Option<bool>,
    /// Optional max alerts (clamped to `1..=200`).
    pub limit: Option<usize>,
}

/// Parameters for `get_history`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(default)]
pub struct HistoryArgs {
    /// Keyset cursor timestamp (`updated_at_ms`).
    pub cursor_updated_at_ms: Option<i64>,
    /// Keyset cursor tie-breaker agent ID.
    pub cursor_id: Option<String>,
    /// Optional max records (clamped to `1..=200`).
    pub limit: Option<usize>,
}

/// Parameters for `launch_allowed_task`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct LaunchTaskArgs {
    /// Pre-approved task ID from `config/allowlist.json`.
    pub task_id: String,
}

/// Parameters for `stop_agent`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct StopAgentArgs {
    /// Target agent identifier.
    pub agent_id: String,
    /// Justification recorded in the append-only audit log.
    pub reason: String,
}

/// Parameters for `ack_alert`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AckAlertArgs {
    /// Alert identifier to acknowledge.
    pub alert_id: String,
}

/// Parameters for app-only `app_poll_state`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(default)]
pub struct PollStateArgs {
    /// Last seen event sequence number.
    pub since_seq: Option<u64>,
    /// Optional max events (clamped to `1..=200`).
    pub limit: Option<usize>,
}

/// Canvas card coordinate entry for app-only `app_update_canvas_layout`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CanvasNodeInput {
    /// Agent identifier.
    pub agent_id: String,
    /// Horizontal canvas coordinate.
    pub x: f64,
    /// Vertical canvas coordinate.
    pub y: f64,
    /// Whether the card stays pinned past the 2-hour hygiene window.
    pub pinned: bool,
    /// Whether the card is hidden from the canvas.
    pub hidden: bool,
    /// Client update timestamp in milliseconds since Unix epoch.
    pub updated_at_ms: i64,
}

/// Parameters for app-only `app_update_canvas_layout`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateCanvasLayoutArgs {
    /// Updated node layout entries.
    pub nodes: Vec<CanvasNodeInput>,
}

/// Parameters for app-only `app_get_audit_log`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AuditLogArgs {
    /// Optional max entries (clamped to `1..=200`).
    pub limit: Option<usize>,
}

/// Official `rmcp` MCP server exposing control-center tools and the `ui://` MCP App resource.
#[derive(Clone)]
pub struct McpProxy {
    backend: Arc<dyn McpBackend>,
    tool_router: ToolRouter<Self>,
}

impl McpProxy {
    /// Creates a new [`McpProxy`] backed by the provided daemon transport.
    #[must_use]
    pub fn new(backend: Arc<dyn McpBackend>) -> Self {
        Self {
            backend,
            tool_router: Self::tool_router(),
        }
    }

    async fn forward_json(&self, op: IpcOp) -> Result<CallToolResult, ErrorData> {
        let value = self.backend.execute(op).await.map_err(map_server_error)?;
        let encoded = serde_json::to_string(&value)
            .map_err(|err| ErrorData::internal_error(err.to_string(), None))?;
        if encoded.len() > MAX_MCP_TOOL_RESULT_BYTES {
            return Err(ErrorData::internal_error(
                "tool result exceeded 1 MiB safety limit; poll incrementally via app_poll_state",
                None,
            ));
        }
        Ok(CallToolResult::success(vec![ContentBlock::text(encoded)]))
    }
}

#[tool_router]
impl McpProxy {
    #[tool(description = "Open the Agent Control Center dashboard (MCP App entrypoint).")]
    async fn open_control_center(
        &self,
        Parameters(opts): Parameters<OpenControlCenterArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let snapshot = self
            .backend
            .execute(IpcOp::Ping)
            .await
            .map_err(map_server_error)?;
        let payload = json!({
            "resource_uri": APP_RESOURCE_URI,
            "tab": opts.tab.unwrap_or_else(|| "canvas".to_owned()),
            "focus_agent_id": opts.focus_agent_id,
            "daemon": snapshot,
        });
        let text = serde_json::to_string(&payload)
            .map_err(|err| ErrorData::internal_error(err.to_string(), None))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    #[tool(description = "List live observed agents and subagents.")]
    async fn list_agents(&self) -> Result<CallToolResult, ErrorData> {
        self.forward_json(IpcOp::ListAgents).await
    }

    #[tool(description = "Inspect detailed state and recent scrubbed events for an agent.")]
    async fn get_agent_detail(
        &self,
        Parameters(args): Parameters<AgentIdArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.forward_json(IpcOp::GetAgentDetail {
            agent_id: args.agent_id,
        })
        .await
    }

    #[tool(description = "Return recent scrubbed timeline events for an agent.")]
    async fn get_timeline(
        &self,
        Parameters(args): Parameters<TimelineArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.forward_json(IpcOp::GetTimeline {
            agent_id: args.agent_id,
            limit: args.limit.unwrap_or(50),
        })
        .await
    }

    #[tool(description = "List verifier and policy alerts.")]
    async fn get_alerts(
        &self,
        Parameters(opts): Parameters<AlertsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.forward_json(IpcOp::GetAlerts {
            only_unacked: opts.only_unacked.unwrap_or(false),
            limit: opts.limit.unwrap_or(50),
        })
        .await
    }

    #[tool(description = "List historical agent sessions persisted in SQLite WAL.")]
    async fn get_history(
        &self,
        Parameters(opts): Parameters<HistoryArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.forward_json(IpcOp::GetHistory {
            cursor_updated_at_ms: opts.cursor_updated_at_ms,
            cursor_id: opts.cursor_id,
            limit: opts.limit.unwrap_or(50),
        })
        .await
    }

    #[tool(description = "Launch a pre-approved task strictly by allowlist ID (no free shell).")]
    async fn launch_allowed_task(
        &self,
        Parameters(args): Parameters<LaunchTaskArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.forward_json(IpcOp::LaunchAllowedTask {
            actor: "mcp".to_owned(),
            task_id: args.task_id,
        })
        .await
    }

    #[tool(description = "Stop a monitored agent process using anti-TOCTOU identity verification.")]
    async fn stop_agent(
        &self,
        Parameters(args): Parameters<StopAgentArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.forward_json(IpcOp::StopAgent {
            actor: "mcp".to_owned(),
            agent_id: args.agent_id,
            reason: args.reason,
        })
        .await
    }

    #[tool(description = "Acknowledge an alert by identifier.")]
    async fn ack_alert(
        &self,
        Parameters(args): Parameters<AckAlertArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.forward_json(IpcOp::AckAlert {
            actor: "mcp".to_owned(),
            alert_id: args.alert_id,
        })
        .await
    }

    #[tool(description = "App-only incremental state snapshot poll for the MCP App iframe.")]
    async fn app_poll_state(
        &self,
        Parameters(opts): Parameters<PollStateArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.forward_json(IpcOp::AppPollState {
            since_seq: opts.since_seq.unwrap_or(0),
            limit: opts.limit.unwrap_or(100),
        })
        .await
    }

    #[tool(description = "App-only canvas layout persistence in SQLite.")]
    async fn app_update_canvas_layout(
        &self,
        Parameters(args): Parameters<UpdateCanvasLayoutArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let nodes = args
            .nodes
            .into_iter()
            .map(|n| CanvasNodeState {
                agent_id: n.agent_id,
                x: n.x,
                y: n.y,
                pinned: n.pinned,
                hidden: n.hidden,
                updated_at_ms: n.updated_at_ms,
            })
            .collect();
        self.forward_json(IpcOp::AppUpdateCanvasLayout {
            actor: "human-ui".to_owned(),
            nodes,
        })
        .await
    }

    #[tool(description = "App-only reader for the append-only security audit log.")]
    async fn app_get_audit_log(
        &self,
        Parameters(opts): Parameters<AuditLogArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.forward_json(IpcOp::AppGetAuditLog {
            limit: opts.limit.unwrap_or(100),
        })
        .await
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for McpProxy {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .build(),
        )
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let tools = self
            .tool_router
            .list_all()
            .into_iter()
            .map(attach_tool_metadata)
            .collect();
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, ErrorData> {
        let mut resource = Resource::new(APP_RESOURCE_URI, "Agent Control Center")
            .with_description("Control center dashboard for live agents and subagents")
            .with_mime_type(APP_RESOURCE_MIME_TYPE);
        if let Some(meta) = build_meta(json!({ "ui": { "prefersBorder": false } })) {
            resource = resource.with_meta(meta);
        }

        Ok(ListResourcesResult::with_all_items(vec![resource]))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, ErrorData> {
        if request.uri != APP_RESOURCE_URI {
            return Err(ErrorData::resource_not_found(
                format!("unknown resource '{}'", request.uri),
                None,
            ));
        }
        let mut content = ResourceContents::text(PLACEHOLDER_MCP_APP_HTML, APP_RESOURCE_URI)
            .with_mime_type(APP_RESOURCE_MIME_TYPE);
        if let Some(meta) = build_meta(json!({ "ui": { "prefersBorder": false } })) {
            content = content.with_meta(meta);
        }
        Ok(ReadResourceResponse::Complete(ReadResourceResult::new(
            vec![content],
        )))
    }
}

fn attach_tool_metadata(mut tool: Tool) -> Tool {
    match tool.name.as_ref() {
        "open_control_center" => {
            tool.meta = build_meta(json!({
                "ui": { "resourceUri": APP_RESOURCE_URI },
                "com.google.antigravity/ui": {
                    "entrypoints": [
                        {
                            "type": "aux_pane",
                            "title": "Agent Control Center",
                            "hideFloatingComposer": true
                        },
                        {
                            "type": "global",
                            "title": "Agent Control Center"
                        }
                    ]
                }
            }));
        }
        "app_poll_state" | "app_update_canvas_layout" | "app_get_audit_log" => {
            tool.meta = build_meta(json!({
                "ui": { "visibility": ["app"] }
            }));
        }
        _ => {}
    }
    tool
}

fn build_meta(value: Value) -> Option<MetaObject> {
    let map = value.as_object()?.clone();
    Some(MetaObject::from(map))
}

fn map_server_error(err: ServerError) -> ErrorData {
    match err {
        ServerError::NotFound(msg) => ErrorData::invalid_params(msg, None),
        ServerError::Policy(msg) | ServerError::Security(msg) => {
            ErrorData::invalid_request(msg, None)
        }
        other => ErrorData::internal_error(other.to_string(), None),
    }
}

/// Starts the official `rmcp` stdio transport until `cancel` fires or `stdin` closes.
pub async fn run_mcp_stdio(
    pipe_name: String,
    cancel: CancellationToken,
) -> Result<(), ServerError> {
    let proxy = McpProxy::new(Arc::new(IpcMcpBackend::new(pipe_name)));
    let running = proxy
        .serve_with_ct(stdio(), cancel)
        .await
        .map_err(|err| ServerError::Internal(format!("rmcp serve failed: {err}")))?;
    let _ = running
        .waiting()
        .await
        .map_err(|err| ServerError::Internal(format!("rmcp wait failed: {err}")))?;
    Ok(())
}
