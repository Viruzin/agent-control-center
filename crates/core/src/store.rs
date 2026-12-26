//! SQLite WAL persistence actor (`spawn_blocking` behind a bounded `mpsc` channel),
//! in-memory live registry (`std::sync::RwLock` never held across `.await`), bounded
//! broadcast event bus, append-only audit log triggers, and mandatory MCP01 scrubbing.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, params};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::model::{
    AgentNode, AgentRole, AgentStatus, Alert, AuditEntry, CanvasNodeState, EventKind,
    NormalizedEvent, ProviderKind, QuotaBucket, StepStatus, SubagentCounts,
};
use crate::scrub::SecretScrubber;

/// Current SQLite schema revision tracked via `PRAGMA user_version`.
const SCHEMA_VERSION: i32 = 2;

/// Maximum consecutive `InsertEvent` commands coalesced into one `BEGIN IMMEDIATE` transaction.
const MAX_EVENT_BATCH_SIZE: usize = 64;

/// Default bounded capacity for the SQLite actor command queue.
pub const DEFAULT_COMMAND_CHANNEL_CAPACITY: usize = 256;

/// Default bounded capacity for the broadcast event stream.
pub const DEFAULT_BROADCAST_CAPACITY: usize = 512;

/// Default per-agent in-memory ring buffer size.
pub const DEFAULT_RING_BUFFER_PER_AGENT: usize = 100;

/// Errors returned by [`StateStore`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// SQLite driver or query error.
    Database(String),
    /// Serialization or deserialization error.
    Serialization(String),
    /// The SQLite actor task has stopped or dropped its reply channel.
    ActorClosed,
    /// In-memory `RwLock` was poisoned by an external panic.
    LockPoisoned,
    /// Secret scrubber failed to initialize.
    Scrubber(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(msg) => write!(f, "sqlite error: {msg}"),
            Self::Serialization(msg) => write!(f, "serialization error: {msg}"),
            Self::ActorClosed => f.write_str("sqlite store actor is closed"),
            Self::LockPoisoned => f.write_str("in-memory registry lock poisoned"),
            Self::Scrubber(msg) => write!(f, "secret scrubber error: {msg}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Outcome returned by `PRAGMA wal_checkpoint(TRUNCATE)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointReport {
    /// `0` when the checkpoint completed unblocked; `1` when an active reader blocked it.
    pub busy: i32,
    /// Total frames present in the WAL file before checkpointing.
    pub log_frames: i32,
    /// Frames successfully copied back to the main database file.
    pub checkpointed_frames: i32,
}

/// Keyset pagination cursor for historical agent sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryCursor {
    /// Last seen `updated_at_ms` timestamp.
    pub updated_at_ms: i64,
    /// Tie-breaker agent identifier.
    pub id: String,
}

/// Runtime configuration for opening a [`StateStore`].
#[derive(Debug, Clone)]
pub struct StoreConfig {
    /// SQLite database file path (or `:memory:` for ephemeral tests).
    pub db_path: PathBuf,
    /// Bounded queue capacity for the background SQLite actor.
    pub command_channel_capacity: usize,
    /// Bounded ring buffer capacity for `tokio::sync::broadcast`.
    pub broadcast_capacity: usize,
    /// Maximum recent events retained per agent in memory.
    pub ring_buffer_per_agent: usize,
}

impl StoreConfig {
    /// Creates a configuration with safe bounded defaults targeting `db_path`.
    #[must_use]
    pub fn new(db_path: impl Into<PathBuf>) -> Self {
        Self {
            db_path: db_path.into(),
            command_channel_capacity: DEFAULT_COMMAND_CHANNEL_CAPACITY,
            broadcast_capacity: DEFAULT_BROADCAST_CAPACITY,
            ring_buffer_per_agent: DEFAULT_RING_BUFFER_PER_AGENT,
        }
    }
}

struct Registry {
    agents: HashMap<String, AgentNode>,
    recent_events: HashMap<String, VecDeque<NormalizedEvent>>,
    quotas: Vec<QuotaBucket>,
    ring_buffer_per_agent: usize,
}

impl Registry {
    fn new(ring_buffer_per_agent: usize) -> Self {
        Self {
            agents: HashMap::new(),
            recent_events: HashMap::new(),
            quotas: Vec::new(),
            ring_buffer_per_agent: ring_buffer_per_agent.max(1),
        }
    }

    fn apply_event(&mut self, event: &NormalizedEvent) {
        match &event.kind {
            EventKind::AgentUpserted { node } => {
                if let Some(existing) = self.agents.get_mut(&node.id) {
                    merge_agent_node(existing, node);
                } else {
                    self.agents.insert(node.id.clone(), (**node).clone());
                }
            }
            EventKind::QuotaUpdated { buckets } => {
                self.quotas = buckets.clone();
            }
            EventKind::StatusChanged { status, reason } => {
                if let Some(node) = self.agents.get_mut(&event.agent_id) {
                    node.status = *status;
                    node.updated_at_ms = node.updated_at_ms.max(event.timestamp_ms);
                    match status {
                        AgentStatus::BlockedAuth
                        | AgentStatus::OpenQuestion
                        | AgentStatus::Error => {
                            if let Some(r) = reason {
                                node.blocked_reason = Some(r.clone());
                            }
                        }
                        AgentStatus::Active
                        | AgentStatus::Idle
                        | AgentStatus::Completed
                        | AgentStatus::Stopped => {
                            node.blocked_reason = None;
                        }
                    }
                    match status {
                        AgentStatus::Completed | AgentStatus::Stopped => {
                            node.completed_at_ms = Some(event.timestamp_ms);
                            mark_open_tasks_done(&mut node.task_history, event.timestamp_ms);
                        }
                        AgentStatus::Active => {
                            node.completed_at_ms = None;
                        }
                        AgentStatus::Idle
                        | AgentStatus::BlockedAuth
                        | AgentStatus::OpenQuestion
                        | AgentStatus::Error => {}
                    }
                }
            }
            EventKind::StepsUpdated { steps } => {
                if let Some(node) = self.agents.get_mut(&event.agent_id) {
                    node.steps = steps.clone();
                    node.updated_at_ms = node.updated_at_ms.max(event.timestamp_ms);
                }
            }
            EventKind::ToolStarted { activity } => {
                if let Some(node) = self.agents.get_mut(&event.agent_id) {
                    node.current_tool = Some(activity.clone());
                    if let Some(path) = &activity.target_path {
                        node.current_file = Some(path.clone());
                    }
                    if let Some(url) = &activity.target_url {
                        node.current_url = Some(url.clone());
                    }
                    node.action_count = node.action_count.saturating_add(1);
                    node.updated_at_ms = node.updated_at_ms.max(event.timestamp_ms);
                }
            }
            EventKind::TokenUsageUpdated { usage } => {
                if let Some(node) = self.agents.get_mut(&event.agent_id) {
                    node.token_usage = *usage;
                    node.updated_at_ms = node.updated_at_ms.max(event.timestamp_ms);
                }
            }
            EventKind::AlertRaised { .. }
            | EventKind::AlertResolved { .. }
            | EventKind::LogLine { .. } => {}
        }

        let ring = self
            .recent_events
            .entry(event.agent_id.clone())
            .or_insert_with(|| VecDeque::with_capacity(self.ring_buffer_per_agent));
        if ring.len() >= self.ring_buffer_per_agent {
            let _ = ring.pop_front();
        }
        ring.push_back(event.clone());
    }
}

fn is_generic_antigravity_name(name: &str) -> bool {
    name.starts_with("Antigravity ")
}

fn merge_agent_node(existing: &mut AgentNode, incoming: &AgentNode) {
    if existing.parent_id.is_none() && incoming.parent_id.is_some() {
        existing.parent_id = incoming.parent_id.clone();
    }
    if existing.role == AgentRole::Coordinator && incoming.role != AgentRole::Coordinator {
        existing.role = incoming.role;
    }
    if (is_generic_antigravity_name(&existing.name) || existing.name.trim().is_empty())
        && !is_generic_antigravity_name(&incoming.name)
        && !incoming.name.trim().is_empty()
    {
        existing.name = incoming.name.clone();
    }

    existing.provider = incoming.provider.clone();
    existing.status = incoming.status;
    if incoming.current_task.is_some() {
        existing.current_task = incoming.current_task.clone();
    }
    if incoming.current_file.is_some() {
        existing.current_file = incoming.current_file.clone();
    }
    if incoming.current_url.is_some() {
        existing.current_url = incoming.current_url.clone();
    }
    match incoming.status {
        AgentStatus::BlockedAuth | AgentStatus::OpenQuestion | AgentStatus::Error => {
            if incoming.blocked_reason.is_some() {
                existing.blocked_reason = incoming.blocked_reason.clone();
            }
        }
        AgentStatus::Active | AgentStatus::Idle | AgentStatus::Completed | AgentStatus::Stopped => {
            existing.blocked_reason = None;
        }
    }
    if !incoming.steps.is_empty() {
        existing.steps = incoming.steps.clone();
    }
    if !incoming.task_history.is_empty()
        && (existing.task_history.is_empty()
            || incoming.task_history.len() >= existing.task_history.len())
    {
        let start = incoming.task_history.len().saturating_sub(30);
        existing.task_history = incoming.task_history[start..].to_vec();
    }
    existing.action_count = existing.action_count.max(incoming.action_count);
    if incoming.current_tool.is_some() {
        existing.current_tool = incoming.current_tool.clone();
    }
    if incoming.token_usage.total_tokens >= existing.token_usage.total_tokens {
        existing.token_usage = incoming.token_usage;
    } else {
        existing.token_usage.input_tokens = existing
            .token_usage
            .input_tokens
            .max(incoming.token_usage.input_tokens);
        existing.token_usage.output_tokens = existing
            .token_usage
            .output_tokens
            .max(incoming.token_usage.output_tokens);
        existing.token_usage.cached_tokens = existing
            .token_usage
            .cached_tokens
            .max(incoming.token_usage.cached_tokens);
    }
    if incoming.process.is_some() {
        existing.process = incoming.process.clone();
    }
    if existing.started_at_ms > 0 && incoming.started_at_ms > 0 {
        existing.started_at_ms = existing.started_at_ms.min(incoming.started_at_ms);
    } else if incoming.started_at_ms > 0 {
        existing.started_at_ms = incoming.started_at_ms;
    }
    existing.updated_at_ms = existing.updated_at_ms.max(incoming.updated_at_ms);
    match incoming.status {
        AgentStatus::Completed | AgentStatus::Stopped => {
            existing.completed_at_ms = incoming
                .completed_at_ms
                .or(existing.completed_at_ms)
                .or(Some(incoming.updated_at_ms));
            if let Some(done_at) = existing.completed_at_ms {
                mark_open_tasks_done(&mut existing.task_history, done_at);
            }
        }
        AgentStatus::Active => {
            existing.completed_at_ms = None;
        }
        AgentStatus::Idle
        | AgentStatus::BlockedAuth
        | AgentStatus::OpenQuestion
        | AgentStatus::Error => {}
    }
}

fn mark_open_tasks_done(tasks: &mut [crate::model::TaskRecord], completed_at_ms: i64) {
    for task in tasks {
        if task.status == StepStatus::InProgress {
            task.status = StepStatus::Done;
            task.completed_at_ms = Some(completed_at_ms);
        }
    }
}

struct EventInsertCmd {
    event: NormalizedEvent,
    payload_json: String,
    event_type: &'static str,
    reply: oneshot::Sender<Result<u64, StoreError>>,
}

enum DbCommand {
    InsertEvent(EventInsertCmd),
    UpsertSession {
        node: Box<AgentNode>,
        snapshot_json: String,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    UpsertAlert {
        alert: Alert,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    AckAlert {
        alert_id: String,
        ack_at_ms: i64,
        reply: oneshot::Sender<Result<bool, StoreError>>,
    },
    ResolveAlertsByRule {
        agent_id: String,
        rule_id: String,
        resolved_at_ms: i64,
        reason: String,
        reply: oneshot::Sender<Result<usize, StoreError>>,
    },
    ResolveOrphanedAlerts {
        now_ms: i64,
        reason: String,
        reply: oneshot::Sender<Result<usize, StoreError>>,
    },
    PruneAllProcessMonitorSessions {
        now_ms: i64,
        reason: String,
        reply: oneshot::Sender<Result<Vec<String>, StoreError>>,
    },
    PruneNonMatchingProcessSessions {
        allowed_names_lower: Vec<String>,
        now_ms: i64,
        reply: oneshot::Sender<Result<Vec<String>, StoreError>>,
    },
    GetSessionsByIds {
        ids: Vec<String>,
        reply: oneshot::Sender<Result<Vec<AgentNode>, StoreError>>,
    },
    ListChildrenByParent {
        parent_id: String,
        limit: usize,
        reply: oneshot::Sender<Result<Vec<AgentNode>, StoreError>>,
    },
    CountChildrenByParent {
        reply: oneshot::Sender<Result<HashMap<String, SubagentCounts>, StoreError>>,
    },
    ListAgentEvents {
        agent_id: String,
        limit: usize,
        reply: oneshot::Sender<Result<Vec<NormalizedEvent>, StoreError>>,
    },
    UpsertCanvasNode {
        state: CanvasNodeState,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    ListCanvasNodes {
        reply: oneshot::Sender<Result<Vec<CanvasNodeState>, StoreError>>,
    },
    AppendAudit {
        timestamp_ms: i64,
        actor: String,
        action: String,
        target: String,
        reason: String,
        outcome: String,
        reply: oneshot::Sender<Result<AuditEntry, StoreError>>,
    },
    PollEvents {
        since_seq: u64,
        limit: usize,
        reply: oneshot::Sender<Result<Vec<NormalizedEvent>, StoreError>>,
    },
    ListHistory {
        cursor: Option<HistoryCursor>,
        limit: usize,
        reply: oneshot::Sender<Result<Vec<AgentNode>, StoreError>>,
    },
    ListAlerts {
        only_unacked: bool,
        limit: usize,
        reply: oneshot::Sender<Result<Vec<Alert>, StoreError>>,
    },
    ListAuditLog {
        limit: usize,
        reply: oneshot::Sender<Result<Vec<AuditEntry>, StoreError>>,
    },
    PruneOldEvents {
        keep_latest: usize,
        reply: oneshot::Sender<Result<usize, StoreError>>,
    },
    Shutdown {
        reply: oneshot::Sender<Result<CheckpointReport, StoreError>>,
    },
}

/// Shared daemon state store combining a synchronous `RwLock` registry, bounded broadcast
/// stream, and a dedicated SQLite WAL writer/reader actor running on `spawn_blocking`.
pub struct StateStore {
    registry: Arc<RwLock<Registry>>,
    tx: mpsc::Sender<DbCommand>,
    broadcast_tx: broadcast::Sender<NormalizedEvent>,
    scrubber: Arc<SecretScrubber>,
    shutdown_token: CancellationToken,
    actor_handle: JoinHandle<()>,
}

impl StateStore {
    /// Opens SQLite in WAL mode, applies idempotent migrations, and spawns the actor task.
    pub fn open(
        config: StoreConfig,
        shutdown_token: CancellationToken,
    ) -> Result<Self, StoreError> {
        let scrubber =
            Arc::new(SecretScrubber::new().map_err(|err| StoreError::Scrubber(err.to_string()))?);
        let conn = open_and_init_connection(&config.db_path)?;

        let (tx, rx) = mpsc::channel(config.command_channel_capacity.max(1));
        let (broadcast_tx, _) = broadcast::channel(config.broadcast_capacity.max(1));
        let registry = Arc::new(RwLock::new(Registry::new(config.ring_buffer_per_agent)));

        let actor_handle = tokio::task::spawn_blocking(move || run_db_actor(conn, rx));

        Ok(Self {
            registry,
            tx,
            broadcast_tx,
            scrubber,
            shutdown_token,
            actor_handle,
        })
    }

    /// Subscribes to live scrubbed events emitted over the bounded broadcast ring buffer.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<NormalizedEvent> {
        self.broadcast_tx.subscribe()
    }

    /// Scrubs, persists (assigning a monotonic `seq`), updates the live registry, and broadcasts
    /// a normalized event.
    pub async fn record_event(
        &self,
        mut event: NormalizedEvent,
    ) -> Result<NormalizedEvent, StoreError> {
        scrub_event(&self.scrubber, &mut event);
        let event_type = event_kind_label(&event.kind);
        let payload_json = serde_json::to_string(&event)
            .map_err(|err| StoreError::Serialization(err.to_string()))?;

        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::InsertEvent(EventInsertCmd {
                event: event.clone(),
                payload_json,
                event_type,
                reply,
            }))
            .await
            .map_err(|_| StoreError::ActorClosed)?;

        let assigned_seq = rx.await.map_err(|_| StoreError::ActorClosed)??;
        event.seq = assigned_seq;

        self.with_registry_write(|reg| reg.apply_event(&event))?;
        let _ = self.broadcast_tx.send(event.clone());
        Ok(event)
    }

    /// Scrubs and persists an agent session snapshot, also refreshing the live registry.
    pub async fn upsert_agent(&self, mut node: AgentNode) -> Result<(), StoreError> {
        scrub_agent_node(&self.scrubber, &mut node);
        let snapshot_json = serde_json::to_string(&node)
            .map_err(|err| StoreError::Serialization(err.to_string()))?;

        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::UpsertSession {
                node: Box::new(node.clone()),
                snapshot_json,
                reply,
            })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        rx.await.map_err(|_| StoreError::ActorClosed)??;

        self.with_registry_write(|reg| {
            reg.agents.insert(node.id.clone(), node);
        })
    }

    /// Scrubs and persists an alert record.
    pub async fn raise_alert(&self, mut alert: Alert) -> Result<(), StoreError> {
        scrub_alert(&self.scrubber, &mut alert);
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::UpsertAlert { alert, reply })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        rx.await.map_err(|_| StoreError::ActorClosed)?
    }

    /// Marks an alert as acknowledged; returns `true` if a row was updated.
    pub async fn ack_alert(&self, alert_id: &str, ack_at_ms: i64) -> Result<bool, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::AckAlert {
                alert_id: alert_id.to_owned(),
                ack_at_ms,
                reply,
            })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        rx.await.map_err(|_| StoreError::ActorClosed)?
    }

    /// Marks all open alerts matching `(agent_id, rule_id)` as resolved with `reason`; returns
    /// the number of updated rows.
    pub async fn resolve_alerts_by_rule(
        &self,
        agent_id: &str,
        rule_id: &str,
        resolved_at_ms: i64,
        reason: &str,
    ) -> Result<usize, StoreError> {
        let clean_reason = self.scrubber.scrub_text(reason);
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::ResolveAlertsByRule {
                agent_id: agent_id.to_owned(),
                rule_id: rule_id.to_owned(),
                resolved_at_ms,
                reason: clean_reason,
                reply,
            })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        rx.await.map_err(|_| StoreError::ActorClosed)?
    }

    /// Auto-resolves open alerts whose `agent_id` no longer exists in `agent_sessions`.
    pub async fn resolve_orphaned_alerts(&self, now_ms: i64) -> Result<usize, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::ResolveOrphanedAlerts {
                now_ms,
                reason: "Sesión de agente inexistente o archivada".to_owned(),
                reply,
            })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        rx.await.map_err(|_| StoreError::ActorClosed)?
    }

    /// Removes ALL persisted `process_monitor` sessions from `agent_sessions`, resolves their open
    /// alerts with a descriptive reason, and evicts them from the live registry. Never touches
    /// `audit_log`.
    pub async fn prune_all_process_monitor_sessions(
        &self,
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::PruneAllProcessMonitorSessions {
                now_ms,
                reason: "Proceso del SO excluido del registro de agentes".to_owned(),
                reply,
            })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        let deleted_ids = rx.await.map_err(|_| StoreError::ActorClosed)??;
        let removed_count = deleted_ids.len();
        if !deleted_ids.is_empty() {
            self.with_registry_write(|reg| {
                for id in &deleted_ids {
                    let _ = reg.agents.remove(id);
                }
            })?;
        }
        Ok(removed_count)
    }

    /// Lists child subagents linked to `parent_id` (excluding `process_monitor`), newest first.
    pub async fn list_children_by_parent(
        &self,
        parent_id: &str,
        limit: usize,
    ) -> Result<Vec<AgentNode>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::ListChildrenByParent {
                parent_id: parent_id.to_owned(),
                limit: limit.clamp(1, 100),
                reply,
            })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        rx.await.map_err(|_| StoreError::ActorClosed)?
    }

    /// Returns `(total, completed)` child subagent counts grouped by `parent_id`
    /// (excluding `process_monitor`).
    pub async fn count_children_by_parent(
        &self,
    ) -> Result<HashMap<String, SubagentCounts>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::CountChildrenByParent { reply })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        rx.await.map_err(|_| StoreError::ActorClosed)?
    }

    /// Fetches the most recent persisted events for `agent_id` in chronological (ascending) order.
    pub async fn list_agent_events_persisted(
        &self,
        agent_id: &str,
        limit: usize,
    ) -> Result<Vec<NormalizedEvent>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::ListAgentEvents {
                agent_id: agent_id.to_owned(),
                limit: limit.clamp(1, 200),
                reply,
            })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        rx.await.map_err(|_| StoreError::ActorClosed)?
    }

    /// Removes persisted `process_monitor` sessions whose executable name is not in
    /// `allowed_process_names`, resolves their open alerts, and evicts them from the live
    /// registry. Never touches `audit_log`.
    pub async fn prune_non_matching_process_sessions(
        &self,
        allowed_process_names: &[String],
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        let allowed_names_lower = allowed_process_names
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::PruneNonMatchingProcessSessions {
                allowed_names_lower,
                now_ms,
                reply,
            })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        let deleted_ids = rx.await.map_err(|_| StoreError::ActorClosed)??;
        let removed_count = deleted_ids.len();
        if !deleted_ids.is_empty() {
            self.with_registry_write(|reg| {
                for id in &deleted_ids {
                    let _ = reg.agents.remove(id);
                }
            })?;
        }
        Ok(removed_count)
    }

    /// Fetches persisted agent session snapshots by ID (capped at 500 IDs).
    pub async fn get_sessions_by_ids(&self, ids: &[String]) -> Result<Vec<AgentNode>, StoreError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let capped = ids.iter().take(500).cloned().collect();
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::GetSessionsByIds { ids: capped, reply })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        rx.await.map_err(|_| StoreError::ActorClosed)?
    }

    /// Persists canvas coordinates and pin/hide flags for an agent card.
    pub async fn upsert_canvas_node(&self, state: CanvasNodeState) -> Result<(), StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::UpsertCanvasNode { state, reply })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        rx.await.map_err(|_| StoreError::ActorClosed)?
    }

    /// Returns all persisted canvas node layout records.
    pub async fn list_canvas_nodes(&self) -> Result<Vec<CanvasNodeState>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::ListCanvasNodes { reply })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        rx.await.map_err(|_| StoreError::ActorClosed)?
    }

    /// Scrubs and appends an immutable entry to `audit_log`.
    pub async fn append_audit(
        &self,
        timestamp_ms: i64,
        actor: &str,
        action: &str,
        target: &str,
        reason: &str,
        outcome: &str,
    ) -> Result<AuditEntry, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::AppendAudit {
                timestamp_ms,
                actor: self.scrubber.scrub_text(actor),
                action: self.scrubber.scrub_text(action),
                target: self.scrubber.scrub_text(target),
                reason: self.scrubber.scrub_text(reason),
                outcome: self.scrubber.scrub_text(outcome),
                reply,
            })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        rx.await.map_err(|_| StoreError::ActorClosed)?
    }

    /// Polls persisted normalized events strictly after `since_seq` in ascending order.
    pub async fn poll_events(
        &self,
        since_seq: u64,
        limit: usize,
    ) -> Result<Vec<NormalizedEvent>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::PollEvents {
                since_seq,
                limit: limit.max(1),
                reply,
            })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        rx.await.map_err(|_| StoreError::ActorClosed)?
    }

    /// Lists historical agent sessions using O(1) keyset pagination on `(updated_at_ms, id)`.
    pub async fn list_history(
        &self,
        cursor: Option<HistoryCursor>,
        limit: usize,
    ) -> Result<Vec<AgentNode>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::ListHistory {
                cursor,
                limit: limit.max(1),
                reply,
            })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        rx.await.map_err(|_| StoreError::ActorClosed)?
    }

    /// Lists alerts ordered newest-first, optionally restricted to unacknowledged entries.
    pub async fn list_alerts(
        &self,
        only_unacked: bool,
        limit: usize,
    ) -> Result<Vec<Alert>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::ListAlerts {
                only_unacked,
                limit: limit.max(1),
                reply,
            })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        rx.await.map_err(|_| StoreError::ActorClosed)?
    }

    /// Lists the most recent append-only audit records.
    pub async fn list_audit_log(&self, limit: usize) -> Result<Vec<AuditEntry>, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::ListAuditLog {
                limit: limit.max(1),
                reply,
            })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        rx.await.map_err(|_| StoreError::ActorClosed)?
    }

    /// Trims old rows from `events` keeping only `keep_latest` most recent entries.
    /// Never modifies `audit_log`.
    pub async fn prune_old_events(&self, keep_latest: usize) -> Result<usize, StoreError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(DbCommand::PruneOldEvents { keep_latest, reply })
            .await
            .map_err(|_| StoreError::ActorClosed)?;
        rx.await.map_err(|_| StoreError::ActorClosed)?
    }

    /// Returns a snapshot of live agents currently tracked in memory.
    pub fn list_live_agents(&self) -> Result<Vec<AgentNode>, StoreError> {
        self.with_registry_read(|reg| reg.agents.values().cloned().collect())
    }

    /// Returns recent scrubbed events buffered for `agent_id`.
    pub fn recent_agent_events(&self, agent_id: &str) -> Result<Vec<NormalizedEvent>, StoreError> {
        self.with_registry_read(|reg| {
            reg.recent_events
                .get(agent_id)
                .map(|ring| ring.iter().cloned().collect())
                .unwrap_or_default()
        })
    }

    /// Returns the latest account-level quota buckets stored in memory.
    pub fn current_quotas(&self) -> Result<Vec<QuotaBucket>, StoreError> {
        self.with_registry_read(|reg| reg.quotas.clone())
    }

    /// Requests an orderly shutdown: cancels token, optimizes query planner, runs
    /// `PRAGMA wal_checkpoint(TRUNCATE)`, and awaits the actor task.
    pub async fn shutdown(self) -> Result<CheckpointReport, StoreError> {
        self.shutdown_token.cancel();
        let (reply, rx) = oneshot::channel();
        let _ = self.tx.send(DbCommand::Shutdown { reply }).await;
        let report = rx.await.map_err(|_| StoreError::ActorClosed)??;
        let _ = self.actor_handle.await;
        Ok(report)
    }

    fn with_registry_read<R>(&self, f: impl FnOnce(&Registry) -> R) -> Result<R, StoreError> {
        let guard = self.registry.read().map_err(|_| StoreError::LockPoisoned)?;
        Ok(f(&guard))
    }

    fn with_registry_write<R>(&self, f: impl FnOnce(&mut Registry) -> R) -> Result<R, StoreError> {
        let mut guard = self
            .registry
            .write()
            .map_err(|_| StoreError::LockPoisoned)?;
        Ok(f(&mut guard))
    }
}

fn open_and_init_connection(db_path: &PathBuf) -> Result<Connection, StoreError> {
    let conn = if db_path.as_os_str() == ":memory:" {
        Connection::open_in_memory()
    } else {
        Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )
    }
    .map_err(|err| StoreError::Database(err.to_string()))?;

    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|err| StoreError::Database(err.to_string()))?;

    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA wal_autocheckpoint = 500;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = -16000;",
    )
    .map_err(|err| StoreError::Database(err.to_string()))?;

    let current_version: i32 = conn
        .query_row("PRAGMA user_version;", [], |row| row.get(0))
        .map_err(|err| StoreError::Database(err.to_string()))?;

    if current_version < SCHEMA_VERSION {
        conn.execute_batch(
            "BEGIN IMMEDIATE;
             CREATE TABLE IF NOT EXISTS events (
                 seq          INTEGER PRIMARY KEY AUTOINCREMENT,
                 timestamp_ms INTEGER NOT NULL,
                 agent_id     TEXT NOT NULL,
                 event_type   TEXT NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_events_agent_seq
                 ON events (agent_id, seq);

             CREATE TABLE IF NOT EXISTS agent_sessions (
                 id              TEXT PRIMARY KEY,
                 parent_id       TEXT,
                 name            TEXT NOT NULL,
                 role            TEXT NOT NULL,
                 provider        TEXT NOT NULL,
                 status          TEXT NOT NULL,
                 updated_at_ms   INTEGER NOT NULL,
                 completed_at_ms INTEGER,
                 snapshot_json   TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_sessions_updated_id
                 ON agent_sessions (updated_at_ms DESC, id DESC);
             CREATE INDEX IF NOT EXISTS idx_sessions_status_updated
                 ON agent_sessions (status, updated_at_ms DESC, id DESC);

             CREATE TABLE IF NOT EXISTS alerts (
                 id                 TEXT PRIMARY KEY,
                 agent_id           TEXT,
                 rule_id            TEXT NOT NULL,
                 severity           TEXT NOT NULL,
                 title              TEXT NOT NULL,
                 detail             TEXT NOT NULL,
                 created_at_ms      INTEGER NOT NULL,
                 acknowledged       INTEGER NOT NULL DEFAULT 0,
                 acknowledged_at_ms INTEGER,
                 resolved           INTEGER NOT NULL DEFAULT 0,
                 resolved_at_ms     INTEGER,
                 resolution_reason  TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_alerts_ack_created_id
                 ON alerts (acknowledged, created_at_ms DESC, id DESC);

             CREATE TABLE IF NOT EXISTS canvas_layout (
                 agent_id      TEXT PRIMARY KEY,
                 x             REAL NOT NULL,
                 y             REAL NOT NULL,
                 pinned        INTEGER NOT NULL DEFAULT 0,
                 hidden        INTEGER NOT NULL DEFAULT 0,
                 updated_at_ms INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS audit_log (
                 seq          INTEGER PRIMARY KEY AUTOINCREMENT,
                 timestamp_ms INTEGER NOT NULL,
                 actor        TEXT NOT NULL,
                 action       TEXT NOT NULL,
                 target       TEXT NOT NULL,
                 reason       TEXT NOT NULL,
                 outcome      TEXT NOT NULL
             );
             CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
             BEFORE UPDATE ON audit_log
             FOR EACH ROW
             BEGIN
                 SELECT RAISE(ABORT, 'audit_log is append-only: UPDATE forbidden');
             END;
             CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
             BEFORE DELETE ON audit_log
             FOR EACH ROW
             BEGIN
                 SELECT RAISE(ABORT, 'audit_log is append-only: DELETE forbidden');
             END;

             COMMIT;",
        )
        .map_err(|err| StoreError::Database(err.to_string()))?;

        // Idempotent v1 -> v2 upgrade for existing databases whose `alerts` table predates
        // `resolved`, `resolved_at_ms`, and `resolution_reason`. Must succeed before bumping
        // `PRAGMA user_version` so a failed ALTER TABLE is retried on the next open.
        ensure_alerts_v2_columns(&conn)?;
        conn.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))
            .map_err(|err| StoreError::Database(err.to_string()))?;
    }

    Ok(conn)
}

fn truncate_wal_checkpoint(conn: &Connection) -> Result<CheckpointReport, StoreError> {
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |row| {
        Ok(CheckpointReport {
            busy: row.get(0)?,
            log_frames: row.get(1)?,
            checkpointed_frames: row.get(2)?,
        })
    })
    .map_err(|err| StoreError::Database(err.to_string()))
}

fn run_db_actor(conn: Connection, mut rx: mpsc::Receiver<DbCommand>) {
    let mut deferred: Option<DbCommand> = None;

    loop {
        let cmd = if let Some(pending) = deferred.take() {
            pending
        } else if let Some(next) = rx.blocking_recv() {
            next
        } else {
            break;
        };

        match cmd {
            DbCommand::InsertEvent(first) => {
                let mut batch = Vec::with_capacity(MAX_EVENT_BATCH_SIZE);
                batch.push(first);
                while batch.len() < MAX_EVENT_BATCH_SIZE {
                    match rx.try_recv() {
                        Ok(DbCommand::InsertEvent(more)) => batch.push(more),
                        Ok(other) => {
                            deferred = Some(other);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                flush_event_batch(&conn, batch);
            }
            DbCommand::Shutdown { reply } => {
                let _ = conn.execute_batch("PRAGMA optimize;");
                let res = truncate_wal_checkpoint(&conn);
                if let Ok(report) = &res
                    && report.busy != 0
                {
                    warn!(
                        busy = report.busy,
                        log_frames = report.log_frames,
                        checkpointed = report.checkpointed_frames,
                        "WAL checkpoint(TRUNCATE) blocked by active reader on shutdown"
                    );
                }
                let _ = reply.send(res);
                break;
            }
            other => execute_single_command(&conn, other),
        }
    }
}

fn flush_event_batch(conn: &Connection, batch: Vec<EventInsertCmd>) {
    if let Err(err) = conn.execute_batch("BEGIN IMMEDIATE;") {
        let msg = StoreError::Database(err.to_string());
        for item in batch {
            let _ = item.reply.send(Err(msg.clone()));
        }
        return;
    }

    let mut results = Vec::with_capacity(batch.len());
    let mut failed = false;

    for item in &batch {
        if failed {
            results.push(Err(StoreError::Database(
                "batch rolled back due to prior failure".to_owned(),
            )));
            continue;
        }
        match conn.execute(
            "INSERT INTO events (timestamp_ms, agent_id, event_type, payload_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                item.event.timestamp_ms,
                item.event.agent_id,
                item.event_type,
                item.payload_json
            ],
        ) {
            Ok(_) => {
                let seq = u64::try_from(conn.last_insert_rowid()).unwrap_or(0);
                results.push(Ok(seq));
            }
            Err(err) => {
                failed = true;
                results.push(Err(StoreError::Database(err.to_string())));
            }
        }
    }

    if failed {
        let _ = conn.execute_batch("ROLLBACK;");
        for res in &mut results {
            if res.is_ok() {
                *res = Err(StoreError::Database(
                    "batch rolled back due to another item failing".to_owned(),
                ));
            }
        }
    } else if let Err(err) = conn.execute_batch("COMMIT;") {
        let msg = StoreError::Database(err.to_string());
        for item in batch {
            let _ = item.reply.send(Err(msg.clone()));
        }
        return;
    }

    for (item, res) in batch.into_iter().zip(results) {
        let _ = item.reply.send(res);
    }
}

fn execute_single_command(conn: &Connection, cmd: DbCommand) {
    match cmd {
        DbCommand::UpsertSession {
            node,
            snapshot_json,
            reply,
        } => {
            let role = serde_json::to_string(&node.role).unwrap_or_default();
            let provider = serde_json::to_string(&node.provider).unwrap_or_default();
            let status = serde_json::to_string(&node.status).unwrap_or_default();
            let res = conn
                .execute(
                    "INSERT INTO agent_sessions
                     (id, parent_id, name, role, provider, status, updated_at_ms, completed_at_ms, snapshot_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT(id) DO UPDATE SET
                       parent_id = excluded.parent_id,
                       name = excluded.name,
                       role = excluded.role,
                       provider = excluded.provider,
                       status = excluded.status,
                       updated_at_ms = excluded.updated_at_ms,
                       completed_at_ms = excluded.completed_at_ms,
                       snapshot_json = excluded.snapshot_json",
                    params![
                        node.id,
                        node.parent_id,
                        node.name,
                        role,
                        provider,
                        status,
                        node.updated_at_ms,
                        node.completed_at_ms,
                        snapshot_json
                    ],
                )
                .map(|_| ())
                .map_err(|err| StoreError::Database(err.to_string()));
            let _ = reply.send(res);
        }
        DbCommand::UpsertAlert { alert, reply } => {
            let severity = serde_json::to_string(&alert.severity).unwrap_or_default();
            let res = conn
                .execute(
                    "INSERT INTO alerts
                     (id, agent_id, rule_id, severity, title, detail, created_at_ms, acknowledged, acknowledged_at_ms, resolved, resolved_at_ms, resolution_reason)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                     ON CONFLICT(id) DO UPDATE SET
                       severity = excluded.severity,
                       title = excluded.title,
                       detail = excluded.detail,
                       acknowledged = excluded.acknowledged,
                       acknowledged_at_ms = excluded.acknowledged_at_ms,
                       resolved = excluded.resolved,
                       resolved_at_ms = excluded.resolved_at_ms,
                       resolution_reason = excluded.resolution_reason",
                    params![
                        alert.id,
                        alert.agent_id,
                        alert.rule_id,
                        severity,
                        alert.title,
                        alert.detail,
                        alert.created_at_ms,
                        i32::from(alert.acknowledged),
                        alert.acknowledged_at_ms,
                        i32::from(alert.resolved),
                        alert.resolved_at_ms,
                        alert.resolution_reason
                    ],
                )
                .map(|_| ())
                .map_err(|err| StoreError::Database(err.to_string()));
            let _ = reply.send(res);
        }
        DbCommand::AckAlert {
            alert_id,
            ack_at_ms,
            reply,
        } => {
            let res = conn
                .execute(
                    "UPDATE alerts SET acknowledged = 1, acknowledged_at_ms = ?1 WHERE id = ?2",
                    params![ack_at_ms, alert_id],
                )
                .map(|changed| changed > 0)
                .map_err(|err| StoreError::Database(err.to_string()));
            let _ = reply.send(res);
        }
        DbCommand::ResolveAlertsByRule {
            agent_id,
            rule_id,
            resolved_at_ms,
            reason,
            reply,
        } => {
            let res = conn
                .execute(
                    "UPDATE alerts
                     SET resolved = 1,
                         resolved_at_ms = ?1,
                         resolution_reason = ?2,
                         acknowledged = 1,
                         acknowledged_at_ms = COALESCE(acknowledged_at_ms, ?1)
                     WHERE agent_id = ?3 AND rule_id = ?4 AND resolved = 0 AND acknowledged = 0",
                    params![resolved_at_ms, reason, agent_id, rule_id],
                )
                .map_err(|err| StoreError::Database(err.to_string()));
            let _ = reply.send(res);
        }
        DbCommand::ResolveOrphanedAlerts {
            now_ms,
            reason,
            reply,
        } => {
            let res = conn
                .execute(
                    "UPDATE alerts
                     SET resolved = 1,
                         resolved_at_ms = ?1,
                         resolution_reason = ?2,
                         acknowledged = 1,
                         acknowledged_at_ms = COALESCE(acknowledged_at_ms, ?1)
                     WHERE resolved = 0
                       AND acknowledged = 0
                       AND agent_id IS NOT NULL
                       AND agent_id NOT IN (SELECT id FROM agent_sessions)",
                    params![now_ms, reason],
                )
                .map_err(|err| StoreError::Database(err.to_string()));
            let _ = reply.send(res);
        }
        DbCommand::PruneAllProcessMonitorSessions {
            now_ms,
            reason,
            reply,
        } => {
            let _ = reply.send(prune_all_process_monitor_sessions_sql(
                conn, now_ms, &reason,
            ));
        }
        DbCommand::ListChildrenByParent {
            parent_id,
            limit,
            reply,
        } => {
            let _ = reply.send(query_children_by_parent(conn, &parent_id, limit));
        }
        DbCommand::CountChildrenByParent { reply } => {
            let _ = reply.send(count_children_by_parent_sql(conn));
        }
        DbCommand::ListAgentEvents {
            agent_id,
            limit,
            reply,
        } => {
            let _ = reply.send(query_agent_events(conn, &agent_id, limit));
        }
        DbCommand::PruneNonMatchingProcessSessions {
            allowed_names_lower,
            now_ms,
            reply,
        } => {
            let _ = reply.send(prune_non_matching_process_sessions_sql(
                conn,
                &allowed_names_lower,
                now_ms,
            ));
        }
        DbCommand::GetSessionsByIds { ids, reply } => {
            let _ = reply.send(query_sessions_by_ids(conn, &ids));
        }
        DbCommand::UpsertCanvasNode { state, reply } => {
            let res = conn
                .execute(
                    "INSERT INTO canvas_layout (agent_id, x, y, pinned, hidden, updated_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(agent_id) DO UPDATE SET
                       x = excluded.x,
                       y = excluded.y,
                       pinned = excluded.pinned,
                       hidden = excluded.hidden,
                       updated_at_ms = excluded.updated_at_ms",
                    params![
                        state.agent_id,
                        state.x,
                        state.y,
                        i32::from(state.pinned),
                        i32::from(state.hidden),
                        state.updated_at_ms
                    ],
                )
                .map(|_| ())
                .map_err(|err| StoreError::Database(err.to_string()));
            let _ = reply.send(res);
        }
        DbCommand::ListCanvasNodes { reply } => {
            let _ = reply.send(query_canvas_nodes(conn));
        }
        DbCommand::AppendAudit {
            timestamp_ms,
            actor,
            action,
            target,
            reason,
            outcome,
            reply,
        } => {
            let res = conn
                .execute(
                    "INSERT INTO audit_log (timestamp_ms, actor, action, target, reason, outcome)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![timestamp_ms, actor, action, target, reason, outcome],
                )
                .map(|_| AuditEntry {
                    seq: u64::try_from(conn.last_insert_rowid()).unwrap_or(0),
                    timestamp_ms,
                    actor,
                    action,
                    target,
                    reason,
                    outcome,
                })
                .map_err(|err| StoreError::Database(err.to_string()));
            let _ = reply.send(res);
        }
        DbCommand::PollEvents {
            since_seq,
            limit,
            reply,
        } => {
            let _ = reply.send(query_events(conn, since_seq, limit));
        }
        DbCommand::ListHistory {
            cursor,
            limit,
            reply,
        } => {
            let _ = reply.send(query_history(conn, cursor, limit));
        }
        DbCommand::ListAlerts {
            only_unacked,
            limit,
            reply,
        } => {
            let _ = reply.send(query_alerts(conn, only_unacked, limit));
        }
        DbCommand::ListAuditLog { limit, reply } => {
            let _ = reply.send(query_audit_log(conn, limit));
        }
        DbCommand::PruneOldEvents { keep_latest, reply } => {
            let res = prune_events_sql(conn, keep_latest);
            let _ = reply.send(res);
        }
        DbCommand::InsertEvent(_) | DbCommand::Shutdown { .. } => {}
    }
}

fn query_canvas_nodes(conn: &Connection) -> Result<Vec<CanvasNodeState>, StoreError> {
    let mut stmt = conn
        .prepare("SELECT agent_id, x, y, pinned, hidden, updated_at_ms FROM canvas_layout")
        .map_err(|err| StoreError::Database(err.to_string()))?;
    let rows = stmt
        .query_map([], |row| {
            Ok(CanvasNodeState {
                agent_id: row.get(0)?,
                x: row.get(1)?,
                y: row.get(2)?,
                pinned: row.get::<_, i32>(3)? != 0,
                hidden: row.get::<_, i32>(4)? != 0,
                updated_at_ms: row.get(5)?,
            })
        })
        .map_err(|err| StoreError::Database(err.to_string()))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|err| StoreError::Database(err.to_string()))
}

fn query_events(
    conn: &Connection,
    since_seq: u64,
    limit: usize,
) -> Result<Vec<NormalizedEvent>, StoreError> {
    let since_i64 = i64::try_from(since_seq).unwrap_or(i64::MAX);
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn
        .prepare(
            "SELECT seq, payload_json FROM events
             WHERE seq > ?1
             ORDER BY seq ASC
             LIMIT ?2",
        )
        .map_err(|err| StoreError::Database(err.to_string()))?;
    let rows = stmt
        .query_map(params![since_i64, limit_i64], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|err| StoreError::Database(err.to_string()))?;

    let mut out = Vec::new();
    for item in rows {
        let (seq_i64, json) = item.map_err(|err| StoreError::Database(err.to_string()))?;
        let mut event: NormalizedEvent = serde_json::from_str(&json)
            .map_err(|err| StoreError::Serialization(err.to_string()))?;
        event.seq = u64::try_from(seq_i64).unwrap_or(0);
        out.push(event);
    }
    Ok(out)
}

fn query_history(
    conn: &Connection,
    cursor: Option<HistoryCursor>,
    limit: usize,
) -> Result<Vec<AgentNode>, StoreError> {
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let proc_provider = serde_json::to_string(&ProviderKind::ProcessMonitor)
        .map_err(|err| StoreError::Serialization(err.to_string()))?;
    let jsons: Vec<String> = match cursor {
        None => {
            let mut stmt = conn
                .prepare(
                    "SELECT snapshot_json FROM agent_sessions
                     WHERE provider != ?1
                     ORDER BY updated_at_ms DESC, id DESC
                     LIMIT ?2",
                )
                .map_err(|err| StoreError::Database(err.to_string()))?;
            let rows = stmt
                .query_map(params![proc_provider, limit_i64], |row| {
                    row.get::<_, String>(0)
                })
                .map_err(|err| StoreError::Database(err.to_string()))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|err| StoreError::Database(err.to_string()))?
        }
        Some(cur) => {
            let mut stmt = conn
                .prepare(
                    "SELECT snapshot_json FROM agent_sessions
                     WHERE provider != ?1 AND (updated_at_ms, id) < (?2, ?3)
                     ORDER BY updated_at_ms DESC, id DESC
                     LIMIT ?4",
                )
                .map_err(|err| StoreError::Database(err.to_string()))?;
            let rows = stmt
                .query_map(
                    params![proc_provider, cur.updated_at_ms, cur.id, limit_i64],
                    |row| row.get::<_, String>(0),
                )
                .map_err(|err| StoreError::Database(err.to_string()))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|err| StoreError::Database(err.to_string()))?
        }
    };

    jsons
        .into_iter()
        .map(|raw| {
            serde_json::from_str::<AgentNode>(&raw)
                .map_err(|err| StoreError::Serialization(err.to_string()))
        })
        .collect()
}

fn ensure_alerts_v2_columns(conn: &Connection) -> Result<(), StoreError> {
    let existing_cols: HashSet<String> = {
        let mut stmt = conn
            .prepare("PRAGMA table_info(alerts);")
            .map_err(|err| StoreError::Database(err.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|err| StoreError::Database(err.to_string()))?;
        rows.collect::<Result<HashSet<_>, _>>()
            .map_err(|err| StoreError::Database(err.to_string()))?
    };

    for (col, ddl) in [
        (
            "resolved",
            "ALTER TABLE alerts ADD COLUMN resolved INTEGER NOT NULL DEFAULT 0;",
        ),
        (
            "resolved_at_ms",
            "ALTER TABLE alerts ADD COLUMN resolved_at_ms INTEGER;",
        ),
        (
            "resolution_reason",
            "ALTER TABLE alerts ADD COLUMN resolution_reason TEXT;",
        ),
    ] {
        if !existing_cols.contains(col) {
            conn.execute_batch(ddl)
                .map_err(|err| StoreError::Database(err.to_string()))?;
        }
    }
    Ok(())
}

fn query_alerts(
    conn: &Connection,
    only_unacked: bool,
    limit: usize,
) -> Result<Vec<Alert>, StoreError> {
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = if only_unacked {
        "SELECT id, agent_id, rule_id, severity, title, detail, created_at_ms, acknowledged, acknowledged_at_ms, resolved, resolved_at_ms, resolution_reason
         FROM alerts
         WHERE acknowledged = 0 AND resolved = 0
         ORDER BY created_at_ms DESC, id DESC
         LIMIT ?1"
    } else {
        "SELECT id, agent_id, rule_id, severity, title, detail, created_at_ms, acknowledged, acknowledged_at_ms, resolved, resolved_at_ms, resolution_reason
         FROM alerts
         ORDER BY created_at_ms DESC, id DESC
         LIMIT ?1"
    };
    let mut stmt = conn
        .prepare(sql)
        .map_err(|err| StoreError::Database(err.to_string()))?;
    let rows = stmt
        .query_map(params![limit_i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i32>(7)? != 0,
                row.get::<_, Option<i64>>(8)?,
                row.get::<_, i32>(9)? != 0,
                row.get::<_, Option<i64>>(10)?,
                row.get::<_, Option<String>>(11)?,
            ))
        })
        .map_err(|err| StoreError::Database(err.to_string()))?;

    let mut out = Vec::new();
    for item in rows {
        let (
            id,
            agent_id,
            rule_id,
            sev_json,
            title,
            detail,
            created_at_ms,
            acknowledged,
            acknowledged_at_ms,
            resolved,
            resolved_at_ms,
            resolution_reason,
        ) = item.map_err(|err| StoreError::Database(err.to_string()))?;
        let severity = serde_json::from_str(&sev_json)
            .map_err(|err| StoreError::Serialization(err.to_string()))?;
        out.push(Alert {
            id,
            agent_id,
            rule_id,
            severity,
            title,
            detail,
            created_at_ms,
            acknowledged,
            acknowledged_at_ms,
            resolved,
            resolved_at_ms,
            resolution_reason,
        });
    }
    Ok(out)
}

fn query_audit_log(conn: &Connection, limit: usize) -> Result<Vec<AuditEntry>, StoreError> {
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn
        .prepare(
            "SELECT seq, timestamp_ms, actor, action, target, reason, outcome
             FROM audit_log
             ORDER BY seq DESC
             LIMIT ?1",
        )
        .map_err(|err| StoreError::Database(err.to_string()))?;
    let rows = stmt
        .query_map(params![limit_i64], |row| {
            Ok(AuditEntry {
                seq: u64::try_from(row.get::<_, i64>(0)?).unwrap_or(0),
                timestamp_ms: row.get(1)?,
                actor: row.get(2)?,
                action: row.get(3)?,
                target: row.get(4)?,
                reason: row.get(5)?,
                outcome: row.get(6)?,
            })
        })
        .map_err(|err| StoreError::Database(err.to_string()))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|err| StoreError::Database(err.to_string()))
}

fn prune_all_process_monitor_sessions_sql(
    conn: &Connection,
    now_ms: i64,
    reason: &str,
) -> Result<Vec<String>, StoreError> {
    let proc_provider = serde_json::to_string(&ProviderKind::ProcessMonitor)
        .map_err(|err| StoreError::Serialization(err.to_string()))?;

    let to_delete: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT id FROM agent_sessions WHERE provider = ?1")
            .map_err(|err| StoreError::Database(err.to_string()))?;
        let rows = stmt
            .query_map(params![proc_provider], |row| row.get::<_, String>(0))
            .map_err(|err| StoreError::Database(err.to_string()))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|err| StoreError::Database(err.to_string()))?
    };

    if to_delete.is_empty() {
        return Ok(Vec::new());
    }

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|err| StoreError::Database(err.to_string()))?;
    for id in &to_delete {
        let step_res = conn
            .execute("DELETE FROM agent_sessions WHERE id = ?1", params![id])
            .and_then(|_| {
                conn.execute(
                    "UPDATE alerts
                     SET resolved = 1,
                         resolved_at_ms = ?1,
                         resolution_reason = ?2,
                         acknowledged = 1,
                         acknowledged_at_ms = COALESCE(acknowledged_at_ms, ?1)
                     WHERE agent_id = ?3 AND resolved = 0 AND acknowledged = 0",
                    params![now_ms, reason, id],
                )
            });
        if let Err(err) = step_res {
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(StoreError::Database(err.to_string()));
        }
    }
    conn.execute_batch("COMMIT;")
        .map_err(|err| StoreError::Database(err.to_string()))?;
    Ok(to_delete)
}

fn query_children_by_parent(
    conn: &Connection,
    parent_id: &str,
    limit: usize,
) -> Result<Vec<AgentNode>, StoreError> {
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let proc_provider = serde_json::to_string(&ProviderKind::ProcessMonitor)
        .map_err(|err| StoreError::Serialization(err.to_string()))?;
    let mut stmt = conn
        .prepare(
            "SELECT snapshot_json FROM agent_sessions
             WHERE parent_id = ?1 AND provider != ?2
             ORDER BY updated_at_ms DESC, id DESC
             LIMIT ?3",
        )
        .map_err(|err| StoreError::Database(err.to_string()))?;
    let rows = stmt
        .query_map(params![parent_id, proc_provider, limit_i64], |row| {
            row.get::<_, String>(0)
        })
        .map_err(|err| StoreError::Database(err.to_string()))?;
    let jsons = rows
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| StoreError::Database(err.to_string()))?;
    jsons
        .into_iter()
        .map(|raw| {
            serde_json::from_str::<AgentNode>(&raw)
                .map_err(|err| StoreError::Serialization(err.to_string()))
        })
        .collect()
}

fn count_children_by_parent_sql(
    conn: &Connection,
) -> Result<HashMap<String, SubagentCounts>, StoreError> {
    let proc_provider = serde_json::to_string(&ProviderKind::ProcessMonitor)
        .map_err(|err| StoreError::Serialization(err.to_string()))?;
    let done_status = serde_json::to_string(&AgentStatus::Completed)
        .map_err(|err| StoreError::Serialization(err.to_string()))?;
    let stopped_status = serde_json::to_string(&AgentStatus::Stopped)
        .map_err(|err| StoreError::Serialization(err.to_string()))?;
    let mut stmt = conn
        .prepare(
            "SELECT parent_id, status FROM agent_sessions
             WHERE parent_id IS NOT NULL AND provider != ?1",
        )
        .map_err(|err| StoreError::Database(err.to_string()))?;
    let rows = stmt
        .query_map(params![proc_provider], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|err| StoreError::Database(err.to_string()))?;
    let mut counts: HashMap<String, SubagentCounts> = HashMap::new();
    for item in rows {
        let (parent_id, status) = item.map_err(|err| StoreError::Database(err.to_string()))?;
        let entry = counts.entry(parent_id).or_default();
        entry.total = entry.total.saturating_add(1);
        if status == done_status || status == stopped_status {
            entry.completed = entry.completed.saturating_add(1);
        }
    }
    Ok(counts)
}

fn query_agent_events(
    conn: &Connection,
    agent_id: &str,
    limit: usize,
) -> Result<Vec<NormalizedEvent>, StoreError> {
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn
        .prepare(
            "SELECT seq, payload_json FROM events
             WHERE agent_id = ?1
             ORDER BY seq DESC
             LIMIT ?2",
        )
        .map_err(|err| StoreError::Database(err.to_string()))?;
    let rows = stmt
        .query_map(params![agent_id, limit_i64], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|err| StoreError::Database(err.to_string()))?;
    let mut out = Vec::new();
    for item in rows {
        let (seq_i64, json) = item.map_err(|err| StoreError::Database(err.to_string()))?;
        let mut event: NormalizedEvent = serde_json::from_str(&json)
            .map_err(|err| StoreError::Serialization(err.to_string()))?;
        event.seq = u64::try_from(seq_i64).unwrap_or(0);
        out.push(event);
    }
    out.reverse();
    Ok(out)
}

fn prune_non_matching_process_sessions_sql(
    conn: &Connection,
    allowed_names_lower: &[String],
    now_ms: i64,
) -> Result<Vec<String>, StoreError> {
    let allowed_set: HashSet<&str> = allowed_names_lower.iter().map(String::as_str).collect();
    let proc_provider = serde_json::to_string(&ProviderKind::ProcessMonitor)
        .map_err(|err| StoreError::Serialization(err.to_string()))?;

    let to_delete: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT id, name FROM agent_sessions WHERE provider = ?1")
            .map_err(|err| StoreError::Database(err.to_string()))?;
        let rows = stmt
            .query_map(params![proc_provider], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|err| StoreError::Database(err.to_string()))?;

        let mut list = Vec::new();
        for item in rows {
            let (id, name) = item.map_err(|err| StoreError::Database(err.to_string()))?;
            if !allowed_set.contains(name.to_ascii_lowercase().as_str()) {
                list.push(id);
            }
        }
        list
    };

    if to_delete.is_empty() {
        return Ok(Vec::new());
    }

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|err| StoreError::Database(err.to_string()))?;
    for id in &to_delete {
        let step_res = conn
            .execute("DELETE FROM agent_sessions WHERE id = ?1", params![id])
            .and_then(|_| {
                conn.execute(
                    "UPDATE alerts SET acknowledged = 1, acknowledged_at_ms = ?1
                     WHERE agent_id = ?2 AND acknowledged = 0",
                    params![now_ms, id],
                )
            });
        if let Err(err) = step_res {
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(StoreError::Database(err.to_string()));
        }
    }
    conn.execute_batch("COMMIT;")
        .map_err(|err| StoreError::Database(err.to_string()))?;
    Ok(to_delete)
}

fn query_sessions_by_ids(conn: &Connection, ids: &[String]) -> Result<Vec<AgentNode>, StoreError> {
    let mut stmt = conn
        .prepare("SELECT snapshot_json FROM agent_sessions WHERE id = ?1")
        .map_err(|err| StoreError::Database(err.to_string()))?;
    let mut out = Vec::new();
    for id in ids.iter().take(500) {
        let mut rows = stmt
            .query(params![id])
            .map_err(|err| StoreError::Database(err.to_string()))?;
        if let Some(row) = rows
            .next()
            .map_err(|err| StoreError::Database(err.to_string()))?
        {
            let raw: String = row
                .get(0)
                .map_err(|err| StoreError::Database(err.to_string()))?;
            let node: AgentNode = serde_json::from_str(&raw)
                .map_err(|err| StoreError::Serialization(err.to_string()))?;
            out.push(node);
        }
    }
    Ok(out)
}

fn prune_events_sql(conn: &Connection, keep_latest: usize) -> Result<usize, StoreError> {
    let keep_i64 = i64::try_from(keep_latest).unwrap_or(i64::MAX);
    if keep_latest == 0 {
        return conn
            .execute("DELETE FROM events", [])
            .map_err(|err| StoreError::Database(err.to_string()));
    }
    conn.execute(
        "DELETE FROM events
         WHERE seq <= COALESCE(
             (SELECT seq FROM events ORDER BY seq DESC LIMIT 1 OFFSET ?1),
             -1
         )",
        params![keep_i64],
    )
    .map_err(|err| StoreError::Database(err.to_string()))
}

fn event_kind_label(kind: &EventKind) -> &'static str {
    match kind {
        EventKind::AgentUpserted { .. } => "agent_upserted",
        EventKind::StepsUpdated { .. } => "steps_updated",
        EventKind::ToolStarted { .. } => "tool_started",
        EventKind::TokenUsageUpdated { .. } => "token_usage_updated",
        EventKind::QuotaUpdated { .. } => "quota_updated",
        EventKind::AlertRaised { .. } => "alert_raised",
        EventKind::AlertResolved { .. } => "alert_resolved",
        EventKind::StatusChanged { .. } => "status_changed",
        EventKind::LogLine { .. } => "log_line",
    }
}

fn scrub_opt(scrubber: &SecretScrubber, value: &mut Option<String>) {
    if let Some(text) = value.as_mut() {
        *text = scrubber.scrub_text(text);
    }
}

fn scrub_tool_activity(scrubber: &SecretScrubber, activity: &mut crate::model::ToolActivity) {
    activity.tool_name = scrubber.scrub_text(&activity.tool_name);
    activity.summary = scrubber.scrub_text(&activity.summary);
    scrub_opt(scrubber, &mut activity.target_path);
    scrub_opt(scrubber, &mut activity.target_url);
}

fn scrub_agent_node(scrubber: &SecretScrubber, node: &mut AgentNode) {
    node.name = scrubber.scrub_text(&node.name);
    scrub_opt(scrubber, &mut node.current_task);
    scrub_opt(scrubber, &mut node.current_file);
    scrub_opt(scrubber, &mut node.current_url);
    scrub_opt(scrubber, &mut node.blocked_reason);
    for step in &mut node.steps {
        step.title = scrubber.scrub_text(&step.title);
    }
    for task in &mut node.task_history {
        task.summary = scrubber.scrub_text(&task.summary);
    }
    if let Some(tool) = node.current_tool.as_mut() {
        scrub_tool_activity(scrubber, tool);
    }
}

fn scrub_alert(scrubber: &SecretScrubber, alert: &mut Alert) {
    alert.title = scrubber.scrub_text(&alert.title);
    alert.detail = scrubber.scrub_text(&alert.detail);
    scrub_opt(scrubber, &mut alert.resolution_reason);
}

fn scrub_event(scrubber: &SecretScrubber, event: &mut NormalizedEvent) {
    match &mut event.kind {
        EventKind::AgentUpserted { node } => scrub_agent_node(scrubber, node),
        EventKind::StepsUpdated { steps } => {
            for step in steps {
                step.title = scrubber.scrub_text(&step.title);
            }
        }
        EventKind::ToolStarted { activity } => {
            scrub_tool_activity(scrubber, activity);
        }
        EventKind::AlertRaised { alert } => scrub_alert(scrubber, alert),
        EventKind::AlertResolved { reason, .. } => {
            *reason = scrubber.scrub_text(reason);
        }
        EventKind::StatusChanged { reason, .. } => scrub_opt(scrubber, reason),
        EventKind::LogLine { message } => {
            *message = scrubber.scrub_text(message);
        }
        EventKind::TokenUsageUpdated { .. } | EventKind::QuotaUpdated { .. } => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AgentRole, AgentStatus, AlertSeverity, ProviderKind, TokenUsage};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn temp_db_path(label: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        let pid = std::process::id();
        path.push(format!("acc_core_test_{label}_{pid}.db"));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
        path
    }

    fn cleanup_db(path: &PathBuf) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }

    fn sample_agent(id: &str, updated_at_ms: i64, task: &str) -> AgentNode {
        AgentNode {
            id: id.to_owned(),
            parent_id: None,
            name: format!("Agent {id}"),
            role: AgentRole::Worker,
            provider: ProviderKind::HeadlessNdjson,
            status: AgentStatus::Active,
            current_task: Some(task.to_owned()),
            current_file: None,
            current_url: None,
            blocked_reason: None,
            steps: Vec::new(),
            task_history: Vec::new(),
            action_count: 1,
            current_tool: None,
            token_usage: TokenUsage::default(),
            process: None,
            started_at_ms: 0,
            updated_at_ms,
            completed_at_ms: None,
        }
    }

    #[tokio::test]
    async fn persists_events_sessions_alerts_canvas_and_checkpoints_wal() -> TestResult {
        let db_path = temp_db_path("wal_roundtrip");
        let store = StateStore::open(StoreConfig::new(&db_path), CancellationToken::new())?;

        store
            .upsert_agent(sample_agent("w1", 1_000, "token=super_secret_token_value"))
            .await?;

        let recorded = store
            .record_event(NormalizedEvent {
                seq: 0,
                timestamp_ms: 1_100,
                provider: ProviderKind::HeadlessNdjson,
                agent_id: "w1".to_owned(),
                kind: EventKind::LogLine {
                    message: "Authorization: Bearer abcdef1234567890".to_owned(),
                },
            })
            .await?;
        assert!(recorded.seq >= 1);

        let polled = store.poll_events(0, 10).await?;
        assert_eq!(polled.len(), 1);
        assert!(matches!(
            &polled[0].kind,
            EventKind::LogLine { message } if message.contains("[REDACTED:TOKEN]") && !message.contains("abcdef1234567890")
        ));

        store
            .raise_alert(Alert {
                id: "a1".to_owned(),
                agent_id: Some("w1".to_owned()),
                rule_id: "auth_blocked".to_owned(),
                severity: AlertSeverity::Critical,
                title: "Auth".to_owned(),
                detail: "MY_SECRET=top_secret_value_99".to_owned(),
                created_at_ms: 1_200,
                acknowledged: false,
                acknowledged_at_ms: None,
                resolved: false,
                resolved_at_ms: None,
                resolution_reason: None,
            })
            .await?;
        let unacked = store.list_alerts(true, 10).await?;
        assert_eq!(unacked.len(), 1);
        assert!(unacked[0].detail.contains("[REDACTED:SECRET]"));
        assert!(store.ack_alert("a1", 1_300).await?);
        assert!(store.list_alerts(true, 10).await?.is_empty());

        store
            .upsert_canvas_node(CanvasNodeState {
                agent_id: "w1".to_owned(),
                x: 42.5,
                y: -12.0,
                pinned: true,
                hidden: false,
                updated_at_ms: 1_400,
            })
            .await?;
        let layout = store.list_canvas_nodes().await?;
        assert_eq!(layout.len(), 1);
        assert!(layout[0].pinned);

        let history = store.list_history(None, 10).await?;
        assert_eq!(history.len(), 1);
        assert!(
            history[0]
                .current_task
                .as_deref()
                .is_some_and(|t| t.contains("[REDACTED:SECRET]"))
        );

        let report = store.shutdown().await?;
        assert_eq!(report.busy, 0);
        cleanup_db(&db_path);
        Ok(())
    }

    #[test]
    fn audit_log_triggers_block_update_and_delete() -> TestResult {
        let conn = open_and_init_connection(&PathBuf::from(":memory:"))?;
        conn.execute(
            "INSERT INTO audit_log (timestamp_ms, actor, action, target, reason, outcome)
             VALUES (1, 'human-ui', 'stop_agent', 'w1', 'manual', 'completed')",
            [],
        )?;

        let update_res = conn.execute("UPDATE audit_log SET reason = 'tampered' WHERE seq = 1", []);
        assert!(update_res.is_err());

        let delete_res = conn.execute("DELETE FROM audit_log WHERE seq = 1", []);
        assert!(delete_res.is_err());

        let count: i64 = conn.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))?;
        assert_eq!(count, 1);
        Ok(())
    }

    #[tokio::test]
    async fn keyset_pagination_handles_ties_and_concurrent_inserts() -> TestResult {
        let store = StateStore::open(StoreConfig::new(":memory:"), CancellationToken::new())?;

        store.upsert_agent(sample_agent("a", 100, "t1")).await?;
        store.upsert_agent(sample_agent("b", 100, "t2")).await?;
        store.upsert_agent(sample_agent("c", 90, "t3")).await?;

        let page1 = store.list_history(None, 2).await?;
        assert_eq!(page1.len(), 2);
        assert_eq!(page1[0].id, "b");
        assert_eq!(page1[1].id, "a");

        // Insert a newer session between pages: keyset cursor must not duplicate or skip `c`.
        store.upsert_agent(sample_agent("d", 200, "t4")).await?;

        let cursor = HistoryCursor {
            updated_at_ms: page1[1].updated_at_ms,
            id: page1[1].id.clone(),
        };
        let page2 = store.list_history(Some(cursor), 2).await?;
        assert_eq!(page2.len(), 1);
        assert_eq!(page2[0].id, "c");

        let _ = store.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn ring_buffer_bounds_memory_broadcast_lags_and_prune_preserves_audit() -> TestResult {
        let mut cfg = StoreConfig::new(":memory:");
        cfg.broadcast_capacity = 2;
        cfg.ring_buffer_per_agent = 2;
        let store = StateStore::open(cfg, CancellationToken::new())?;
        let mut rx = store.subscribe();

        store
            .append_audit(10, "mcp", "launch", "t1", "password=my_secret_pass_1", "ok")
            .await?;

        for i in 0..5_i64 {
            store
                .record_event(NormalizedEvent {
                    seq: 0,
                    timestamp_ms: i,
                    provider: ProviderKind::HeadlessNdjson,
                    agent_id: "w1".to_owned(),
                    kind: EventKind::LogLine {
                        message: format!("line {i}"),
                    },
                })
                .await?;
        }

        let ring = store.recent_agent_events("w1")?;
        assert_eq!(ring.len(), 2);

        let lag_err = rx.recv().await;
        assert!(matches!(
            lag_err,
            Err(broadcast::error::RecvError::Lagged(_))
        ));

        let pruned = store.prune_old_events(2).await?;
        assert_eq!(pruned, 3);
        assert_eq!(store.poll_events(0, 10).await?.len(), 2);

        let audits = store.list_audit_log(10).await?;
        assert_eq!(audits.len(), 1);
        assert!(audits[0].reason.contains("[REDACTED:SECRET]"));

        let _ = store.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn scrubs_urls_paths_and_tool_activity_across_store_broadcast_and_registry() -> TestResult
    {
        let store = StateStore::open(StoreConfig::new(":memory:"), CancellationToken::new())?;
        let mut rx = store.subscribe();

        let mut node = sample_agent("w1", 1_000, "fetch docs");
        node.current_url = Some("https://alice:s3cr3tPass@example.com/api".to_owned());
        node.current_file =
            Some(r"C:\logs\api_key=AIzaSyDummyTestKey1234567890abcdef.txt".to_owned());
        node.current_tool = Some(crate::model::ToolActivity {
            tool_name: "fetch_token=my_secret_tool_token".to_owned(),
            summary: "GET with secret".to_owned(),
            target_path: Some(r"C:\work\secret=my_hidden_path_secret.env".to_owned()),
            target_url: Some(
                "https://bob:topSecretPwd@api.example.com/?api_key=AIzaSyDummyTestKey1234567890abcdef"
                    .to_owned(),
            ),
            started_at_ms: 1_000,
        });
        store.upsert_agent(node).await?;

        let history = store.list_history(None, 10).await?;
        assert_eq!(history.len(), 1);
        let hist_node = &history[0];
        assert!(
            hist_node
                .current_url
                .as_deref()
                .is_some_and(|u| u.contains("[REDACTED:CREDENTIALS]") && !u.contains("s3cr3tPass"))
        );
        assert!(hist_node.current_file.as_deref().is_some_and(|p| {
            p.contains("[REDACTED:API_KEY]") && !p.contains("AIzaSyDummyTestKey")
        }));
        if let Some(tool) = &hist_node.current_tool {
            assert!(!tool.tool_name.contains("my_secret_tool_token"));
            assert!(
                tool.target_path
                    .as_deref()
                    .is_some_and(|p| !p.contains("my_hidden_path_secret"))
            );
            assert!(
                tool.target_url.as_deref().is_some_and(
                    |u| !u.contains("topSecretPwd") && !u.contains("AIzaSyDummyTestKey")
                )
            );
        } else {
            return Err("expected current_tool on history node".into());
        }

        let live = store.list_live_agents()?;
        assert_eq!(live.len(), 1);
        assert!(
            live[0]
                .current_url
                .as_deref()
                .is_some_and(|u| !u.contains("s3cr3tPass"))
        );

        let tool_event = NormalizedEvent {
            seq: 0,
            timestamp_ms: 1_100,
            provider: ProviderKind::HeadlessNdjson,
            agent_id: "w1".to_owned(),
            kind: EventKind::ToolStarted {
                activity: crate::model::ToolActivity {
                    tool_name: "curl_bearer_token=super_secret_name".to_owned(),
                    summary: "calling api".to_owned(),
                    target_path: Some(r"C:\tmp\password=my_secret_file_pw".to_owned()),
                    target_url: Some("https://user:pass1234@svc.local/endpoint".to_owned()),
                    started_at_ms: 1_100,
                },
            },
        };
        let saved = store.record_event(tool_event).await?;
        let broadcast_ev = rx.recv().await?;
        let polled = store.poll_events(0, 10).await?;
        let ring = store.recent_agent_events("w1")?;

        for ev in [&saved, &broadcast_ev, &polled[0], &ring[0]] {
            if let EventKind::ToolStarted { activity } = &ev.kind {
                assert!(!activity.tool_name.contains("super_secret_name"));
                assert!(
                    activity
                        .target_path
                        .as_deref()
                        .is_some_and(|p| !p.contains("my_secret_file_pw"))
                );
                assert!(activity.target_url.as_deref().is_some_and(|u| {
                    u.contains("[REDACTED:CREDENTIALS]") && !u.contains("pass1234")
                }));
            } else {
                return Err("expected ToolStarted event".into());
            }
        }

        let _ = store.shutdown().await?;
        Ok(())
    }

    #[test]
    fn flush_event_batch_rolls_back_and_rejects_all_items_on_partial_failure() -> TestResult {
        let conn = open_and_init_connection(&PathBuf::from(":memory:"))?;
        conn.execute_batch(
            "CREATE TRIGGER trg_reject_bad_event
             BEFORE INSERT ON events
             WHEN NEW.agent_id = 'bad'
             BEGIN
                 SELECT RAISE(ABORT, 'synthetic failure');
             END;",
        )?;

        let make_item = |agent_id: &str| {
            let (reply, rx) = oneshot::channel();
            (
                EventInsertCmd {
                    event: NormalizedEvent {
                        seq: 0,
                        timestamp_ms: 1_000,
                        provider: ProviderKind::HeadlessNdjson,
                        agent_id: agent_id.to_owned(),
                        kind: EventKind::LogLine {
                            message: "msg".to_owned(),
                        },
                    },
                    payload_json: "{}".to_owned(),
                    event_type: "log_line",
                    reply,
                },
                rx,
            )
        };

        let (item1, mut rx1) = make_item("good-1");
        let (item2, mut rx2) = make_item("bad");
        let (item3, mut rx3) = make_item("good-2");

        flush_event_batch(&conn, vec![item1, item2, item3]);

        let res1 = rx1.try_recv()?;
        let res2 = rx2.try_recv()?;
        let res3 = rx3.try_recv()?;

        assert!(matches!(
            res1,
            Err(StoreError::Database(ref msg)) if msg.contains("batch rolled back")
        ));
        assert!(matches!(
            res2,
            Err(StoreError::Database(ref msg)) if msg.contains("synthetic failure")
        ));
        assert!(res3.is_err());

        let count: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
        assert_eq!(count, 0);
        Ok(())
    }

    #[tokio::test]
    async fn agent_upserted_merges_without_clobbering_parent_role_or_task() -> TestResult {
        let cancel = CancellationToken::new();
        let store = StateStore::open(StoreConfig::new(PathBuf::from(":memory:")), cancel)?;

        let child = AgentNode {
            id: "ag:child-1".to_owned(),
            parent_id: Some("ag:parent-1".to_owned()),
            name: "Plan Auditor".to_owned(),
            role: AgentRole::Verifier,
            provider: ProviderKind::AntigravityTranscript,
            status: AgentStatus::Active,
            current_task: Some("Audit plan".to_owned()),
            current_file: Some("AGENTS.md".to_owned()),
            current_url: None,
            blocked_reason: None,
            steps: vec![crate::model::StepItem {
                title: "Read rules".to_owned(),
                status: crate::model::StepStatus::Done,
            }],
            task_history: Vec::new(),
            action_count: 5,
            current_tool: None,
            token_usage: TokenUsage {
                input_tokens: 100,
                output_tokens: 50,
                cached_tokens: 10,
                total_tokens: 150,
            },
            process: None,
            started_at_ms: 1_000,
            updated_at_ms: 2_000,
            completed_at_ms: None,
        };
        let _ = store
            .record_event(NormalizedEvent {
                seq: 0,
                timestamp_ms: 2_000,
                provider: ProviderKind::AntigravityTranscript,
                agent_id: child.id.clone(),
                kind: EventKind::AgentUpserted {
                    node: Box::new(child),
                },
            })
            .await?;

        let generic_upsert = AgentNode {
            id: "ag:child-1".to_owned(),
            parent_id: None,
            name: "Antigravity child-1".to_owned(),
            role: AgentRole::Coordinator,
            provider: ProviderKind::AntigravityTranscript,
            status: AgentStatus::Completed,
            current_task: None,
            current_file: None,
            current_url: None,
            blocked_reason: None,
            steps: Vec::new(),
            task_history: Vec::new(),
            action_count: 2,
            current_tool: None,
            token_usage: TokenUsage::default(),
            process: None,
            started_at_ms: 1_500,
            updated_at_ms: 3_000,
            completed_at_ms: None,
        };
        let _ = store
            .record_event(NormalizedEvent {
                seq: 0,
                timestamp_ms: 3_000,
                provider: ProviderKind::AntigravityTranscript,
                agent_id: generic_upsert.id.clone(),
                kind: EventKind::AgentUpserted {
                    node: Box::new(generic_upsert),
                },
            })
            .await?;

        let live = store.list_live_agents()?;
        let merged = live
            .iter()
            .find(|a| a.id == "ag:child-1")
            .ok_or("missing child")?;
        assert_eq!(merged.parent_id.as_deref(), Some("ag:parent-1"));
        assert_eq!(merged.role, AgentRole::Verifier);
        assert_eq!(merged.name, "Plan Auditor");
        assert_eq!(merged.current_task.as_deref(), Some("Audit plan"));
        assert_eq!(merged.current_file.as_deref(), Some("AGENTS.md"));
        assert_eq!(merged.steps.len(), 1);
        assert_eq!(merged.action_count, 5);
        assert_eq!(merged.token_usage.total_tokens, 150);
        assert_eq!(merged.started_at_ms, 1_000);
        assert_eq!(merged.status, AgentStatus::Completed);
        assert_eq!(merged.completed_at_ms, Some(3_000));

        let _ = store.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn tool_started_updates_file_url_and_status_clears_blocked_reason() -> TestResult {
        let cancel = CancellationToken::new();
        let store = StateStore::open(StoreConfig::new(PathBuf::from(":memory:")), cancel)?;

        let mut node = sample_agent("w-file", 1_000, "test");
        node.status = AgentStatus::BlockedAuth;
        store.upsert_agent(node).await?;
        let _ = store
            .record_event(NormalizedEvent {
                seq: 0,
                timestamp_ms: 1_100,
                provider: ProviderKind::AntigravityTranscript,
                agent_id: "w-file".to_owned(),
                kind: EventKind::StatusChanged {
                    status: AgentStatus::BlockedAuth,
                    reason: Some("auth needed".to_owned()),
                },
            })
            .await?;
        let _ = store
            .record_event(NormalizedEvent {
                seq: 0,
                timestamp_ms: 1_200,
                provider: ProviderKind::AntigravityTranscript,
                agent_id: "w-file".to_owned(),
                kind: EventKind::ToolStarted {
                    activity: crate::model::ToolActivity {
                        tool_name: "read_file".to_owned(),
                        summary: "read_file Cargo.toml".to_owned(),
                        target_path: Some("Cargo.toml".to_owned()),
                        target_url: Some("https://docs.rs/".to_owned()),
                        started_at_ms: 1_200,
                    },
                },
            })
            .await?;
        let _ = store
            .record_event(NormalizedEvent {
                seq: 0,
                timestamp_ms: 1_300,
                provider: ProviderKind::AntigravityTranscript,
                agent_id: "w-file".to_owned(),
                kind: EventKind::StatusChanged {
                    status: AgentStatus::Active,
                    reason: None,
                },
            })
            .await?;

        let live = store.list_live_agents()?;
        let updated = live
            .iter()
            .find(|a| a.id == "w-file")
            .ok_or("missing agent")?;
        assert_eq!(updated.current_file.as_deref(), Some("Cargo.toml"));
        assert_eq!(updated.current_url.as_deref(), Some("https://docs.rs/"));
        assert_eq!(updated.status, AgentStatus::Active);
        assert_eq!(updated.blocked_reason, None);
        assert_eq!(updated.completed_at_ms, None);

        let _ = store.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn resolve_alerts_by_rule_marks_matching_unacked_alerts_resolved() -> TestResult {
        let cancel = CancellationToken::new();
        let store = StateStore::open(StoreConfig::new(PathBuf::from(":memory:")), cancel)?;

        store
            .raise_alert(Alert {
                id: "a-timeout".to_owned(),
                agent_id: Some("ag:1".to_owned()),
                rule_id: "step_timeout".to_owned(),
                severity: AlertSeverity::Warning,
                title: "Timeout".to_owned(),
                detail: "stale".to_owned(),
                created_at_ms: 1_000,
                acknowledged: false,
                acknowledged_at_ms: None,
                resolved: false,
                resolved_at_ms: None,
                resolution_reason: None,
            })
            .await?;
        store
            .raise_alert(Alert {
                id: "a-other".to_owned(),
                agent_id: Some("ag:1".to_owned()),
                rule_id: "auth_blocked".to_owned(),
                severity: AlertSeverity::Critical,
                title: "Auth".to_owned(),
                detail: "login".to_owned(),
                created_at_ms: 1_000,
                acknowledged: false,
                acknowledged_at_ms: None,
                resolved: false,
                resolved_at_ms: None,
                resolution_reason: None,
            })
            .await?;

        let changed = store
            .resolve_alerts_by_rule("ag:1", "step_timeout", 2_000, "Sesión finalizada")
            .await?;
        assert_eq!(changed, 1);

        let all = store.list_alerts(false, 10).await?;
        let resolved_alert = all
            .iter()
            .find(|a| a.id == "a-timeout")
            .ok_or("missing resolved alert")?;
        assert!(resolved_alert.resolved);
        assert_eq!(resolved_alert.resolved_at_ms, Some(2_000));
        assert_eq!(
            resolved_alert.resolution_reason.as_deref(),
            Some("Sesión finalizada")
        );

        let unacked = store.list_alerts(true, 10).await?;
        assert_eq!(unacked.len(), 1);
        assert_eq!(unacked[0].id, "a-other");

        let _ = store.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn migrates_v1_alerts_table_to_v2_idempotently() -> TestResult {
        let db_path = temp_db_path("migrate_v1_v2");
        {
            let conn = Connection::open(&db_path)?;
            conn.execute_batch(
                "CREATE TABLE alerts (
                     id                 TEXT PRIMARY KEY,
                     agent_id           TEXT,
                     rule_id            TEXT NOT NULL,
                     severity           TEXT NOT NULL,
                     title              TEXT NOT NULL,
                     detail             TEXT NOT NULL,
                     created_at_ms      INTEGER NOT NULL,
                     acknowledged       INTEGER NOT NULL DEFAULT 0,
                     acknowledged_at_ms INTEGER
                 );
                 INSERT INTO alerts (id, agent_id, rule_id, severity, title, detail, created_at_ms, acknowledged)
                 VALUES ('old-1', 'ag:old', 'step_timeout', '\"warning\"', 'Old', 'detail', 100, 0);
                 PRAGMA user_version = 1;",
            )?;
        }

        let store = StateStore::open(StoreConfig::new(&db_path), CancellationToken::new())?;
        let alerts = store.list_alerts(false, 10).await?;
        assert_eq!(alerts.len(), 1);
        assert!(!alerts[0].resolved);
        assert!(alerts[0].resolution_reason.is_none());

        let orphaned = store.resolve_orphaned_alerts(500).await?;
        assert_eq!(orphaned, 1);
        let after = store.list_alerts(false, 10).await?;
        assert!(after[0].resolved);
        assert_eq!(after[0].resolved_at_ms, Some(500));
        assert!(after[0].resolution_reason.is_some());

        let _ = store.shutdown().await?;
        cleanup_db(&db_path);
        Ok(())
    }

    #[tokio::test]
    async fn prune_all_process_monitor_sessions_and_history_excludes_processes() -> TestResult {
        let cancel = CancellationToken::new();
        let store = StateStore::open(StoreConfig::new(PathBuf::from(":memory:")), cancel)?;

        let mut agy = sample_agent("proc:100:1", 1_000, "PID 100");
        agy.name = "agy.exe".to_owned();
        agy.provider = ProviderKind::ProcessMonitor;
        store.upsert_agent(agy).await?;

        let mut real_conv = sample_agent("ag:parent", 2_000, "Main task");
        real_conv.provider = ProviderKind::AntigravityTranscript;
        store.upsert_agent(real_conv).await?;

        let mut child = sample_agent("ag:child-1", 2_100, "Sub task");
        child.provider = ProviderKind::AntigravityTranscript;
        child.parent_id = Some("ag:parent".to_owned());
        child.status = AgentStatus::Completed;
        child.completed_at_ms = Some(2_100);
        store.upsert_agent(child).await?;

        store
            .raise_alert(Alert {
                id: "proc-alert".to_owned(),
                agent_id: Some("proc:100:1".to_owned()),
                rule_id: "step_timeout".to_owned(),
                severity: AlertSeverity::Warning,
                title: "Stale".to_owned(),
                detail: "proc".to_owned(),
                created_at_ms: 1_000,
                acknowledged: false,
                acknowledged_at_ms: None,
                resolved: false,
                resolved_at_ms: None,
                resolution_reason: None,
            })
            .await?;

        let _ = store
            .append_audit(1_000, "system", "init", "daemon", "start", "ok")
            .await?;

        let removed = store.prune_all_process_monitor_sessions(3_000).await?;
        assert_eq!(removed, 1);

        let history = store.list_history(None, 20).await?;
        assert_eq!(history.len(), 2);
        assert!(
            history
                .iter()
                .all(|n| n.provider != ProviderKind::ProcessMonitor)
        );

        let alerts = store.list_alerts(false, 10).await?;
        assert!(alerts[0].resolved);
        assert_eq!(store.list_audit_log(10).await?.len(), 1);

        let counts = store.count_children_by_parent().await?;
        let pc = counts.get("ag:parent").ok_or("missing parent counts")?;
        assert_eq!(pc.total, 1);
        assert_eq!(pc.completed, 1);

        let children = store.list_children_by_parent("ag:parent", 10).await?;
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].id, "ag:child-1");

        let _ = store
            .record_event(NormalizedEvent {
                seq: 0,
                timestamp_ms: 2_500,
                provider: ProviderKind::AntigravityTranscript,
                agent_id: "ag:child-1".to_owned(),
                kind: EventKind::LogLine {
                    message: "step done".to_owned(),
                },
            })
            .await?;
        let persisted = store.list_agent_events_persisted("ag:child-1", 10).await?;
        assert_eq!(persisted.len(), 1);

        let _ = store.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn prune_non_matching_process_sessions_removes_only_non_agent_processes_and_resolves_alerts()
    -> TestResult {
        let cancel = CancellationToken::new();
        let store = StateStore::open(StoreConfig::new(PathBuf::from(":memory:")), cancel)?;

        let mut keep_agy = sample_agent("proc:100:1", 1_000, "PID 100");
        keep_agy.name = "agy.exe".to_owned();
        keep_agy.provider = ProviderKind::ProcessMonitor;
        store.upsert_agent(keep_agy).await?;

        let mut drop_conhost = sample_agent("proc:200:1", 1_000, "PID 200");
        drop_conhost.name = "conhost.exe".to_owned();
        drop_conhost.provider = ProviderKind::ProcessMonitor;
        store.upsert_agent(drop_conhost).await?;

        let mut drop_ps = sample_agent("proc:300:1", 1_000, "PID 300");
        drop_ps.name = "POWERSHELL.EXE".to_owned();
        drop_ps.provider = ProviderKind::ProcessMonitor;
        store.upsert_agent(drop_ps).await?;

        let mut keep_transcript = sample_agent("ag:conv-1", 1_000, "Real conversation");
        keep_transcript.name = "conhost.exe".to_owned();
        keep_transcript.provider = ProviderKind::AntigravityTranscript;
        store.upsert_agent(keep_transcript).await?;

        store
            .raise_alert(Alert {
                id: "orphan-alert".to_owned(),
                agent_id: Some("proc:200:1".to_owned()),
                rule_id: "step_timeout".to_owned(),
                severity: AlertSeverity::Warning,
                title: "Stale".to_owned(),
                detail: "old".to_owned(),
                created_at_ms: 1_000,
                acknowledged: false,
                acknowledged_at_ms: None,
                resolved: false,
                resolved_at_ms: None,
                resolution_reason: None,
            })
            .await?;
        let _ = store
            .append_audit(1_000, "system", "init", "daemon", "start", "ok")
            .await?;

        let removed = store
            .prune_non_matching_process_sessions(&["agy.exe".to_owned()], 2_000)
            .await?;
        assert_eq!(removed, 2);

        // `list_history` excludes OS process_monitor rows by design (defense-in-depth).
        let history = store.list_history(None, 20).await?;
        let history_ids: HashSet<&str> = history.iter().map(|n| n.id.as_str()).collect();
        assert!(history_ids.contains("ag:conv-1"));
        assert!(!history_ids.contains("proc:100:1"));
        assert!(!history_ids.contains("proc:200:1"));
        assert!(!history_ids.contains("proc:300:1"));

        // Verify the table itself retained only `proc:100:1` and `ag:conv-1`.
        let persisted = store
            .get_sessions_by_ids(&[
                "proc:100:1".to_owned(),
                "proc:200:1".to_owned(),
                "proc:300:1".to_owned(),
                "ag:conv-1".to_owned(),
            ])
            .await?;
        let ids: HashSet<&str> = persisted.iter().map(|n| n.id.as_str()).collect();
        assert!(ids.contains("proc:100:1"));
        assert!(ids.contains("ag:conv-1"));
        assert!(!ids.contains("proc:200:1"));
        assert!(!ids.contains("proc:300:1"));

        let live_ids: HashSet<String> = store
            .list_live_agents()?
            .into_iter()
            .map(|n| n.id)
            .collect();
        assert!(live_ids.contains("proc:100:1"));
        assert!(live_ids.contains("ag:conv-1"));
        assert!(!live_ids.contains("proc:200:1"));
        assert!(!live_ids.contains("proc:300:1"));

        assert!(store.list_alerts(true, 10).await?.is_empty());
        assert_eq!(store.list_audit_log(10).await?.len(), 1);

        let _ = store.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn get_sessions_by_ids_restores_persisted_sessions() -> TestResult {
        let cancel = CancellationToken::new();
        let store = StateStore::open(StoreConfig::new(PathBuf::from(":memory:")), cancel)?;

        store
            .upsert_agent(sample_agent("hist-1", 1_000, "Archived task 1"))
            .await?;
        store
            .upsert_agent(sample_agent("hist-2", 2_000, "Archived task 2"))
            .await?;

        let fetched = store
            .get_sessions_by_ids(&["hist-1".to_owned(), "missing".to_owned()])
            .await?;
        assert_eq!(fetched.len(), 1);
        assert_eq!(fetched[0].id, "hist-1");
        assert_eq!(fetched[0].current_task.as_deref(), Some("Archived task 1"));

        let _ = store.shutdown().await?;
        Ok(())
    }
}
