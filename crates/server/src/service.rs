#![forbid(unsafe_code)]

//! Core daemon orchestration: CSPRNG nonce/cookie auth (`subtle` + `zeroize`), anti-TOCTOU
//! control execution, append-only auditing, adapter supervision, and IPC dispatch.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use acc_adapters::AgentSourceAdapter;
use acc_adapters::antigravity_transcript::{AntigravityTranscriptAdapter, TranscriptAdapterConfig};
use acc_adapters::headless_ndjson::{HeadlessAdapterConfig, HeadlessNdjsonAdapter, poll_agy_usage};
use acc_adapters::process_monitor::SysinfoProcessSource;
use acc_core::model::{
    AgentNode, AgentStatus, Alert, CanvasNodeState, EventKind, NormalizedEvent, ProcessIdentity,
    ProviderKind,
};
use acc_core::policy::{
    AllowedTask, AllowlistConfig, Clock, ControlAction, PolicyEngine, ProcessInspector,
    SystemClock, verify_process_identity,
};
use acc_core::scrub::SecretScrubber;
use acc_core::store::{HistoryCursor, StateStore};
use acc_core::verifier::{
    DEFAULT_COOLDOWN_MS, DeterministicVerifier, VerifierAction, VerifierStatus,
};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::config::{
    ServerError, TOKEN_BYTES, decode_hex_secret_32, encode_hex_secret, random_token_32,
};
use crate::ipc::IpcOp;

/// Lifetime of one-time `--open` authentication nonces (30 seconds).
pub const AUTH_NONCE_TTL_MS: i64 = 30_000;
/// Maximum simultaneously live unconsumed authentication nonces.
const MAX_PENDING_NONCES: usize = 64;
/// Bounded adapter-to-store event queue capacity.
const ADAPTER_EVENT_CHANNEL_CAPACITY: usize = 256;
/// Interval for periodic deterministic verifier evaluation ticks.
const VERIFIER_TICK_INTERVAL: Duration = Duration::from_secs(5);
/// Interval for polling global quota via `agy usage --json`.
const QUOTA_POLL_INTERVAL: Duration = Duration::from_secs(60);

struct PendingNonce {
    bytes: Zeroizing<[u8; TOKEN_BYTES]>,
    expires_at_ms: i64,
}

/// In-memory authentication manager using CSPRNG tokens (`zeroize`) and constant-time checks
/// (`subtle`).
pub struct AuthManager {
    session_token: Zeroizing<[u8; TOKEN_BYTES]>,
    pending_nonces: Mutex<Vec<PendingNonce>>,
}

impl AuthManager {
    /// Generates a fresh 256-bit daemon session token using OS CSPRNG.
    pub fn new() -> Result<Self, ServerError> {
        Ok(Self {
            session_token: random_token_32()?,
            pending_nonces: Mutex::new(Vec::new()),
        })
    }

    /// Mints a single-use hex nonce expiring at `now_ms + AUTH_NONCE_TTL_MS`.
    pub fn issue_nonce(&self, now_ms: i64) -> Result<Zeroizing<String>, ServerError> {
        let bytes = random_token_32()?;
        let hex = encode_hex_secret(bytes.as_ref());
        let mut guard = self
            .pending_nonces
            .lock()
            .map_err(|_| ServerError::Internal("auth nonce lock poisoned".into()))?;
        guard.retain(|n| n.expires_at_ms > now_ms);
        if guard.len() >= MAX_PENDING_NONCES {
            let _ = guard.remove(0);
        }
        guard.push(PendingNonce {
            bytes,
            expires_at_ms: now_ms.saturating_add(AUTH_NONCE_TTL_MS),
        });
        Ok(hex)
    }

    /// Validates and consumes a single-use nonce in constant time, returning the session cookie
    /// token if and only if the nonce matched and was not expired.
    pub fn consume_nonce(&self, candidate_hex: &str, now_ms: i64) -> Option<Zeroizing<String>> {
        let candidate = decode_hex_secret_32(candidate_hex)?;
        let mut guard = self.pending_nonces.lock().ok()?;
        guard.retain(|n| n.expires_at_ms > now_ms);

        // Scan every active nonce without early exit to avoid leaking position or match timing.
        let mut matched_idx: Option<usize> = None;
        let mut found = subtle::Choice::from(0u8);
        for (idx, entry) in guard.iter().enumerate() {
            let eq = entry.bytes.as_ref().ct_eq(candidate.as_ref());
            if bool::from(eq) {
                matched_idx = Some(idx);
            }
            found |= eq;
        }

        if bool::from(found)
            && let Some(idx) = matched_idx
        {
            let _ = guard.remove(idx);
            return Some(encode_hex_secret(self.session_token.as_ref()));
        }
        None
    }

    /// Verifies a cookie session token using constant-time byte comparison.
    #[must_use]
    pub fn verify_session_token(&self, candidate_hex: &str) -> bool {
        let Some(candidate) = decode_hex_secret_32(candidate_hex) else {
            return false;
        };
        bool::from(candidate.as_ref().ct_eq(self.session_token.as_ref()))
    }
}

/// Abstracts OS process termination so unit/security tests avoid killing real processes.
pub trait ProcessTerminator: Send + Sync {
    /// Re-verifies `expected` identity immediately before terminating the process.
    fn verify_and_terminate(&self, expected: &ProcessIdentity) -> Result<(), ServerError>;
}

/// Production [`ProcessTerminator`] backed by `sysinfo` with inline anti-TOCTOU re-check.
#[derive(Debug, Default)]
pub struct SysinfoProcessTerminator;

impl ProcessTerminator for SysinfoProcessTerminator {
    fn verify_and_terminate(&self, expected: &ProcessIdentity) -> Result<(), ServerError> {
        let mut sys = System::new();
        let pid = Pid::from_u32(expected.pid);
        let targets = [pid];
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&targets),
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
        );
        let Some(proc_info) = sys.process(pid) else {
            return Err(ServerError::NotFound(format!(
                "process {} no longer exists",
                expected.pid
            )));
        };
        let exe = proc_info
            .exe()
            .map(|p| {
                acc_core::policy::strip_verbatim_disk_prefix(p)
                    .to_string_lossy()
                    .into_owned()
            })
            .unwrap_or_default();
        let observed = ProcessIdentity {
            pid: proc_info.pid().as_u32(),
            start_time_secs: proc_info.start_time(),
            executable_path: exe,
            cpu_percent: None,
            memory_bytes: None,
        };
        verify_process_identity(expected, &observed)
            .map_err(|err| ServerError::Policy(err.to_string()))?;
        if proc_info.kill() {
            Ok(())
        } else {
            Err(ServerError::Internal(format!(
                "OS rejected termination of pid {}",
                expected.pid
            )))
        }
    }
}

/// Abstracts launching pre-approved tasks from `allowlist.json` (zero free shell / CWE-78).
pub trait TaskLauncher: Send + Sync {
    /// Spawns `task` directly via executable + fixed args without invoking a shell.
    fn spawn_task(
        &self,
        task: &AllowedTask,
        on_exit: Box<dyn FnOnce() + Send>,
    ) -> Result<u32, ServerError>;
}

/// Production [`TaskLauncher`] using `tokio::process::Command` directly.
#[derive(Debug, Default)]
pub struct TokioTaskLauncher;

impl TaskLauncher for TokioTaskLauncher {
    fn spawn_task(
        &self,
        task: &AllowedTask,
        on_exit: Box<dyn FnOnce() + Send>,
    ) -> Result<u32, ServerError> {
        let mut child = tokio::process::Command::new(&task.executable)
            .args(&task.args)
            .current_dir(&task.working_dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|err| ServerError::Internal(format!("spawn task '{}': {err}", task.id)))?;

        let pid = child.id().unwrap_or(0);
        let timeout = Duration::from_secs(task.timeout_seconds);
        let task_id = task.id.clone();

        tokio::spawn(async move {
            let outcome = tokio::time::timeout(timeout, child.wait()).await;
            if outcome.is_err() {
                warn!(task_id = %task_id, "allowlisted task timed out; terminating");
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
            on_exit();
        });

        Ok(pid)
    }
}

/// Shared daemon state coordinating storage, policy enforcement, verifier, auth, IPC, and web.
pub struct DaemonService {
    store: Arc<StateStore>,
    policy: Arc<Mutex<PolicyEngine>>,
    verifier: Mutex<DeterministicVerifier>,
    scrubber: Arc<SecretScrubber>,
    inspector: Arc<dyn ProcessInspector + Send + Sync>,
    terminator: Arc<dyn ProcessTerminator>,
    launcher: Arc<dyn TaskLauncher>,
    auth: Arc<AuthManager>,
    clock: Arc<dyn Clock>,
    port: u16,
    allowlist: AllowlistConfig,
}

impl DaemonService {
    /// Constructs a production [`DaemonService`] wired to `sysinfo` and `tokio::process`.
    pub fn new(
        store: Arc<StateStore>,
        allowlist: AllowlistConfig,
        port: u16,
    ) -> Result<Self, ServerError> {
        let scrubber =
            SecretScrubber::new().map_err(|err| ServerError::Internal(err.to_string()))?;
        let verifier_scrubber =
            SecretScrubber::new().map_err(|err| ServerError::Internal(err.to_string()))?;
        let verifier = DeterministicVerifier::new(
            allowlist.verifier_rules.clone(),
            verifier_scrubber,
            DEFAULT_COOLDOWN_MS,
        );
        Ok(Self {
            store,
            policy: Arc::new(Mutex::new(PolicyEngine::new(allowlist.clone()))),
            verifier: Mutex::new(verifier),
            scrubber: Arc::new(scrubber),
            inspector: Arc::new(SysinfoProcessSource::new()),
            terminator: Arc::new(SysinfoProcessTerminator),
            launcher: Arc::new(TokioTaskLauncher),
            auth: Arc::new(AuthManager::new()?),
            clock: Arc::new(SystemClock),
            port,
            allowlist,
        })
    }

    /// Constructs a [`DaemonService`] with injectable dependencies for deterministic tests.
    #[allow(clippy::too_many_arguments)]
    pub fn with_dependencies(
        store: Arc<StateStore>,
        allowlist: AllowlistConfig,
        port: u16,
        inspector: Arc<dyn ProcessInspector + Send + Sync>,
        terminator: Arc<dyn ProcessTerminator>,
        launcher: Arc<dyn TaskLauncher>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ServerError> {
        let scrubber =
            SecretScrubber::new().map_err(|err| ServerError::Internal(err.to_string()))?;
        let verifier_scrubber =
            SecretScrubber::new().map_err(|err| ServerError::Internal(err.to_string()))?;
        let verifier = DeterministicVerifier::new(
            allowlist.verifier_rules.clone(),
            verifier_scrubber,
            DEFAULT_COOLDOWN_MS,
        );
        Ok(Self {
            store,
            policy: Arc::new(Mutex::new(PolicyEngine::new(allowlist.clone()))),
            verifier: Mutex::new(verifier),
            scrubber: Arc::new(scrubber),
            inspector,
            terminator,
            launcher,
            auth: Arc::new(AuthManager::new()?),
            clock,
            port,
            allowlist,
        })
    }

    /// Returns a reference to the underlying [`StateStore`].
    #[must_use]
    pub fn store(&self) -> &Arc<StateStore> {
        &self.store
    }

    /// Returns a reference to the [`AuthManager`].
    #[must_use]
    pub fn auth(&self) -> &Arc<AuthManager> {
        &self.auth
    }

    /// Returns the current timestamp from the configured [`Clock`].
    #[must_use]
    pub fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }

    /// Returns the HTTP/WS port served by the daemon.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Issues a single-use 30s auth nonce and its loopback `/auth?nonce=...` URL.
    pub fn issue_auth_nonce(&self) -> Result<Value, ServerError> {
        let nonce = self.auth.issue_nonce(self.now_ms())?;
        let auth_url = format!(
            "http://127.0.0.1:{}/auth?nonce={}",
            self.port,
            nonce.as_str()
        );
        Ok(json!({
            "nonce": nonce.as_str(),
            "auth_url": auth_url,
            "ttl_seconds": AUTH_NONCE_TTL_MS / 1000
        }))
    }

    /// Dispatches an [`IpcOp`] from the Named Pipe server.
    pub async fn dispatch_ipc(&self, op: IpcOp) -> Result<Value, ServerError> {
        match op {
            IpcOp::Ping => Ok(json!({
                "status": "ok",
                "version": env!("CARGO_PKG_VERSION"),
                "pid": std::process::id(),
                "port": self.port,
            })),
            IpcOp::IssueAuthNonce => self.issue_auth_nonce(),
            IpcOp::ListAgents => {
                let agents = self.list_agents()?;
                to_json(&agents)
            }
            IpcOp::GetAgentDetail { agent_id } => self.get_agent_detail(&agent_id).await,
            IpcOp::GetTimeline { agent_id, limit } => {
                let events = self.get_timeline(&agent_id, limit).await?;
                to_json(&events)
            }
            IpcOp::GetSubagents { parent_id } => {
                let items = self.get_subagents(&parent_id).await?;
                to_json(&items)
            }
            IpcOp::GetAlerts {
                only_unacked,
                limit,
            } => {
                let alerts = self.get_alerts(only_unacked, limit).await?;
                to_json(&alerts)
            }
            IpcOp::GetHistory {
                cursor_updated_at_ms,
                cursor_id,
                limit,
            } => {
                let cursor = match (cursor_updated_at_ms, cursor_id) {
                    (Some(updated_at_ms), Some(id)) => Some(HistoryCursor { updated_at_ms, id }),
                    _ => None,
                };
                let history = self.get_history(cursor, limit).await?;
                to_json(&history)
            }
            IpcOp::GetAllowedTasks => {
                let tasks = self.allowed_task_summaries();
                to_json(&tasks)
            }
            IpcOp::LaunchAllowedTask { actor, task_id } => {
                self.launch_allowed_task(&actor, &task_id).await
            }
            IpcOp::StopAgent {
                actor,
                agent_id,
                reason,
            } => self.stop_agent(&actor, &agent_id, &reason).await,
            IpcOp::AckAlert { actor, alert_id } => self.ack_alert(&actor, &alert_id).await,
            IpcOp::AppPollState { since_seq, limit } => self.app_poll_state(since_seq, limit).await,
            IpcOp::AppUpdateCanvasLayout { actor, nodes } => {
                self.app_update_canvas_layout(&actor, nodes).await
            }
            IpcOp::AppGetAuditLog { limit } => {
                let entries = self.app_get_audit_log(limit).await?;
                to_json(&entries)
            }
        }
    }

    /// Returns a snapshot of active/non-terminal real agents (excluding OS `process_monitor`
    /// rows).
    pub fn list_agents(&self) -> Result<Vec<AgentNode>, ServerError> {
        let all = self
            .store
            .list_live_agents()
            .map_err(|err| ServerError::Store(err.to_string()))?;
        Ok(all
            .into_iter()
            .filter(|a| {
                a.provider != ProviderKind::ProcessMonitor
                    && !matches!(a.status, AgentStatus::Completed | AgentStatus::Stopped)
            })
            .collect())
    }

    /// Returns full detail and recent scrubbed events for `agent_id` (falling back to SQLite for
    /// archived sessions).
    pub async fn get_agent_detail(&self, agent_id: &str) -> Result<Value, ServerError> {
        let agents = self
            .store
            .list_live_agents()
            .map_err(|err| ServerError::Store(err.to_string()))?;
        let found = agents.into_iter().find(|a| a.id == agent_id);
        let node = match found {
            Some(n) => n,
            None => self
                .store
                .get_sessions_by_ids(&[agent_id.to_owned()])
                .await
                .map_err(|err| ServerError::Store(err.to_string()))?
                .into_iter()
                .find(|n| n.provider != ProviderKind::ProcessMonitor)
                .ok_or_else(|| ServerError::NotFound(format!("agent '{agent_id}' not found")))?,
        };
        let events = self.get_timeline(agent_id, 50).await?;
        Ok(json!({
            "agent": node,
            "recent_events": events,
        }))
    }

    /// Returns up to `limit` recent scrubbed events buffered for `agent_id`, falling back to
    /// SQLite when the in-memory ring buffer is empty (e.g., after daemon restart).
    pub async fn get_timeline(
        &self,
        agent_id: &str,
        limit: usize,
    ) -> Result<Vec<NormalizedEvent>, ServerError> {
        let capped = limit.clamp(1, 200);
        let mut events = self
            .store
            .recent_agent_events(agent_id)
            .map_err(|err| ServerError::Store(err.to_string()))?;
        if events.is_empty() {
            events = self
                .store
                .list_agent_events_persisted(agent_id, capped)
                .await
                .map_err(|err| ServerError::Store(err.to_string()))?;
        }
        if events.len() > capped {
            let drain = events.len().saturating_sub(capped);
            let _ = events.drain(..drain);
        }
        Ok(events)
    }

    /// Lists child subagents (active and completed, excluding OS `process_monitor` rows) linked
    /// to `parent_id`, merging in-memory state with SQLite snapshots.
    pub async fn get_subagents(&self, parent_id: &str) -> Result<Vec<AgentNode>, ServerError> {
        let mut by_id: HashMap<String, AgentNode> = HashMap::new();
        let persisted = self
            .store
            .list_children_by_parent(parent_id, 100)
            .await
            .map_err(|err| ServerError::Store(err.to_string()))?;
        for node in persisted {
            if node.provider != ProviderKind::ProcessMonitor {
                by_id.insert(node.id.clone(), node);
            }
        }
        let live = self
            .store
            .list_live_agents()
            .map_err(|err| ServerError::Store(err.to_string()))?;
        for node in live {
            if node.provider != ProviderKind::ProcessMonitor
                && node.parent_id.as_deref() == Some(parent_id)
            {
                by_id.insert(node.id.clone(), node);
            }
        }
        let mut out: Vec<AgentNode> = by_id.into_values().collect();
        out.sort_by(|a, b| {
            b.updated_at_ms
                .cmp(&a.updated_at_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    /// Lists persisted alerts ordered newest-first.
    pub async fn get_alerts(
        &self,
        only_unacked: bool,
        limit: usize,
    ) -> Result<Vec<Alert>, ServerError> {
        self.store
            .list_alerts(only_unacked, limit.clamp(1, 200))
            .await
            .map_err(|err| ServerError::Store(err.to_string()))
    }

    /// Lists historical agent sessions using keyset pagination.
    pub async fn get_history(
        &self,
        cursor: Option<HistoryCursor>,
        limit: usize,
    ) -> Result<Vec<AgentNode>, ServerError> {
        self.store
            .list_history(cursor, limit.clamp(1, 200))
            .await
            .map_err(|err| ServerError::Store(err.to_string()))
    }

    /// Returns read-only summaries of allowlisted tasks (no raw shell flags exposed for editing).
    #[must_use]
    pub fn allowed_task_summaries(&self) -> Vec<Value> {
        self.allowlist
            .allowed_tasks
            .iter()
            .map(|task| {
                json!({
                    "id": task.id,
                    "label": task.label,
                    "description": task.description,
                    "timeout_seconds": task.timeout_seconds,
                    "max_concurrent": task.max_concurrent,
                    "cooldown_seconds": task.cooldown_seconds,
                })
            })
            .collect()
    }

    /// Returns the deterministic verifier status snapshot.
    pub fn verifier_status(&self) -> Result<VerifierStatus, ServerError> {
        let guard = self
            .verifier
            .lock()
            .map_err(|_| ServerError::Internal("verifier lock poisoned".into()))?;
        Ok(guard.status())
    }

    /// Launches a pre-approved task strictly by ID, recording append-only audit outcome.
    pub async fn launch_allowed_task(
        &self,
        actor: &str,
        task_id: &str,
    ) -> Result<Value, ServerError> {
        let now_ms = self.now_ms();
        let authorized_task = {
            let mut policy = self
                .policy
                .lock()
                .map_err(|_| ServerError::Internal("policy lock poisoned".into()))?;
            policy.authorize_launch_task(task_id, now_ms).cloned()
        };

        let task = match authorized_task {
            Ok(task) => task,
            Err(err) => {
                self.record_audit_best_effort(
                    now_ms,
                    actor,
                    "launch_allowed_task",
                    task_id,
                    &err.to_string(),
                    "denied",
                )
                .await;
                return Err(ServerError::Policy(err.to_string()));
            }
        };

        let policy_ref = Arc::clone(&self.policy);
        let id_for_release = task.id.clone();
        let on_exit = Box::new(move || {
            if let Ok(mut guard) = policy_ref.lock() {
                guard.release_task_slot(&id_for_release);
            }
        });

        let spawn_result = self.launcher.spawn_task(&task, on_exit);
        match spawn_result {
            Ok(pid) => {
                if let Ok(mut guard) = self.policy.lock() {
                    guard.record_control_outcome(ControlAction::LaunchTask, true, now_ms);
                }
                self.record_audit_best_effort(
                    now_ms,
                    actor,
                    "launch_allowed_task",
                    &task.id,
                    "allowlisted launch",
                    "completed",
                )
                .await;
                Ok(json!({
                    "task_id": task.id,
                    "pid": pid,
                    "status": "started",
                }))
            }
            Err(err) => {
                if let Ok(mut guard) = self.policy.lock() {
                    guard.release_task_slot(&task.id);
                    guard.record_control_outcome(ControlAction::LaunchTask, false, now_ms);
                }
                self.record_audit_best_effort(
                    now_ms,
                    actor,
                    "launch_allowed_task",
                    &task.id,
                    &err.to_string(),
                    "failed",
                )
                .await;
                Err(err)
            }
        }
    }

    /// Terminates a monitored agent after anti-TOCTOU verification, rate limiting, and auditing.
    pub async fn stop_agent(
        &self,
        actor: &str,
        agent_id: &str,
        reason: &str,
    ) -> Result<Value, ServerError> {
        let now_ms = self.now_ms();
        let clean_reason = self.scrubber.scrub_text(reason);
        let agents = self
            .store
            .list_live_agents()
            .map_err(|err| ServerError::Store(err.to_string()))?;
        let node = agents
            .into_iter()
            .find(|a| a.id == agent_id)
            .ok_or_else(|| ServerError::NotFound(format!("agent '{agent_id}' not found")))?;

        let Some(expected_proc) = node.process else {
            let msg = "agent has no monitored OS process identity";
            self.record_audit_best_effort(now_ms, actor, "stop_agent", agent_id, msg, "denied")
                .await;
            return Err(ServerError::Policy(msg.to_owned()));
        };

        let precheck_res = {
            let policy = self
                .policy
                .lock()
                .map_err(|_| ServerError::Internal("policy lock poisoned".into()))?;
            policy.can_attempt_control(ControlAction::StopAgent, now_ms)
        };
        if let Err(err) = precheck_res {
            self.record_audit_best_effort(
                now_ms,
                actor,
                "stop_agent",
                agent_id,
                &err.to_string(),
                "denied",
            )
            .await;
            return Err(ServerError::Policy(err.to_string()));
        }

        // Run potentially blocking OS process inspection outside `self.policy` mutex and off
        // Tokio async worker threads.
        let inspector = Arc::clone(&self.inspector);
        let target_pid = expected_proc.pid;
        let observed = tokio::task::spawn_blocking(move || inspector.inspect_process(target_pid))
            .await
            .map_err(|err| ServerError::Internal(format!("inspect task panicked: {err}")))?;
        let pre_inspected = PreInspected {
            pid: target_pid,
            observed,
        };

        let policy_res = {
            let mut policy = self
                .policy
                .lock()
                .map_err(|_| ServerError::Internal("policy lock poisoned".into()))?;
            policy.authorize_stop_agent(&expected_proc, &pre_inspected, now_ms)
        };

        if let Err(err) = policy_res {
            self.record_audit_best_effort(
                now_ms,
                actor,
                "stop_agent",
                agent_id,
                &err.to_string(),
                "denied",
            )
            .await;
            return Err(ServerError::Policy(err.to_string()));
        }

        let terminator = Arc::clone(&self.terminator);
        let expected_clone = expected_proc.clone();
        let term_res =
            tokio::task::spawn_blocking(move || terminator.verify_and_terminate(&expected_clone))
                .await
                .map_err(|err| ServerError::Internal(format!("terminate task panicked: {err}")))?;

        match term_res {
            Ok(()) => {
                if let Ok(mut policy) = self.policy.lock() {
                    policy.record_control_outcome(ControlAction::StopAgent, true, now_ms);
                }
                self.record_audit_best_effort(
                    now_ms,
                    actor,
                    "stop_agent",
                    agent_id,
                    &clean_reason,
                    "completed",
                )
                .await;
                Ok(json!({
                    "agent_id": agent_id,
                    "pid": expected_proc.pid,
                    "status": "stopped",
                }))
            }
            Err(err) => {
                if let Ok(mut policy) = self.policy.lock() {
                    policy.record_control_outcome(ControlAction::StopAgent, false, now_ms);
                }
                self.record_audit_best_effort(
                    now_ms,
                    actor,
                    "stop_agent",
                    agent_id,
                    &err.to_string(),
                    "failed",
                )
                .await;
                Err(err)
            }
        }
    }

    /// Acknowledges an alert and logs the action in the append-only audit table.
    pub async fn ack_alert(&self, actor: &str, alert_id: &str) -> Result<Value, ServerError> {
        let now_ms = self.now_ms();
        let updated = self
            .store
            .ack_alert(alert_id, now_ms)
            .await
            .map_err(|err| ServerError::Store(err.to_string()))?;
        let outcome = if updated { "completed" } else { "not_found" };
        self.record_audit_best_effort(now_ms, actor, "ack_alert", alert_id, "alert ack", outcome)
            .await;
        if !updated {
            return Err(ServerError::NotFound(format!(
                "alert '{alert_id}' not found"
            )));
        }
        Ok(json!({ "alert_id": alert_id, "acknowledged": true }))
    }

    /// Builds a full UI synchronization snapshot (`app_poll_state`).
    pub async fn app_poll_state(&self, since_seq: u64, limit: usize) -> Result<Value, ServerError> {
        let capped = limit.clamp(1, 200);
        let events = self
            .store
            .poll_events(since_seq, capped)
            .await
            .map_err(|err| ServerError::Store(err.to_string()))?;
        let last_seq = events.last().map_or(since_seq, |ev| ev.seq);
        let all_agents = self
            .store
            .list_live_agents()
            .map_err(|err| ServerError::Store(err.to_string()))?;
        let alerts = self.get_alerts(false, 100).await?;
        let canvas_nodes = self
            .store
            .list_canvas_nodes()
            .await
            .map_err(|err| ServerError::Store(err.to_string()))?;

        let pinned_ids: HashSet<String> = canvas_nodes
            .iter()
            .filter(|n| n.pinned && !n.hidden)
            .map(|n| n.agent_id.clone())
            .collect();
        let unacked_agent_ids: HashSet<String> = alerts
            .iter()
            .filter(|a| !a.acknowledged && !a.resolved)
            .filter_map(|a| a.agent_id.clone())
            .collect();

        let mut dashboard_agents: Vec<AgentNode> = all_agents
            .into_iter()
            .filter(|a| {
                a.provider != ProviderKind::ProcessMonitor
                    && (!matches!(a.status, AgentStatus::Completed | AgentStatus::Stopped)
                        || pinned_ids.contains(&a.id)
                        || unacked_agent_ids.contains(&a.id))
            })
            .collect();
        let present_ids: HashSet<String> = dashboard_agents.iter().map(|a| a.id.clone()).collect();
        let missing_pinned: Vec<String> = pinned_ids
            .iter()
            .filter(|id| !present_ids.contains(*id))
            .cloned()
            .collect();
        if !missing_pinned.is_empty()
            && let Ok(restored) = self.store.get_sessions_by_ids(&missing_pinned).await
        {
            dashboard_agents.extend(
                restored
                    .into_iter()
                    .filter(|a| a.provider != ProviderKind::ProcessMonitor),
            );
        }

        let subagent_counts = self
            .store
            .count_children_by_parent()
            .await
            .unwrap_or_default();

        let quotas = self
            .store
            .current_quotas()
            .map_err(|err| ServerError::Store(err.to_string()))?;
        let verifier = self.verifier_status()?;

        Ok(json!({
            "events": events,
            "last_seq": last_seq,
            "agents": dashboard_agents,
            "subagent_counts": subagent_counts,
            "alerts": alerts,
            "canvas_nodes": canvas_nodes,
            "quotas": quotas,
            "verifier": verifier,
            "allowed_tasks": self.allowed_task_summaries(),
        }))
    }

    /// Persists canvas coordinates and pin/hide flags (app-only).
    pub async fn app_update_canvas_layout(
        &self,
        actor: &str,
        nodes: Vec<CanvasNodeState>,
    ) -> Result<Value, ServerError> {
        let count = nodes.len();
        if count > 500 {
            return Err(ServerError::Policy(
                "canvas layout update exceeds 500 nodes limit".into(),
            ));
        }
        for node in nodes {
            if !node.x.is_finite() || !node.y.is_finite() {
                return Err(ServerError::Config(
                    "canvas coordinates must be finite numbers".into(),
                ));
            }
            self.store
                .upsert_canvas_node(node)
                .await
                .map_err(|err| ServerError::Store(err.to_string()))?;
        }
        self.record_audit_best_effort(
            self.now_ms(),
            actor,
            "app_update_canvas_layout",
            "canvas",
            &format!("updated {count} nodes"),
            "completed",
        )
        .await;
        Ok(json!({ "updated": count }))
    }

    async fn record_audit_best_effort(
        &self,
        timestamp_ms: i64,
        actor: &str,
        action: &str,
        target: &str,
        reason: &str,
        outcome: &str,
    ) {
        if let Err(err) = self
            .store
            .append_audit(timestamp_ms, actor, action, target, reason, outcome)
            .await
        {
            warn!(
                actor,
                action,
                target,
                outcome,
                error = %err,
                "failed to append audit entry"
            );
        }
    }

    /// Reads recent entries from the append-only audit log (app-only).
    pub async fn app_get_audit_log(
        &self,
        limit: usize,
    ) -> Result<Vec<acc_core::model::AuditEntry>, ServerError> {
        self.store
            .list_audit_log(limit.clamp(1, 200))
            .await
            .map_err(|err| ServerError::Store(err.to_string()))
    }

    /// Spawns configured live source adapters plus the deterministic verifier tick loop,
    /// returning the consumer task handle so shutdown awaits adapters and consumer before
    /// closing `StateStore`.
    pub fn spawn_adapters(
        self: &Arc<Self>,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let (event_tx, mut event_rx) =
            mpsc::channel::<NormalizedEvent>(ADAPTER_EVENT_CHANNEL_CAPACITY);
        let mut adapter_tasks = tokio::task::JoinSet::new();

        if !self.allowlist.watched_sources.headless_ndjson.is_empty() {
            let mut cfg =
                HeadlessAdapterConfig::new(self.allowlist.watched_sources.headless_ndjson.clone());
            // Keep `agy_exe_path` unset here because the daemon runs a single shared quota poller.
            cfg.agy_exe_path = None;
            match HeadlessNdjsonAdapter::new(cfg) {
                Ok(adapter) => {
                    let tx = event_tx.clone();
                    let ct = cancel.clone();
                    adapter_tasks.spawn(async move {
                        if let Err(err) = adapter.run(tx, ct).await {
                            warn!(adapter = adapter.name(), error = %err, "headless adapter stopped");
                        }
                    });
                }
                Err(err) => warn!(error = %err, "failed to initialize HeadlessNdjsonAdapter"),
            }
        }

        if let Some(agy_exe) = crate::config::resolve_agy_exe_path() {
            let tx = event_tx.clone();
            let ct = cancel.clone();
            adapter_tasks.spawn(async move {
                let mut tick = tokio::time::interval(QUOTA_POLL_INTERVAL);
                loop {
                    tokio::select! {
                        () = ct.cancelled() => break,
                        _ = tick.tick() => {
                            let now_ms = SystemClock.now_ms();
                            match poll_agy_usage(&agy_exe, now_ms).await {
                                Ok(buckets) if !buckets.is_empty() => {
                                    let event = NormalizedEvent {
                                        seq: 0,
                                        timestamp_ms: now_ms,
                                        provider: ProviderKind::HeadlessNdjson,
                                        agent_id: "global:quota".to_owned(),
                                        kind: EventKind::QuotaUpdated { buckets },
                                    };
                                    if tx.send(event).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    debug!(error = %err, "global quota poll unavailable");
                                }
                            }
                        }
                    }
                }
            });
        }

        let transcript_cfg =
            TranscriptAdapterConfig::new(&self.allowlist.watched_sources.antigravity_brain_dir);
        match AntigravityTranscriptAdapter::new(transcript_cfg) {
            Ok(adapter) => {
                let tx = event_tx.clone();
                let ct = cancel.clone();
                adapter_tasks.spawn(async move {
                    if let Err(err) = adapter.run(tx, ct).await {
                        warn!(adapter = adapter.name(), error = %err, "transcript adapter stopped");
                    }
                });
            }
            Err(err) => warn!(error = %err, "failed to initialize AntigravityTranscriptAdapter"),
        }

        drop(event_tx);

        let svc = Arc::clone(self);
        tokio::spawn(async move {
            match svc
                .store
                .prune_all_process_monitor_sessions(svc.now_ms())
                .await
            {
                Ok(removed) if removed > 0 => {
                    info!(
                        removed,
                        "pruned OS process_monitor rows from agent_sessions"
                    );
                }
                Ok(_) => {}
                Err(err) => {
                    warn!(error = %err, "failed to prune process_monitor sessions");
                }
            }
            match svc.store.resolve_orphaned_alerts(svc.now_ms()).await {
                Ok(resolved) if resolved > 0 => {
                    info!(resolved, "auto-resolved orphaned alerts at startup");
                }
                Ok(_) => {}
                Err(err) => {
                    warn!(error = %err, "failed to auto-resolve orphaned alerts");
                }
            }

            let mut ticker = tokio::time::interval(VERIFIER_TICK_INTERVAL);
            loop {
                tokio::select! {
                    () = cancel.cancelled() => {
                        info!("adapter consumer loop stopped");
                        break;
                    }
                    maybe_event = event_rx.recv() => {
                        let Some(event) = maybe_event else {
                            debug!("all source adapters exited");
                            break;
                        };
                        svc.ingest_event(event).await;
                    }
                    _ = ticker.tick() => {
                        svc.run_verifier_tick().await;
                    }
                }
            }
            let drain = async { while adapter_tasks.join_next().await.is_some() {} };
            if tokio::time::timeout(Duration::from_secs(2), drain)
                .await
                .is_err()
            {
                warn!(
                    remaining = adapter_tasks.len(),
                    "adapter shutdown timed out; aborting remaining adapters"
                );
                adapter_tasks.abort_all();
                while adapter_tasks.join_next().await.is_some() {}
            }
        })
    }

    /// Ingests a normalized event into SQLite WAL, persists updated agent session snapshots for
    /// `Historial`, runs deterministic verification, and resolves stale alerts on terminal/idle
    /// states.
    pub async fn ingest_event(&self, event: NormalizedEvent) {
        let now_ms = self.now_ms();
        let kind_mutates_agent = matches!(
            event.kind,
            EventKind::AgentUpserted { .. }
                | EventKind::StatusChanged { .. }
                | EventKind::StepsUpdated { .. }
                | EventKind::ToolStarted { .. }
                | EventKind::TokenUsageUpdated { .. }
        );
        let kind_updates_lifecycle = matches!(
            event.kind,
            EventKind::AgentUpserted { .. } | EventKind::StatusChanged { .. }
        );

        let persisted = match self.store.record_event(event).await {
            Ok(ev) => ev,
            Err(err) => {
                warn!(error = %err, "failed to persist event");
                return;
            }
        };

        let Ok(agents) = self.store.list_live_agents() else {
            return;
        };
        let Some(node) = agents.iter().find(|a| a.id == persisted.agent_id).cloned() else {
            return;
        };

        if kind_mutates_agent && let Err(err) = self.store.upsert_agent(node.clone()).await {
            warn!(agent_id = %node.id, error = %err, "failed to persist agent session snapshot");
        }

        if kind_updates_lifecycle {
            if matches!(node.status, AgentStatus::Completed | AgentStatus::Stopped) {
                for rule_id in ["step_timeout", "auth_blocked", "consecutive_errors"] {
                    self.resolve_rule_and_broadcast(&node.id, rule_id, now_ms, "Sesión finalizada")
                        .await;
                }
            } else if node.status == AgentStatus::Idle {
                for rule_id in ["step_timeout", "auth_blocked", "consecutive_errors"] {
                    self.resolve_rule_and_broadcast(
                        &node.id,
                        rule_id,
                        now_ms,
                        "Agente inactivo sin bloqueo",
                    )
                    .await;
                }
            } else if node.status == AgentStatus::Active {
                self.resolve_rule_and_broadcast(
                    &node.id,
                    "auth_blocked",
                    now_ms,
                    "Agente recuperado en estado Activo",
                )
                .await;
            }
        }

        let actions = match self.verifier.lock() {
            Ok(mut guard) => guard.evaluate_event(&persisted, &node, now_ms),
            Err(_) => return,
        };
        self.persist_verifier_actions(actions, now_ms).await;
    }

    async fn resolve_rule_and_broadcast(
        &self,
        agent_id: &str,
        rule_id: &str,
        now_ms: i64,
        reason: &str,
    ) {
        match self
            .store
            .resolve_alerts_by_rule(agent_id, rule_id, now_ms, reason)
            .await
        {
            Ok(changed) if changed > 0 => {
                let event = NormalizedEvent {
                    seq: 0,
                    timestamp_ms: now_ms,
                    provider: ProviderKind::External("verifier".to_owned()),
                    agent_id: agent_id.to_owned(),
                    kind: EventKind::AlertResolved {
                        agent_id: Some(agent_id.to_owned()),
                        rule_id: rule_id.to_owned(),
                        resolved_at_ms: now_ms,
                        reason: reason.to_owned(),
                    },
                };
                if let Err(err) = self.store.record_event(event).await {
                    warn!(agent_id, rule_id, error = %err, "failed to broadcast AlertResolved");
                }
            }
            Ok(_) => {}
            Err(err) => {
                warn!(agent_id, rule_id, error = %err, "failed to resolve alerts");
            }
        }
    }

    async fn run_verifier_tick(&self) {
        let now_ms = self.now_ms();
        let Ok(agents) = self.store.list_live_agents() else {
            return;
        };
        let actions = match self.verifier.lock() {
            Ok(mut guard) => guard.evaluate_tick(&agents, &[], &[], now_ms),
            Err(_) => return,
        };
        self.persist_verifier_actions(actions, now_ms).await;
    }

    async fn persist_verifier_actions(&self, actions: Vec<VerifierAction>, now_ms: i64) {
        for action in actions {
            match action {
                VerifierAction::Raised(alert) => {
                    if let Err(err) = self.store.raise_alert(alert).await {
                        warn!(error = %err, "failed to persist verifier alert");
                    }
                }
                VerifierAction::Resolved { agent_id, rule_id } => {
                    self.resolve_rule_and_broadcast(
                        &agent_id,
                        rule_id,
                        now_ms,
                        "Condición despejada por el verificador",
                    )
                    .await;
                }
            }
        }
    }
}

struct PreInspected {
    pid: u32,
    observed: Option<ProcessIdentity>,
}

impl ProcessInspector for PreInspected {
    fn inspect_process(&self, pid: u32) -> Option<ProcessIdentity> {
        if pid == self.pid {
            self.observed.clone()
        } else {
            None
        }
    }
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<Value, ServerError> {
    serde_json::to_value(value).map_err(|err| ServerError::Internal(err.to_string()))
}
