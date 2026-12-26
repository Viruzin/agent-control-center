//! Process monitoring adapter backed by `sysinfo` (`default-features = false, features = ["system"]`),
//! tracking target agent executables plus their child process tree and providing fresh anti-TOCTOU
//! inspections via [`acc_core::policy::ProcessInspector`].

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use acc_core::model::{
    AgentNode, AgentRole, AgentStatus, EventKind, NormalizedEvent, ProcessIdentity, ProviderKind,
    TokenUsage,
};
use acc_core::policy::{Clock, ProcessInspector, SystemClock, strip_verbatim_disk_prefix};
use acc_core::scrub::SecretScrubber;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::{AdapterError, AgentSourceAdapter, BoxFuture};

/// Snapshot of a single OS process captured by a [`ProcessSnapshotSource`].
#[derive(Debug, Clone, PartialEq)]
pub struct ObservedProcess {
    /// OS process identifier.
    pub pid: u32,
    /// Optional parent process identifier.
    pub parent_pid: Option<u32>,
    /// Executable file name (e.g., `agy.exe`).
    pub name: String,
    /// Process creation timestamp in Unix epoch seconds.
    pub start_time_secs: u64,
    /// Canonical executable path on disk (without Windows `\\?\` prefix).
    pub executable_path: String,
    /// CPU utilization percentage (note: first sample in `sysinfo` on Windows is `0.0`).
    pub cpu_percent: Option<f32>,
    /// Resident memory usage in bytes.
    pub memory_bytes: Option<u64>,
}

impl ObservedProcess {
    /// Converts this observation into [`ProcessIdentity`] for telemetry and anti-TOCTOU checks.
    #[must_use]
    pub fn to_identity(&self) -> ProcessIdentity {
        ProcessIdentity {
            pid: self.pid,
            start_time_secs: self.start_time_secs,
            executable_path: self.executable_path.clone(),
            cpu_percent: self.cpu_percent,
            memory_bytes: self.memory_bytes,
        }
    }
}

/// Abstract process enumerator enabling deterministic unit testing without OS process churn.
pub trait ProcessSnapshotSource: Send + Sync {
    /// Refreshes and returns all currently running processes.
    fn refresh_all(&self) -> Vec<ObservedProcess>;

    /// Refreshes and inspects a single `pid` directly (used for anti-TOCTOU checks).
    fn inspect_pid(&self, pid: u32) -> Option<ObservedProcess>;
}

/// Production [`ProcessSnapshotSource`] backed by `sysinfo::System`.
pub struct SysinfoProcessSource {
    system: Mutex<System>,
}

impl SysinfoProcessSource {
    /// Creates a lightweight `sysinfo::System` instance without eager scanning.
    #[must_use]
    pub fn new() -> Self {
        Self {
            system: Mutex::new(System::new()),
        }
    }
}

impl Default for SysinfoProcessSource {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessSnapshotSource for SysinfoProcessSource {
    fn refresh_all(&self) -> Vec<ObservedProcess> {
        let mut sys = match self.system.lock() {
            Ok(guard) => guard,
            Err(_) => {
                warn!("sysinfo mutex poisoned during refresh_all");
                return Vec::new();
            }
        };
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_cpu()
                .with_memory()
                .with_exe(UpdateKind::OnlyIfNotSet),
        );
        sys.processes().values().map(process_from_sysinfo).collect()
    }

    fn inspect_pid(&self, pid: u32) -> Option<ObservedProcess> {
        let mut sys = match self.system.lock() {
            Ok(guard) => guard,
            Err(_) => {
                warn!("sysinfo mutex poisoned during inspect_pid");
                return None;
            }
        };
        let target = [Pid::from_u32(pid)];
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&target),
            true,
            ProcessRefreshKind::nothing()
                .with_cpu()
                .with_memory()
                .with_exe(UpdateKind::Always),
        );
        sys.process(target[0]).map(process_from_sysinfo)
    }
}

impl ProcessInspector for SysinfoProcessSource {
    fn inspect_process(&self, pid: u32) -> Option<ProcessIdentity> {
        self.inspect_pid(pid).map(|obs| obs.to_identity())
    }
}

fn process_from_sysinfo(proc_info: &sysinfo::Process) -> ObservedProcess {
    let exe = proc_info
        .exe()
        .map(|path| {
            strip_verbatim_disk_prefix(path)
                .to_string_lossy()
                .into_owned()
        })
        .unwrap_or_default();
    ObservedProcess {
        pid: proc_info.pid().as_u32(),
        parent_pid: proc_info.parent().map(Pid::as_u32),
        name: proc_info.name().to_string_lossy().into_owned(),
        start_time_secs: proc_info.start_time(),
        executable_path: exe,
        cpu_percent: Some(proc_info.cpu_usage()),
        memory_bytes: Some(proc_info.memory()),
    }
}

/// Configuration for [`ProcessMonitorAdapter`].
#[derive(Debug, Clone)]
pub struct ProcessMonitorConfig {
    /// Executable names tracked as root agent processes (e.g., `["agy.exe"]`).
    pub process_names: Vec<String>,
    /// Polling interval between `sysinfo` refreshes.
    pub poll_interval: Duration,
}

impl ProcessMonitorConfig {
    /// Creates a configuration with the default 2-second poll interval.
    #[must_use]
    pub fn new(process_names: Vec<String>) -> Self {
        Self {
            process_names,
            poll_interval: Duration::from_secs(2),
        }
    }
}

/// Adapter that monitors configured agent executables and their descendant subprocess trees.
pub struct ProcessMonitorAdapter {
    config: ProcessMonitorConfig,
    source: Arc<dyn ProcessSnapshotSource>,
    scrubber: Arc<SecretScrubber>,
    tracked: Arc<Mutex<HashMap<u32, u64>>>,
}

impl ProcessMonitorAdapter {
    /// Creates a production monitor backed by [`SysinfoProcessSource`].
    pub fn new(config: ProcessMonitorConfig) -> Result<Self, AdapterError> {
        Self::with_source(config, Arc::new(SysinfoProcessSource::new()))
    }

    /// Creates a monitor using a custom [`ProcessSnapshotSource`] (e.g., mock in tests).
    pub fn with_source(
        config: ProcessMonitorConfig,
        source: Arc<dyn ProcessSnapshotSource>,
    ) -> Result<Self, AdapterError> {
        let scrubber = SecretScrubber::new()
            .map_err(|err| AdapterError::Config(format!("secret scrubber init failed: {err}")))?;
        Ok(Self {
            config,
            source,
            scrubber: Arc::new(scrubber),
            tracked: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Runs a single synchronous polling pass and returns normalized upsert/completion events.
    #[must_use]
    pub fn poll_once(&self, now_ms: i64) -> Vec<NormalizedEvent> {
        let snapshot = self.source.refresh_all();
        let target_names: HashSet<String> = self
            .config
            .process_names
            .iter()
            .map(|n| n.to_ascii_lowercase())
            .collect();

        let mut children_by_parent: HashMap<u32, Vec<&ObservedProcess>> = HashMap::new();
        let mut by_pid: HashMap<u32, &ObservedProcess> = HashMap::new();
        let mut roots = Vec::new();

        for proc_info in &snapshot {
            by_pid.insert(proc_info.pid, proc_info);
            if let Some(ppid) = proc_info.parent_pid {
                children_by_parent.entry(ppid).or_default().push(proc_info);
            }
            if target_names.contains(&proc_info.name.to_ascii_lowercase()) {
                roots.push(proc_info.pid);
            }
        }

        // Expand BFS across descendants of every matching root executable.
        let mut matched: HashSet<u32> = HashSet::new();
        let mut root_set: HashSet<u32> = HashSet::new();
        let mut stack = Vec::new();
        for pid in roots {
            if matched.insert(pid) {
                root_set.insert(pid);
                stack.push(pid);
            }
        }
        while let Some(pid) = stack.pop() {
            if let Some(children) = children_by_parent.get(&pid) {
                for child in children {
                    if matched.insert(child.pid) {
                        stack.push(child.pid);
                    }
                }
            }
        }

        let mut tracked = match self.tracked.lock() {
            Ok(guard) => guard,
            Err(_) => {
                warn!("process monitor tracking mutex poisoned");
                return Vec::new();
            }
        };

        let mut events = Vec::new();
        let mut next_tracked: HashMap<u32, u64> = HashMap::new();

        for pid in &matched {
            let Some(proc_info) = by_pid.get(pid) else {
                continue;
            };
            next_tracked.insert(*pid, proc_info.start_time_secs);

            let is_root = root_set.contains(pid);
            let parent_id = if is_root {
                None
            } else {
                proc_info.parent_pid.and_then(|ppid| {
                    by_pid
                        .get(&ppid)
                        .filter(|_| matched.contains(&ppid))
                        .map(|parent| process_agent_id(parent.pid, parent.start_time_secs))
                })
            };

            let agent_id = process_agent_id(proc_info.pid, proc_info.start_time_secs);
            let node = AgentNode {
                id: agent_id.clone(),
                parent_id,
                name: self.scrubber.scrub_text(&proc_info.name),
                role: if is_root {
                    AgentRole::Coordinator
                } else {
                    AgentRole::Worker
                },
                provider: ProviderKind::ProcessMonitor,
                status: AgentStatus::Active,
                current_task: Some(format!("PID {}", proc_info.pid)),
                current_file: None,
                current_url: None,
                blocked_reason: None,
                steps: Vec::new(),
                action_count: 0,
                current_tool: None,
                token_usage: TokenUsage::default(),
                process: Some(proc_info.to_identity()),
                started_at_ms: i64::try_from(proc_info.start_time_secs)
                    .unwrap_or(0)
                    .saturating_mul(1_000),
                updated_at_ms: now_ms,
                completed_at_ms: None,
            };
            events.push(NormalizedEvent {
                seq: 0,
                timestamp_ms: now_ms,
                provider: ProviderKind::ProcessMonitor,
                agent_id,
                kind: EventKind::AgentUpserted {
                    node: Box::new(node),
                },
            });
        }

        // Emit completion for tracked processes that exited or were replaced (different start_time).
        for (old_pid, old_start) in tracked.iter() {
            let still_same = next_tracked
                .get(old_pid)
                .is_some_and(|new_start| new_start == old_start);
            if !still_same {
                let agent_id = process_agent_id(*old_pid, *old_start);
                events.push(NormalizedEvent {
                    seq: 0,
                    timestamp_ms: now_ms,
                    provider: ProviderKind::ProcessMonitor,
                    agent_id,
                    kind: EventKind::StatusChanged {
                        status: AgentStatus::Completed,
                        reason: Some("process exited".to_owned()),
                    },
                });
            }
        }

        *tracked = next_tracked;
        events
    }
}

impl ProcessInspector for ProcessMonitorAdapter {
    fn inspect_process(&self, pid: u32) -> Option<ProcessIdentity> {
        self.source.inspect_pid(pid).map(|obs| obs.to_identity())
    }
}

fn process_agent_id(pid: u32, start_time_secs: u64) -> String {
    format!("proc:{pid}:{start_time_secs}")
}

impl AgentSourceAdapter for ProcessMonitorAdapter {
    fn name(&self) -> &'static str {
        "process_monitor"
    }

    fn provider(&self) -> ProviderKind {
        ProviderKind::ProcessMonitor
    }

    fn run<'a>(
        &'a self,
        event_tx: mpsc::Sender<NormalizedEvent>,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<(), AdapterError>> {
        Box::pin(async move {
            let mut ticker =
                tokio::time::interval(self.config.poll_interval.max(Duration::from_millis(200)));

            loop {
                tokio::select! {
                    () = cancel.cancelled() => return Ok(()),
                    _ = ticker.tick() => {
                        let runner = ProcessMonitorAdapter {
                            config: self.config.clone(),
                            source: Arc::clone(&self.source),
                            scrubber: Arc::clone(&self.scrubber),
                            tracked: Arc::clone(&self.tracked),
                        };
                        let events = tokio::task::spawn_blocking(move || {
                            runner.poll_once(SystemClock.now_ms())
                        })
                        .await
                        .unwrap_or_default();

                        for event in events {
                            if event_tx.send(event).await.is_err() {
                                return Err(AdapterError::ChannelClosed);
                            }
                        }
                    }
                }
            }
        })
    }
}
