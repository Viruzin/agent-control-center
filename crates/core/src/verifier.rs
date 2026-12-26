//! Deterministic zero-token verifier (Capa A, 24/7) with hysteresis, cooldown,
//! bounded per-agent state, and status reporting for the control-center widget.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::model::{
    AgentNode, AgentStatus, Alert, AlertSeverity, EventKind, NormalizedEvent, ProcessIdentity,
};
use crate::policy::{
    VerifierRulesConfig, has_allowed_extension, has_safe_windows_components, is_path_within_dir,
};
use crate::scrub::SecretScrubber;

/// Default cooldown suppressing alert flapping after a rule clears.
pub const DEFAULT_COOLDOWN_MS: i64 = 300_000;

/// Operating mode reported to the `VERIFICADOR` widget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifierMode {
    /// Capa A deterministic local checks (0 tokens, always active).
    DeterministicOnly,
}

/// Summary snapshot rendered in the top-bar `VERIFICADOR: ACTIVO` widget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierStatus {
    /// Whether the verifier loop is actively evaluating events.
    pub active: bool,
    /// Current verifier execution mode.
    pub mode: VerifierMode,
    /// Timestamp of the last evaluation in milliseconds since Unix epoch.
    pub last_check_ms: i64,
    /// Number of rules enforced by this verifier instance.
    pub active_rules_count: usize,
    /// Number of rule latches currently in the triggered state.
    pub active_alerts_count: usize,
    /// Optional label describing the most recently evaluated target.
    pub current_target: Option<String>,
}

/// Active execution lock metadata evaluated for staleness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockSnapshot {
    /// Agent or source identifier owning the lock.
    pub agent_id: String,
    /// Lock file creation/acquisition timestamp in milliseconds since Unix epoch.
    pub acquired_at_ms: i64,
    /// Most recent progress timestamp observed while the lock was held.
    pub last_progress_ms: i64,
}

/// File write attempt checked against allowed directory and extension rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteCheckInput {
    /// Agent attempting the write.
    pub agent_id: String,
    /// Candidate canonical file path to validate.
    pub candidate_path: String,
    /// Canonical authorized root directory for this source.
    pub allowed_write_dir: String,
    /// Allowed file extensions (e.g., `[".md"]`).
    pub allowed_extensions: Vec<String>,
}

/// Action emitted by [`DeterministicVerifier`] when a rule latch transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifierAction {
    /// A rule transitioned from inactive to active; emit a new sanitized alert.
    Raised(Alert),
    /// A previously active rule satisfied its clearance condition.
    Resolved {
        /// Scoped agent identifier.
        agent_id: String,
        /// Rule identifier that cleared.
        rule_id: &'static str,
    },
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct AlertKey {
    agent_id: String,
    rule_id: &'static str,
}

#[derive(Debug, Default, Clone)]
struct RuleLatch {
    active: bool,
    last_emitted_ms: Option<i64>,
}

const RULE_STEP_TIMEOUT: &str = "step_timeout";
const RULE_CONSECUTIVE_ERRORS: &str = "consecutive_errors";
const RULE_AUTH_BLOCKED: &str = "auth_blocked";
const RULE_STALE_LOCK: &str = "stale_lock";
const RULE_DISALLOWED_WRITE: &str = "disallowed_write";
const RULE_DISALLOWED_EXTENSION: &str = "disallowed_extension";
const RULE_ORPHAN_PROCESS: &str = "orphan_process";

const ACTIVE_RULES_COUNT: usize = 7;

/// Pure, I/O-free deterministic verifier enforcing V1 safety and health rules.
pub struct DeterministicVerifier {
    rules: VerifierRulesConfig,
    cooldown_ms: i64,
    scrubber: SecretScrubber,
    latches: HashMap<AlertKey, RuleLatch>,
    consecutive_errors: HashMap<String, u32>,
    last_seen_ms: HashMap<String, i64>,
    alert_seq: u64,
    last_check_ms: i64,
    current_target: Option<String>,
}

impl DeterministicVerifier {
    /// Creates a verifier using the supplied rules and scrubber.
    #[must_use]
    pub fn new(rules: VerifierRulesConfig, scrubber: SecretScrubber, cooldown_ms: i64) -> Self {
        Self {
            rules,
            cooldown_ms: cooldown_ms.max(0),
            scrubber,
            latches: HashMap::new(),
            consecutive_errors: HashMap::new(),
            last_seen_ms: HashMap::new(),
            alert_seq: 0,
            last_check_ms: 0,
            current_target: None,
        }
    }

    /// Evaluates a single normalized event against stateful error and auth rules.
    pub fn evaluate_event(
        &mut self,
        event: &NormalizedEvent,
        node: &AgentNode,
        now_ms: i64,
    ) -> Vec<VerifierAction> {
        self.last_check_ms = now_ms;
        self.last_seen_ms.insert(event.agent_id.clone(), now_ms);
        self.current_target = Some(format!("event · {}", event.agent_id));

        let mut actions = Vec::new();
        let is_terminal = matches!(node.status, AgentStatus::Completed | AgentStatus::Stopped);

        match &event.kind {
            EventKind::StatusChanged { status, reason } => {
                if *status == AgentStatus::Error {
                    let count = self.bump_error(&event.agent_id);
                    if count >= self.rules.max_consecutive_errors {
                        let detail = reason
                            .as_deref()
                            .unwrap_or("consecutive error threshold reached");
                        if let Some(action) = self.apply_latch(
                            &event.agent_id,
                            RULE_CONSECUTIVE_ERRORS,
                            AlertSeverity::Warning,
                            "Repeated agent errors",
                            &format!("{count} consecutive errors: {detail}"),
                            true,
                            false,
                            now_ms,
                        ) {
                            actions.push(action);
                        }
                    }
                } else if !is_terminal {
                    self.consecutive_errors.remove(&event.agent_id);
                    if let Some(action) = self.apply_latch(
                        &event.agent_id,
                        RULE_CONSECUTIVE_ERRORS,
                        AlertSeverity::Warning,
                        "Repeated agent errors",
                        "cleared after healthy status",
                        false,
                        true,
                        now_ms,
                    ) {
                        actions.push(action);
                    }
                }

                let auth_hit = *status == AgentStatus::BlockedAuth;
                let auth_clear = *status != AgentStatus::BlockedAuth;
                if let Some(action) = self.apply_latch(
                    &event.agent_id,
                    RULE_AUTH_BLOCKED,
                    AlertSeverity::Critical,
                    "Authentication required",
                    reason
                        .as_deref()
                        .unwrap_or("agent requires manual authentication outside dashboard"),
                    auth_hit,
                    auth_clear,
                    now_ms,
                ) {
                    actions.push(action);
                }
            }
            EventKind::ToolStarted { .. } | EventKind::StepsUpdated { .. } => {
                self.consecutive_errors.remove(&event.agent_id);
                if let Some(action) = self.apply_latch(
                    &event.agent_id,
                    RULE_CONSECUTIVE_ERRORS,
                    AlertSeverity::Warning,
                    "Repeated agent errors",
                    "cleared after new progress",
                    false,
                    true,
                    now_ms,
                ) {
                    actions.push(action);
                }
                if let Some(action) = self.apply_latch(
                    &event.agent_id,
                    RULE_STEP_TIMEOUT,
                    AlertSeverity::Warning,
                    "Agent step timeout",
                    "cleared after new progress",
                    false,
                    true,
                    now_ms,
                ) {
                    actions.push(action);
                }
            }
            EventKind::LogLine { message } if looks_like_auth_failure(message) => {
                if let Some(action) = self.apply_latch(
                    &event.agent_id,
                    RULE_AUTH_BLOCKED,
                    AlertSeverity::Critical,
                    "Authentication error detected",
                    message,
                    true,
                    false,
                    now_ms,
                ) {
                    actions.push(action);
                }
            }
            EventKind::AgentUpserted { .. }
            | EventKind::TokenUsageUpdated { .. }
            | EventKind::QuotaUpdated { .. }
            | EventKind::AlertRaised { .. }
            | EventKind::AlertResolved { .. }
            | EventKind::LogLine { .. } => {}
        }

        if is_terminal {
            for rule_id in [
                RULE_STEP_TIMEOUT,
                RULE_CONSECUTIVE_ERRORS,
                RULE_AUTH_BLOCKED,
            ] {
                if let Some(action) = self.apply_latch(
                    &event.agent_id,
                    rule_id,
                    AlertSeverity::Advisory,
                    "",
                    "",
                    false,
                    true,
                    now_ms,
                ) {
                    actions.push(action);
                }
            }
            self.consecutive_errors.remove(&event.agent_id);
        }

        actions
    }

    /// Evaluates a proposed or observed file write against path containment and extension rules.
    pub fn evaluate_write(&mut self, check: &WriteCheckInput, now_ms: i64) -> Vec<VerifierAction> {
        self.last_check_ms = now_ms;
        self.last_seen_ms.insert(check.agent_id.clone(), now_ms);
        self.current_target = Some(format!("write_check · {}", check.agent_id));

        let mut actions = Vec::new();
        let candidate = Path::new(&check.candidate_path);
        let root = Path::new(&check.allowed_write_dir);

        let safe_and_contained =
            has_safe_windows_components(candidate) && is_path_within_dir(candidate, root);

        if !safe_and_contained {
            if let Some(action) = self.apply_latch(
                &check.agent_id,
                RULE_DISALLOWED_WRITE,
                AlertSeverity::Critical,
                "Disallowed write path",
                &format!(
                    "write target '{}' escapes or violates '{}'",
                    check.candidate_path, check.allowed_write_dir
                ),
                true,
                false,
                now_ms,
            ) {
                actions.push(action);
            }
            return actions;
        }

        if self.rules.enforce_allowed_extensions
            && !has_allowed_extension(candidate, &check.allowed_extensions)
            && let Some(action) = self.apply_latch(
                &check.agent_id,
                RULE_DISALLOWED_EXTENSION,
                AlertSeverity::Warning,
                "Disallowed file extension",
                &format!(
                    "write target '{}' is outside allowed extensions {:?}",
                    check.candidate_path, check.allowed_extensions
                ),
                true,
                false,
                now_ms,
            )
        {
            actions.push(action);
        }

        actions
    }

    /// Periodically evaluates time-based rules (`step_timeout`, `stale_lock`, `orphan_process`)
    /// even when agents stop emitting events.
    pub fn evaluate_tick(
        &mut self,
        nodes: &[AgentNode],
        locks: &[LockSnapshot],
        observed_processes: &[ProcessIdentity],
        now_ms: i64,
    ) -> Vec<VerifierAction> {
        self.last_check_ms = now_ms;
        let mut actions = Vec::new();
        let timeout_ms = i64::try_from(self.rules.default_step_timeout_seconds)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000);
        let stale_lock_ms = i64::try_from(self.rules.stale_lock_minutes)
            .unwrap_or(i64::MAX)
            .saturating_mul(60_000);

        let mut known_pids = HashSet::new();

        for node in nodes {
            self.last_seen_ms.insert(node.id.clone(), now_ms);
            if let Some(proc_info) = &node.process
                && !matches!(node.status, AgentStatus::Completed | AgentStatus::Stopped)
            {
                known_pids.insert(proc_info.pid);
            }

            let is_active = node.status == AgentStatus::Active;
            let elapsed_ms = now_ms.saturating_sub(node.updated_at_ms);
            let timed_out = is_active && elapsed_ms >= timeout_ms;
            let cleared = !is_active || elapsed_ms < timeout_ms;

            self.current_target = Some(format!("{RULE_STEP_TIMEOUT} · {}", node.id));
            if let Some(action) = self.apply_latch(
                &node.id,
                RULE_STEP_TIMEOUT,
                AlertSeverity::Warning,
                "Agent step timeout",
                &format!(
                    "no progress for {} s (limit {} s)",
                    elapsed_ms / 1_000,
                    self.rules.default_step_timeout_seconds
                ),
                timed_out,
                cleared,
                now_ms,
            ) {
                actions.push(action);
            }
        }

        let mut active_lock_ids = HashSet::new();
        for lock in locks {
            active_lock_ids.insert(lock.agent_id.clone());
            self.last_seen_ms.insert(lock.agent_id.clone(), now_ms);
            let ref_ms = lock.last_progress_ms.max(lock.acquired_at_ms);
            let age_ms = now_ms.saturating_sub(ref_ms);
            let stale = age_ms >= stale_lock_ms;
            if let Some(action) = self.apply_latch(
                &lock.agent_id,
                RULE_STALE_LOCK,
                AlertSeverity::Warning,
                "Stale execution lock",
                &format!(
                    "lock age {} min (limit {} min)",
                    age_ms / 60_000,
                    self.rules.stale_lock_minutes
                ),
                stale,
                !stale,
                now_ms,
            ) {
                actions.push(action);
            }
        }

        let lock_keys_to_clear: Vec<String> = self
            .latches
            .iter()
            .filter(|(k, v)| {
                k.rule_id == RULE_STALE_LOCK && v.active && !active_lock_ids.contains(&k.agent_id)
            })
            .map(|(k, _)| k.agent_id.clone())
            .collect();
        for agent_id in lock_keys_to_clear {
            if let Some(action) = self.apply_latch(
                &agent_id,
                RULE_STALE_LOCK,
                AlertSeverity::Warning,
                "",
                "",
                false,
                true,
                now_ms,
            ) {
                actions.push(action);
            }
        }

        let mut orphan_keys = HashSet::new();
        for proc_info in observed_processes {
            if !known_pids.contains(&proc_info.pid) {
                let key = format!("pid:{}", proc_info.pid);
                orphan_keys.insert(key.clone());
                if let Some(action) = self.apply_latch(
                    &key,
                    RULE_ORPHAN_PROCESS,
                    AlertSeverity::Advisory,
                    "Orphan agent process",
                    &format!(
                        "process pid={} ({}) has no active session",
                        proc_info.pid, proc_info.executable_path
                    ),
                    true,
                    false,
                    now_ms,
                ) {
                    actions.push(action);
                }
            }
        }

        let orphans_to_clear: Vec<String> = self
            .latches
            .iter()
            .filter(|(k, v)| {
                k.rule_id == RULE_ORPHAN_PROCESS && v.active && !orphan_keys.contains(&k.agent_id)
            })
            .map(|(k, _)| k.agent_id.clone())
            .collect();
        for orphan_id in orphans_to_clear {
            if let Some(action) = self.apply_latch(
                &orphan_id,
                RULE_ORPHAN_PROCESS,
                AlertSeverity::Advisory,
                "",
                "",
                false,
                true,
                now_ms,
            ) {
                actions.push(action);
            }
        }

        actions
    }

    /// Removes stale inactive tracking state older than `retention_ms` while preserving
    /// any active latches so memory stays bounded over long daemon lifetimes.
    pub fn prune_stale(&mut self, retention_ms: i64, now_ms: i64) {
        let expired: HashSet<String> = self
            .last_seen_ms
            .iter()
            .filter(|(_, seen_ms)| now_ms.saturating_sub(**seen_ms) > retention_ms)
            .map(|(id, _)| id.clone())
            .collect();

        if expired.is_empty() {
            return;
        }

        self.latches
            .retain(|key, latch| latch.active || !expired.contains(&key.agent_id));
        self.consecutive_errors
            .retain(|id, _| !expired.contains(id));
        self.last_seen_ms.retain(|id, _| !expired.contains(id));
    }

    /// Returns a serializable status snapshot for the `VERIFICADOR: ACTIVO` widget.
    #[must_use]
    pub fn status(&self) -> VerifierStatus {
        let active_alerts_count = self.latches.values().filter(|latch| latch.active).count();
        VerifierStatus {
            active: true,
            mode: VerifierMode::DeterministicOnly,
            last_check_ms: self.last_check_ms,
            active_rules_count: ACTIVE_RULES_COUNT,
            active_alerts_count,
            current_target: self.current_target.clone(),
        }
    }

    fn bump_error(&mut self, agent_id: &str) -> u32 {
        let entry = self
            .consecutive_errors
            .entry(agent_id.to_owned())
            .or_insert(0);
        *entry = entry.saturating_add(1);
        *entry
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_latch(
        &mut self,
        agent_id: &str,
        rule_id: &'static str,
        severity: AlertSeverity,
        title: &str,
        detail: &str,
        triggered: bool,
        cleared: bool,
        now_ms: i64,
    ) -> Option<VerifierAction> {
        let key = AlertKey {
            agent_id: agent_id.to_owned(),
            rule_id,
        };
        let entry = self.latches.entry(key).or_default();

        if !entry.active && triggered {
            let cooldown_elapsed = entry
                .last_emitted_ms
                .is_none_or(|prev| now_ms.saturating_sub(prev) >= self.cooldown_ms);
            if cooldown_elapsed {
                entry.active = true;
                entry.last_emitted_ms = Some(now_ms);
                self.alert_seq = self.alert_seq.saturating_add(1);
                let scrubbed_title = self.scrubber.scrub_text(title);
                let scrubbed_detail = self.scrubber.scrub_text(detail);
                return Some(VerifierAction::Raised(Alert {
                    id: format!("ver-{}-{}", self.alert_seq, rule_id),
                    agent_id: Some(agent_id.to_owned()),
                    rule_id: rule_id.to_owned(),
                    severity,
                    title: scrubbed_title,
                    detail: scrubbed_detail,
                    created_at_ms: now_ms,
                    acknowledged: false,
                    acknowledged_at_ms: None,
                    resolved: false,
                    resolved_at_ms: None,
                    resolution_reason: None,
                }));
            }
        } else if entry.active && cleared {
            entry.active = false;
            return Some(VerifierAction::Resolved {
                agent_id: agent_id.to_owned(),
                rule_id,
            });
        }
        None
    }
}

fn looks_like_auth_failure(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("401 unauthorized")
        || lower.contains("403 forbidden")
        || lower.contains("http 401")
        || lower.contains("http 403")
        || lower.contains("authentication required")
        || lower.contains("auth expired")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AgentRole, ProviderKind, TokenUsage};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn default_rules() -> VerifierRulesConfig {
        VerifierRulesConfig {
            default_step_timeout_seconds: 900,
            max_consecutive_errors: 3,
            stale_lock_minutes: 45,
            enforce_allowed_extensions: true,
        }
    }

    fn sample_node(id: &str, status: AgentStatus, updated_at_ms: i64) -> AgentNode {
        AgentNode {
            id: id.to_owned(),
            parent_id: None,
            name: "Worker".to_owned(),
            role: AgentRole::Worker,
            provider: ProviderKind::HeadlessNdjson,
            status,
            current_task: None,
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

    fn status_event(agent_id: &str, status: AgentStatus, reason: Option<&str>) -> NormalizedEvent {
        NormalizedEvent {
            seq: 1,
            timestamp_ms: 1_000,
            provider: ProviderKind::HeadlessNdjson,
            agent_id: agent_id.to_owned(),
            kind: EventKind::StatusChanged {
                status,
                reason: reason.map(str::to_owned),
            },
        }
    }

    #[test]
    fn enforces_step_timeout_boundary_and_hysteresis() -> TestResult {
        let mut verifier =
            DeterministicVerifier::new(default_rules(), SecretScrubber::new()?, 60_000);
        let node = sample_node("w1", AgentStatus::Active, 10_000);

        let before =
            verifier.evaluate_tick(std::slice::from_ref(&node), &[], &[], 10_000 + 899_999);
        assert!(before.is_empty());

        let at_limit =
            verifier.evaluate_tick(std::slice::from_ref(&node), &[], &[], 10_000 + 900_000);
        assert_eq!(at_limit.len(), 1);
        assert!(
            matches!(at_limit[0], VerifierAction::Raised(ref a) if a.rule_id == RULE_STEP_TIMEOUT)
        );

        // Active latch suppresses duplicates.
        let repeat =
            verifier.evaluate_tick(std::slice::from_ref(&node), &[], &[], 10_000 + 905_000);
        assert!(repeat.is_empty());

        // Progress clears latch.
        let progressed = sample_node("w1", AgentStatus::Active, 10_000 + 910_000);
        let cleared = verifier.evaluate_tick(&[progressed], &[], &[], 10_000 + 910_000);
        assert!(matches!(
            cleared[0],
            VerifierAction::Resolved {
                rule_id: RULE_STEP_TIMEOUT,
                ..
            }
        ));
        Ok(())
    }

    #[test]
    fn triggers_consecutive_errors_and_suppresses_flapping_in_cooldown() -> TestResult {
        let mut verifier =
            DeterministicVerifier::new(default_rules(), SecretScrubber::new()?, 300_000);
        let node = sample_node("w1", AgentStatus::Error, 1_000);

        assert!(
            verifier
                .evaluate_event(&status_event("w1", AgentStatus::Error, None), &node, 1_000)
                .is_empty()
        );
        assert!(
            verifier
                .evaluate_event(&status_event("w1", AgentStatus::Error, None), &node, 2_000)
                .is_empty()
        );
        let raised = verifier.evaluate_event(
            &status_event("w1", AgentStatus::Error, Some("Bearer supersecret12345")),
            &node,
            3_000,
        );
        assert_eq!(raised.len(), 1);
        if let VerifierAction::Raised(alert) = &raised[0] {
            assert!(!alert.detail.contains("supersecret12345"));
            assert!(alert.detail.contains("[REDACTED:TOKEN]"));
        } else {
            return Err("expected Raised alert".into());
        }

        // Healthy transition clears latch.
        let healthy = sample_node("w1", AgentStatus::Active, 4_000);
        let resolved = verifier.evaluate_event(
            &status_event("w1", AgentStatus::Active, None),
            &healthy,
            4_000,
        );
        assert!(matches!(
            resolved[0],
            VerifierAction::Resolved {
                rule_id: RULE_CONSECUTIVE_ERRORS,
                ..
            }
        ));

        // Three more errors inside cooldown must not re-alert.
        for t in [5_000, 6_000, 7_000] {
            assert!(
                verifier
                    .evaluate_event(&status_event("w1", AgentStatus::Error, None), &node, t)
                    .is_empty()
            );
        }
        Ok(())
    }

    #[test]
    fn validates_disallowed_writes_and_extensions() -> TestResult {
        let mut verifier = DeterministicVerifier::new(default_rules(), SecretScrubber::new()?, 0);

        let escape = verifier.evaluate_write(
            &WriteCheckInput {
                agent_id: "w1".to_owned(),
                candidate_path: r"C:\allowed_evil\doc.md".to_owned(),
                allowed_write_dir: r"C:\allowed".to_owned(),
                allowed_extensions: vec![".md".to_owned()],
            },
            1_000,
        );
        assert!(
            matches!(escape[0], VerifierAction::Raised(ref a) if a.rule_id == RULE_DISALLOWED_WRITE && a.severity == AlertSeverity::Critical)
        );

        let bad_ext = verifier.evaluate_write(
            &WriteCheckInput {
                agent_id: "w2".to_owned(),
                candidate_path: r"C:\allowed\script.ps1".to_owned(),
                allowed_write_dir: r"C:\allowed".to_owned(),
                allowed_extensions: vec![".md".to_owned()],
            },
            1_000,
        );
        assert!(
            matches!(bad_ext[0], VerifierAction::Raised(ref a) if a.rule_id == RULE_DISALLOWED_EXTENSION)
        );

        let ok = verifier.evaluate_write(
            &WriteCheckInput {
                agent_id: "w3".to_owned(),
                candidate_path: r"C:\allowed\note.md".to_owned(),
                allowed_write_dir: r"C:\allowed".to_owned(),
                allowed_extensions: vec![".md".to_owned()],
            },
            1_000,
        );
        assert!(ok.is_empty());
        Ok(())
    }

    #[test]
    fn detects_stale_lock_orphan_process_and_prunes_state() -> TestResult {
        let mut verifier = DeterministicVerifier::new(default_rules(), SecretScrubber::new()?, 0);
        let locks = vec![LockSnapshot {
            agent_id: "godot".to_owned(),
            acquired_at_ms: 0,
            last_progress_ms: 0,
        }];
        let procs = vec![ProcessIdentity {
            pid: 9999,
            start_time_secs: 100,
            executable_path: r"C:\Program Files\Agent\agy.exe".to_owned(),
            cpu_percent: None,
            memory_bytes: None,
        }];

        let actions = verifier.evaluate_tick(&[], &locks, &procs, 45 * 60_000);
        assert_eq!(actions.len(), 2);
        assert_eq!(verifier.status().active_alerts_count, 2);

        // Clearing lock + process resolves both latches.
        let cleared = verifier.evaluate_tick(&[], &[], &[], 46 * 60_000);
        assert_eq!(cleared.len(), 2);
        assert_eq!(verifier.status().active_alerts_count, 0);

        // Pruning after retention drops inactive history.
        verifier.prune_stale(10_000, 100 * 60_000);
        assert!(verifier.last_seen_ms.is_empty());
        Ok(())
    }
}
