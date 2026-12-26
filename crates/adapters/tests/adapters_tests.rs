use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use acc_adapters::AgentSourceAdapter;
use acc_adapters::antigravity_transcript::{
    ConversationServiceClient, ConversationServiceConfig, TranscriptConversationState,
    decode_arg_value, parse_transcript_line,
};
use acc_adapters::fs_safe::{
    FileCursor, ReadLineResult, canonicalize_allowed_root, parse_rfc3339_to_ms,
    read_new_lines_bounded, validate_path_within_root,
};
use acc_adapters::headless_ndjson::{
    HeadlessAdapterConfig, HeadlessConversationState, HeadlessNdjsonAdapter, parse_agy_usage_json,
    parse_headless_ndjson_line, read_lock_snapshot,
};
use acc_adapters::process_monitor::{
    ObservedProcess, ProcessMonitorAdapter, ProcessMonitorConfig, ProcessSnapshotSource,
    SysinfoProcessSource,
};
use acc_core::model::{AgentRole, AgentStatus, EventKind, StepStatus};
use acc_core::policy::{HeadlessSourceConfig, ProcessInspector, verify_process_identity};
use acc_core::scrub::SecretScrubber;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "acc-adapters-test-{prefix}-{}-{id}",
            std::process::id()
        ));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn sample_headless_source(logs_dir: &Path) -> HeadlessSourceConfig {
    HeadlessSourceConfig {
        id: "daily-godot-research".to_owned(),
        label: "Investigacion diaria Godot".to_owned(),
        logs_dir: logs_dir.to_string_lossy().into_owned(),
        lock_file: logs_dir.join("running.lock").to_string_lossy().into_owned(),
        bitacora_file: logs_dir.join("BITACORA.md").to_string_lossy().into_owned(),
        allowed_write_dir: logs_dir.to_string_lossy().into_owned(),
        allowed_extensions: vec![".md".to_owned()],
        max_line_bytes: 512 * 1024,
    }
}

#[test]
fn fs_safe_handles_partial_eof_oversized_and_truncation() -> TestResult {
    let dir = TempDir::new("fs-safe")?;
    let root = canonicalize_allowed_root(dir.path())?;
    let file_path = dir.path().join("stream.ndjson");

    {
        let mut f = fs::File::create(&file_path)?;
        f.write_all(b"{\"a\":1}\r\npartial-no-newline")?;
    }

    let mut cursor = FileCursor::default();
    let first = read_new_lines_bounded(&file_path, &root, &mut cursor, 1024)?;
    assert_eq!(first, vec![ReadLineResult::Line("{\"a\":1}".to_owned())]);
    assert_eq!(cursor.offset, 9);

    {
        let mut f = OpenOptions::new().append(true).open(&file_path)?;
        f.write_all(b"\n")?;
    }
    let second = read_new_lines_bounded(&file_path, &root, &mut cursor, 1024)?;
    assert_eq!(
        second,
        vec![ReadLineResult::Line("partial-no-newline".to_owned())]
    );

    // Oversized line exceeding max_line_bytes across chunks ( > 64 KiB BufReader capacity).
    let giant = "x".repeat(70 * 1024);
    {
        let mut f = OpenOptions::new().append(true).open(&file_path)?;
        f.write_all(giant.as_bytes())?;
        f.write_all(b"\n")?;
        f.write_all(b"after-giant\n")?;
    }
    let third = read_new_lines_bounded(&file_path, &root, &mut cursor, 2048)?;
    assert_eq!(
        third,
        vec![
            ReadLineResult::OversizedDiscarded {
                bytes_skipped: 70 * 1024
            },
            ReadLineResult::Line("after-giant".to_owned()),
        ]
    );

    // Truncation / rotation resets offset automatically.
    {
        let mut f = fs::File::create(&file_path)?;
        f.write_all(b"rotated\n")?;
    }
    let fourth = read_new_lines_bounded(&file_path, &root, &mut cursor, 1024)?;
    assert_eq!(fourth, vec![ReadLineResult::Line("rotated".to_owned())]);
    Ok(())
}

#[test]
fn fs_safe_rejects_traversal_ntfs_reserved_and_escape() -> TestResult {
    let dir = TempDir::new("cwe59")?;
    let other = TempDir::new("cwe59-outside")?;
    let outside_file = other.path().join("secret.ndjson");
    fs::write(&outside_file, b"secret\n")?;

    let root = canonicalize_allowed_root(dir.path())?;
    assert!(validate_path_within_root(&outside_file, &root).is_err());
    assert!(validate_path_within_root(Path::new("../escape.ndjson"), &root).is_err());
    assert!(validate_path_within_root(&dir.path().join("CON.ndjson"), &root).is_err());
    assert!(validate_path_within_root(&dir.path().join("log.ndjson:ads"), &root).is_err());

    #[cfg(unix)]
    {
        let link = dir.path().join("link.ndjson");
        std::os::unix::fs::symlink(&outside_file, &link)?;
        assert!(validate_path_within_root(&link, &root).is_err());
    }

    #[cfg(windows)]
    {
        let link = dir.path().join("link.ndjson");
        match std::os::windows::fs::symlink_file(&outside_file, &link) {
            Ok(()) => assert!(validate_path_within_root(&link, &root).is_err()),
            Err(err) if err.raw_os_error() == Some(1314) => {
                // Non-elevated Windows without Developer Mode cannot create file symlinks;
                // component safety and outside-root checks above remain deterministically enforced.
            }
            Err(err) => return Err(Box::new(err)),
        }
    }
    Ok(())
}

#[test]
fn parse_rfc3339_to_ms_supports_z_offsets_fractions_and_rejects_invalid() {
    assert_eq!(parse_rfc3339_to_ms("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(
        parse_rfc3339_to_ms("2026-12-26T05:01:40.250Z"),
        Some(1_798_261_300_250)
    );
    assert_eq!(
        parse_rfc3339_to_ms("2026-12-26T02:01:40-03:00"),
        parse_rfc3339_to_ms("2026-12-26T05:01:40Z")
    );
    assert!(parse_rfc3339_to_ms("2024-02-29T00:00:00Z").is_some());
    assert_eq!(parse_rfc3339_to_ms("2025-02-29T00:00:00Z"), None);
    assert_eq!(parse_rfc3339_to_ms("not-a-timestamp"), None);
}

#[test]
fn headless_fixture_parses_all_events_and_scrubs_secrets() -> TestResult {
    let raw = fs::read_to_string(fixture_path("headless_sample.ndjson"))?;
    let source = sample_headless_source(Path::new("C:\\Users\\example\\logs"));
    let scrubber = SecretScrubber::new()?;
    let mut state = HeadlessConversationState::default();
    let mut all_events = Vec::new();

    for line in raw.lines() {
        all_events.extend(parse_headless_ndjson_line(
            &source,
            line,
            &mut state,
            &scrubber,
            1_798_261_300_000,
        ));
    }

    assert!(all_events.iter().any(|ev| matches!(
        &ev.kind,
        EventKind::StepsUpdated { steps }
            if steps.len() == 3 && steps[0].status == StepStatus::InProgress
    )));
    assert!(all_events.iter().any(|ev| matches!(
        &ev.kind,
        EventKind::AgentUpserted { node }
            if node.role == AgentRole::Scout
                && node.parent_id.as_deref() == Some("headless:daily-godot-research:fixture-head-001")
    )));
    assert!(all_events.iter().any(|ev| matches!(
        &ev.kind,
        EventKind::ToolStarted { activity }
            if activity.tool_name == "search_web"
                && activity.target_url.as_deref() == Some("https://docs.godotengine.org/en/stable/")
    )));
    assert!(!all_events.iter().any(|ev| matches!(
        &ev.kind,
        EventKind::ToolStarted { activity }
            if activity.target_url.as_deref() == Some("javascript:alert(1)")
    )));
    assert!(all_events.iter().any(|ev| matches!(
        &ev.kind,
        EventKind::QuotaUpdated { buckets } if buckets.len() == 2
    )));
    assert!(all_events.iter().any(|ev| matches!(
        &ev.kind,
        EventKind::StatusChanged {
            status: AgentStatus::Completed,
            ..
        }
    )));

    let serialized = serde_json::to_string(&all_events)?;
    assert!(!serialized.contains("synthetic-bearer-token-value-1234567890"));
    assert!(!serialized.contains("AIzaSySyntheticExampleKeyValue1234567890"));
    assert!(!serialized.contains("sk-proj-SyntheticOpenAIKey1234567890abcdef"));
    Ok(())
}

#[test]
fn agy_usage_fixture_and_lock_snapshot_parse_correctly() -> TestResult {
    let raw = fs::read_to_string(fixture_path("agy_usage_sample.json"))?;
    let buckets = parse_agy_usage_json(&raw, 1_798_261_300_000)?;
    assert_eq!(buckets.len(), 4);
    let gemini_5h = buckets.iter().find(|b| b.name == "gemini-5h");
    assert!(gemini_5h.is_some());
    if let Some(bucket) = gemini_5h {
        let pct = bucket.remaining_percent.unwrap_or(-1.0);
        assert!((pct - 44.008693).abs() < 0.001);
        assert!(bucket.reset_at_ms.is_some());
    }

    let dir = TempDir::new("lock")?;
    let root = canonicalize_allowed_root(dir.path())?;
    let lock = dir.path().join("running.lock");
    fs::write(&lock, b"12345\n")?;
    let snap = read_lock_snapshot(&lock, &root, "headless:test", 1_798_261_300_000)?;
    assert!(snap.is_some());
    Ok(())
}

#[tokio::test]
async fn headless_adapter_tails_incremental_ndjson_with_cancellation() -> TestResult {
    let dir = TempDir::new("headless-async")?;
    let log_file = dir.path().join("run.ndjson");
    let line_init =
        "{\"event\":\"init\",\"conversation_id\":\"live-1\",\"init\":{\"cwd\":\"C:\\\\tmp\"}}\n";
    let line_done = "{\"event\":\"result\",\"result\":{\"conversation_id\":\"live-1\",\"status\":\"SUCCESS\",\"response\":\"ok\"}}\n";
    fs::write(&log_file, line_init)?;

    let cfg = HeadlessAdapterConfig {
        rescan_interval: Duration::from_millis(120),
        debounce_duration: Duration::from_millis(50),
        ..HeadlessAdapterConfig::new(vec![sample_headless_source(dir.path())])
    };
    let adapter = Arc::new(HeadlessNdjsonAdapter::new(cfg)?);
    let (tx, mut rx) = mpsc::channel(32);
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    let task_adapter = Arc::clone(&adapter);

    let handle = tokio::spawn(async move { task_adapter.run(tx, task_cancel).await });

    let first = tokio::time::timeout(Duration::from_secs(3), rx.recv()).await?;
    assert!(matches!(
        first.map(|ev| ev.kind),
        Some(EventKind::AgentUpserted { .. })
    ));

    let mut f = OpenOptions::new().append(true).open(&log_file)?;
    f.write_all(line_done.as_bytes())?;
    f.flush()?;

    let mut saw_completed = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(300), rx.recv()).await {
            Ok(Some(ev)) => {
                if matches!(
                    ev.kind,
                    EventKind::StatusChanged {
                        status: AgentStatus::Completed,
                        ..
                    }
                ) {
                    saw_completed = true;
                    break;
                }
            }
            Ok(None) => break,
            Err(_) => {}
        }
    }
    cancel.cancel();
    let _ = handle.await?;
    assert!(saw_completed);
    Ok(())
}

#[test]
fn transcript_fixture_decodes_escaped_args_subagents_auth_and_scrubs() -> TestResult {
    let raw = fs::read_to_string(fixture_path("transcript_sample.jsonl"))?;
    let scrubber = SecretScrubber::new()?;
    let mut state = TranscriptConversationState::default();
    let mut events = Vec::new();

    for line in raw.lines() {
        events.extend(parse_transcript_line(
            "conv-uuid-12345678",
            line,
            &mut state,
            &scrubber,
            1_798_261_300_000,
        ));
    }

    assert_eq!(
        decode_arg_value(&serde_json::json!("\"hello\"")),
        serde_json::json!("hello")
    );
    assert!(events.iter().any(|ev| matches!(
        &ev.kind,
        EventKind::StepsUpdated { steps } if steps.len() == 2
    )));
    assert!(events.iter().any(|ev| matches!(
        &ev.kind,
        EventKind::AgentUpserted { node }
            if node.id == "ag:fixture-child-uuid-999"
                && node.parent_id.as_deref() == Some("ag:conv-uuid-12345678")
                && node.role == AgentRole::Worker
    )));
    assert!(events.iter().any(|ev| matches!(
        &ev.kind,
        EventKind::StatusChanged {
            status: AgentStatus::OpenQuestion,
            ..
        }
    )));
    assert!(events.iter().any(|ev| matches!(
        &ev.kind,
        EventKind::StatusChanged {
            status: AgentStatus::BlockedAuth,
            ..
        }
    )));

    let serialized = serde_json::to_string(&events)?;
    assert!(!serialized.contains("super_secret_value_12345"));
    assert!(!serialized.contains("synthetic-transcript-token-987654"));
    Ok(())
}

#[tokio::test]
async fn conversation_service_rejects_non_loopback_and_parses_local_rpc() -> TestResult {
    for bad in ["example.com:80", "192.168.1.10:8080", "0.0.0.0:1234"] {
        let cfg = ConversationServiceConfig {
            ls_address: bad.to_owned(),
            csrf_token: "tok".to_owned(),
            timeout: Duration::from_secs(1),
        };
        assert!(ConversationServiceClient::new(cfg).is_err());
    }

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let captured_headers = Arc::new(Mutex::new(String::new()));
    let cap_clone = Arc::clone(&captured_headers);

    let server = tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            if let Ok(n) = socket.read(&mut buf).await
                && let Ok(mut guard) = cap_clone.lock()
            {
                *guard = String::from_utf8_lossy(&buf[..n]).into_owned();
            }
            let body = r#"{"conversations":[{"id":"conv-1","metadata":{"parentConversationId":"root-0"},"annotations":{"title":"Test Conv"},"state":{"runState":"RUN_STATE_RUNNING","updateTime":"2026-12-26T05:01:40Z"}}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(resp.as_bytes()).await;
        }
    });

    let client = ConversationServiceClient::new(ConversationServiceConfig {
        ls_address: addr.to_string(),
        csrf_token: "test-csrf-123".to_owned(),
        timeout: Duration::from_secs(2),
    })?;
    let list = client.list_conversations(20).await?;
    let _ = server.await;

    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, "conv-1");
    assert_eq!(list[0].title.as_deref(), Some("Test Conv"));
    assert_eq!(list[0].parent_conversation_id.as_deref(), Some("root-0"));
    assert_eq!(list[0].run_state.as_deref(), Some("RUN_STATE_RUNNING"));

    let headers = captured_headers
        .lock()
        .map_err(|_| "mutex poisoned")?
        .clone();
    assert!(headers.contains("Connect-Protocol-Version: 1"));
    assert!(headers.contains("x-antigravity-csrf-token: test-csrf-123"));
    Ok(())
}

struct MockProcessSource {
    rows: Mutex<Vec<ObservedProcess>>,
}

impl ProcessSnapshotSource for MockProcessSource {
    fn refresh_all(&self) -> Vec<ObservedProcess> {
        self.rows.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn inspect_pid(&self, pid: u32) -> Option<ObservedProcess> {
        self.rows
            .lock()
            .ok()
            .and_then(|g| g.iter().find(|p| p.pid == pid).cloned())
    }
}

#[test]
fn process_monitor_tracks_tree_exit_and_antitoctou() -> TestResult {
    let mock = Arc::new(MockProcessSource {
        rows: Mutex::new(vec![
            ObservedProcess {
                pid: 100,
                parent_pid: Some(1),
                name: "AGY.EXE".to_owned(),
                start_time_secs: 1000,
                executable_path: "C:\\Apps\\agy.exe".to_owned(),
                cpu_percent: Some(2.5),
                memory_bytes: Some(64_000_000),
            },
            ObservedProcess {
                pid: 150,
                parent_pid: Some(100),
                name: "powershell.exe".to_owned(),
                start_time_secs: 1002,
                executable_path: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
                    .to_owned(),
                cpu_percent: Some(0.2),
                memory_bytes: Some(12_000_000),
            },
            ObservedProcess {
                pid: 160,
                parent_pid: Some(150),
                name: "conhost.exe".to_owned(),
                start_time_secs: 1003,
                executable_path: "C:\\Windows\\System32\\conhost.exe".to_owned(),
                cpu_percent: Some(0.0),
                memory_bytes: Some(2_000_000),
            },
            ObservedProcess {
                pid: 200,
                parent_pid: Some(150),
                name: "agy.exe".to_owned(),
                start_time_secs: 1005,
                executable_path: "C:\\Apps\\agy.exe".to_owned(),
                cpu_percent: Some(0.5),
                memory_bytes: Some(8_000_000),
            },
            ObservedProcess {
                pid: 300,
                parent_pid: Some(1),
                name: "notepad.exe".to_owned(),
                start_time_secs: 1010,
                executable_path: "C:\\Windows\\notepad.exe".to_owned(),
                cpu_percent: Some(0.0),
                memory_bytes: Some(4_000_000),
            },
        ]),
    });

    let monitor = ProcessMonitorAdapter::with_source(
        ProcessMonitorConfig::new(vec!["agy.exe".to_owned()]),
        mock.clone(),
    )?;

    let first = monitor.poll_once(1_798_261_300_000);
    assert_eq!(first.len(), 2);
    assert!(first.iter().any(|ev| matches!(
        &ev.kind,
        EventKind::AgentUpserted { node }
            if node.id == "proc:200:1005" && node.parent_id.as_deref() == Some("proc:100:1000")
    )));
    assert!(first.iter().any(|ev| matches!(
        &ev.kind,
        EventKind::AgentUpserted { node }
            if node.id == "proc:100:1000" && node.parent_id.is_none()
    )));
    assert!(first.iter().all(|ev| match &ev.kind {
        EventKind::AgentUpserted { node } => {
            !node.name.eq_ignore_ascii_case("powershell.exe")
                && !node.name.eq_ignore_ascii_case("conhost.exe")
                && !node.name.eq_ignore_ascii_case("notepad.exe")
        }
        _ => true,
    }));

    // Anti-TOCTOU verification through ProcessInspector.
    let expected = monitor
        .inspect_process(100)
        .ok_or("expected pid 100 to be present")?;
    assert!(verify_process_identity(&expected, &expected).is_ok());

    // Simulate child exit and PID reuse with new start_time.
    if let Ok(mut guard) = mock.rows.lock() {
        guard.retain(|p| p.pid == 100);
        guard[0].start_time_secs = 2000;
    }
    let second = monitor.poll_once(1_798_261_305_000);
    assert!(second.iter().any(|ev| matches!(
        &ev.kind,
        EventKind::StatusChanged {
            status: AgentStatus::Completed,
            ..
        } if ev.agent_id == "proc:200:1005"
    )));
    let reused = monitor
        .inspect_process(100)
        .ok_or("expected reused pid 100")?;
    assert!(verify_process_identity(&expected, &reused).is_err());

    // Real sysinfo smoke check against the current test runner PID.
    let real_source = SysinfoProcessSource::new();
    let self_info = real_source.inspect_process(std::process::id());
    assert!(self_info.is_some());
    Ok(())
}

#[test]
fn target_url_is_scrubbed_before_emission_in_both_adapters() -> TestResult {
    let scrubber = SecretScrubber::new()?;
    let secret_url = "https://example.com/search?api_key=AIzaSySyntheticExampleKeyValue1234567890";
    let creds_url = "https://alice:s3cr3tPass@example.com/private";

    // Headless NDJSON adapter: query-string secret is redacted, authority credentials rejected.
    let source = sample_headless_source(Path::new("C:\\Users\\example\\logs"));
    let mut h_state = HeadlessConversationState::default();
    let h_line_secret = serde_json::json!({
        "event": "step_update",
        "step_update": {
            "conversation_id": "scrub-h-1",
            "step_type": "tool",
            "state": "ACTIVE",
            "tool_name": "search_web",
            "tool_info": { "parameters": { "url": secret_url } }
        }
    })
    .to_string();
    let h_events =
        parse_headless_ndjson_line(&source, &h_line_secret, &mut h_state, &scrubber, 100);
    let h_target = h_events.iter().find_map(|ev| match &ev.kind {
        EventKind::ToolStarted { activity } => activity.target_url.clone(),
        _ => None,
    });
    let h_target = h_target.ok_or("expected scrubbed target_url from headless parser")?;
    assert!(h_target.starts_with("https://example.com/search?"));
    assert!(h_target.contains("[REDACTED"));
    assert!(!h_target.contains("AIzaSySyntheticExampleKeyValue1234567890"));

    let h_line_creds = serde_json::json!({
        "event": "step_update",
        "step_update": {
            "conversation_id": "scrub-h-1",
            "step_type": "tool",
            "state": "ACTIVE",
            "tool_name": "search_web",
            "tool_info": { "parameters": { "url": creds_url } }
        }
    })
    .to_string();
    let h_creds_events =
        parse_headless_ndjson_line(&source, &h_line_creds, &mut h_state, &scrubber, 101);
    assert!(h_creds_events.iter().all(|ev| match &ev.kind {
        EventKind::ToolStarted { activity } => activity.target_url.is_none(),
        _ => true,
    }));
    assert!(!serde_json::to_string(&h_creds_events)?.contains("s3cr3tPass"));

    // Transcript adapter: query-string secret is redacted, authority credentials rejected.
    let mut t_state = TranscriptConversationState::default();
    let t_line_secret = serde_json::json!({
        "step_index": 1,
        "type": "PLANNER_RESPONSE",
        "tool_calls": [{ "name": "read_url", "args": { "url": secret_url } }]
    })
    .to_string();
    let t_events =
        parse_transcript_line("conv-scrub-1", &t_line_secret, &mut t_state, &scrubber, 200);
    let t_target = t_events.iter().find_map(|ev| match &ev.kind {
        EventKind::ToolStarted { activity } => activity.target_url.clone(),
        _ => None,
    });
    let t_target = t_target.ok_or("expected scrubbed target_url from transcript parser")?;
    assert!(t_target.starts_with("https://example.com/search?"));
    assert!(t_target.contains("[REDACTED"));
    assert!(!t_target.contains("AIzaSySyntheticExampleKeyValue1234567890"));

    let t_line_creds = serde_json::json!({
        "step_index": 2,
        "type": "PLANNER_RESPONSE",
        "tool_calls": [{ "name": "read_url", "args": { "url": creds_url } }]
    })
    .to_string();
    let t_creds_events =
        parse_transcript_line("conv-scrub-1", &t_line_creds, &mut t_state, &scrubber, 201);
    assert!(t_creds_events.iter().all(|ev| match &ev.kind {
        EventKind::ToolStarted { activity } => activity.target_url.is_none(),
        _ => true,
    }));
    assert!(!serde_json::to_string(&t_creds_events)?.contains("s3cr3tPass"));
    Ok(())
}
