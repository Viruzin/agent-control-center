//! Integration and security tests for `agent-control-center` (`crates/server`):
//! - HTTP/WS anti-DNS Rebinding (`Host`), anti-CSWSH (`Origin`), body limit, CSP headers
//! - Nonce single-use, TTL expiration, `HttpOnly; SameSite=Strict` cookie + `303 /`
//! - Windows Named Pipe protected owner-only DACL SDDL and single-instance enforcement
//! - Full `rmcp 3.17` MCP handshake (`initialize`, `tools/list`, `resources/read`,
//!   `visibility: ["app"]`, `aux_pane` with `hideFloatingComposer: true`)

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use acc_core::model::{
    AgentNode, AgentRole, AgentStatus, Alert, AlertSeverity, EventKind, NormalizedEvent,
    ProcessIdentity, ProviderKind, TokenUsage,
};
use acc_core::policy::{AllowedTask, AllowlistConfig, Clock, ProcessInspector};
use acc_core::store::{StateStore, StoreConfig};
use agent_control_center::config::{ServerError, default_empty_allowlist, random_token_32};
use agent_control_center::ipc::{
    IpcClient, IpcOp, build_scoped_pipe_name, create_secure_pipe_server, current_user_sid,
    inspect_pipe_dacl_sddl, run_ipc_server,
};
use agent_control_center::mcp::{APP_RESOURCE_MIME_TYPE, APP_RESOURCE_URI, McpBackend, McpProxy};
use agent_control_center::service::{
    AUTH_NONCE_TTL_MS, DaemonService, ProcessTerminator, TaskLauncher,
};
use agent_control_center::web::{WebState, bind_loopback_listener, serve_web};
use rmcp::ServiceExt;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct FakeClock(Mutex<i64>);

impl FakeClock {
    fn new(now_ms: i64) -> Self {
        Self(Mutex::new(now_ms))
    }

    fn advance(&self, delta_ms: i64) {
        if let Ok(mut guard) = self.0.lock() {
            *guard = guard.saturating_add(delta_ms);
        }
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> i64 {
        self.0.lock().map(|g| *g).unwrap_or(0)
    }
}

struct FakeInspector(Mutex<Option<ProcessIdentity>>);

impl ProcessInspector for FakeInspector {
    fn inspect_process(&self, pid: u32) -> Option<ProcessIdentity> {
        self.0
            .lock()
            .ok()
            .and_then(|g| g.clone().filter(|p| p.pid == pid))
    }
}

struct FakeTerminator(Mutex<Vec<u32>>);

impl ProcessTerminator for FakeTerminator {
    fn verify_and_terminate(&self, expected: &ProcessIdentity) -> Result<(), ServerError> {
        if let Ok(mut g) = self.0.lock() {
            g.push(expected.pid);
        }
        Ok(())
    }
}

struct FakeLauncher(Mutex<Vec<String>>);

impl TaskLauncher for FakeLauncher {
    fn spawn_task(
        &self,
        task: &AllowedTask,
        on_exit: Box<dyn FnOnce() + Send>,
    ) -> Result<u32, ServerError> {
        if let Ok(mut g) = self.0.lock() {
            g.push(task.id.clone());
        }
        on_exit();
        Ok(9001)
    }
}

struct TestHarness {
    service: Arc<DaemonService>,
    clock: Arc<FakeClock>,
    inspector: Arc<FakeInspector>,
    terminator: Arc<FakeTerminator>,
    cancel: CancellationToken,
    store: Arc<StateStore>,
}

fn test_allowlist() -> AllowlistConfig {
    let mut cfg = default_empty_allowlist();
    cfg.allowed_tasks.push(AllowedTask {
        id: "safe-task".to_owned(),
        label: "Safe Task".to_owned(),
        description: "Test task".to_owned(),
        executable: r"C:\Windows\System32\where.exe".to_owned(),
        args: vec!["cmd.exe".to_owned()],
        working_dir: r"C:\Windows\System32".to_owned(),
        timeout_seconds: 10,
        max_concurrent: 1,
        cooldown_seconds: 0,
    });
    cfg
}

fn build_harness(port: u16) -> Result<TestHarness, Box<dyn std::error::Error>> {
    let cancel = CancellationToken::new();
    let store = Arc::new(StateStore::open(
        StoreConfig::new(PathBuf::from(":memory:")),
        cancel.clone(),
    )?);
    let clock = Arc::new(FakeClock::new(1_766_700_000_000));
    let expected = ProcessIdentity {
        pid: 4242,
        start_time_secs: 1_766_699_000,
        executable_path: r"C:\Program Files\Agent\agy.exe".to_owned(),
        cpu_percent: Some(1.0),
        memory_bytes: Some(1024),
    };
    let inspector = Arc::new(FakeInspector(Mutex::new(Some(expected))));
    let terminator = Arc::new(FakeTerminator(Mutex::new(Vec::new())));
    let launcher = Arc::new(FakeLauncher(Mutex::new(Vec::new())));

    let service = Arc::new(DaemonService::with_dependencies(
        Arc::clone(&store),
        test_allowlist(),
        port,
        Arc::clone(&inspector) as Arc<dyn ProcessInspector + Send + Sync>,
        Arc::clone(&terminator) as Arc<dyn ProcessTerminator>,
        launcher,
        Arc::clone(&clock) as Arc<dyn Clock>,
    )?);
    Ok(TestHarness {
        service,
        clock,
        inspector,
        terminator,
        cancel,
        store,
    })
}

fn sample_agent(proc_info: Option<ProcessIdentity>) -> AgentNode {
    AgentNode {
        id: "agent-1".to_owned(),
        parent_id: None,
        name: "Worker One".to_owned(),
        role: AgentRole::Worker,
        provider: ProviderKind::ProcessMonitor,
        status: AgentStatus::Active,
        current_task: Some("Testing".to_owned()),
        current_file: None,
        current_url: None,
        blocked_reason: None,
        steps: Vec::new(),
        task_history: Vec::new(),
        action_count: 1,
        current_tool: None,
        token_usage: TokenUsage::default(),
        process: proc_info,
        started_at_ms: 1_766_700_000_000,
        updated_at_ms: 1_766_700_000_000,
        completed_at_ms: None,
    }
}

async fn send_raw_http(
    port: u16,
    request: &str,
) -> Result<(u16, String, String), Box<dyn std::error::Error>> {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
        stream.write_all(request.as_bytes()).await?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await?;
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, body) = text
            .split_once("\r\n\r\n")
            .ok_or("missing HTTP header end")?;
        let status: u16 = head
            .lines()
            .next()
            .ok_or("missing status line")?
            .split_whitespace()
            .nth(1)
            .ok_or("missing status code")?
            .parse()?;
        Ok((status, head.to_owned(), body.to_owned()))
    })
    .await?
}

fn extract_set_cookie_pair(headers: &str) -> Option<String> {
    for line in headers.lines() {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("set-cookie")
        {
            return val.trim().split(';').next().map(str::to_owned);
        }
    }
    None
}

async fn read_ws_text_frame<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut R,
) -> Result<String, Box<dyn std::error::Error>> {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut hdr = [0u8; 2];
        let _ = stream.read_exact(&mut hdr).await?;
        let opcode = hdr[0] & 0x0f;
        assert_eq!(opcode, 0x01, "expected text WS frame");
        let len_code = hdr[1] & 0x7f;
        let payload_len = match len_code {
            126 => {
                let mut ext = [0u8; 2];
                let _ = stream.read_exact(&mut ext).await?;
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                let _ = stream.read_exact(&mut ext).await?;
                usize::try_from(u64::from_be_bytes(ext))?
            }
            small => usize::from(small),
        };
        let mut payload = vec![0u8; payload_len];
        let _ = stream.read_exact(&mut payload).await?;
        Ok(String::from_utf8(payload)?)
    })
    .await?
}

#[tokio::test]
async fn web_enforces_host_origin_nonce_cookie_and_ws_security() -> TestResult {
    let listener = bind_loopback_listener(0).await?;
    let port = listener.local_addr()?.port();
    let harness = build_harness(port)?;
    let server_cancel = harness.cancel.clone();
    let web_state = WebState {
        service: Arc::clone(&harness.service),
        port,
        cancel: server_cancel.clone(),
    };
    let web_task = tokio::spawn(async move { serve_web(listener, web_state).await });

    // 1. DNS Rebinding: bad Host -> 403
    let (status, _, _) = send_raw_http(
        port,
        &format!("GET /api/health HTTP/1.1\r\nHost: evil.com:{port}\r\nConnection: close\r\n\r\n"),
    )
    .await?;
    assert_eq!(status, 403);

    // 2. Unauthorized Origin on GET and POST -> 403
    let (status, _, _) = send_raw_http(
        port,
        &format!(
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.com\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert_eq!(status, 403);

    let (status, _, _) = send_raw_http(
        port,
        &format!(
            "POST /api/actions/ack HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{{\"alert_id\":\"a1\"}}"
        ),
    )
    .await?;
    assert_eq!(
        status, 403,
        "missing Origin on mutating POST must return 403"
    );

    // 3. Unauthenticated `/` serves unlock screen with security headers and CSP
    let (status, head, body) = send_raw_http(
        port,
        &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    )
    .await?;
    assert_eq!(status, 200);
    assert!(body.contains("Sesion local requerida"));

    let (fav_status, _, _) = send_raw_http(
        port,
        &format!(
            "GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert_eq!(fav_status, 204);
    let lower_head = head.to_ascii_lowercase();
    assert!(lower_head.contains("x-content-type-options: nosniff"));
    assert!(lower_head.contains("x-frame-options: deny"));
    assert!(lower_head.contains("cache-control: no-store"));
    assert!(lower_head.contains("content-security-policy:"));

    // 4. Unauthenticated /api/state -> 401
    let (status, _, _) = send_raw_http(
        port,
        &format!("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    )
    .await?;
    assert_eq!(status, 401);

    // 5. WebSocket bad Origin -> 403; missing cookie -> 401 (never upgrades)
    let ws_bad_origin = format!(
        "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.com\r\nUpgrade: websocket\r\nConnection: close, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    let (status, _, _) = send_raw_http(port, &ws_bad_origin).await?;
    assert_eq!(status, 403);

    let ws_no_cookie = format!(
        "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: close, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    let (status, _, _) = send_raw_http(port, &ws_no_cookie).await?;
    assert_eq!(status, 401);

    // 6. Expired nonce -> 401
    let expired_nonce = harness.service.issue_auth_nonce()?;
    let exp_str = expired_nonce["nonce"].as_str().ok_or("missing nonce")?;
    harness.clock.advance(AUTH_NONCE_TTL_MS + 1);
    let (status, _, _) = send_raw_http(
        port,
        &format!(
            "GET /auth?nonce={exp_str} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert_eq!(status, 401);

    // 7. Valid single-use nonce -> 303 / with HttpOnly; SameSite=Strict cookie; reuse -> 401
    let nonce_val = harness.service.issue_auth_nonce()?;
    let nonce_str = nonce_val["nonce"].as_str().ok_or("missing nonce")?;
    let (status, head, _) = send_raw_http(
        port,
        &format!(
            "GET /auth?nonce={nonce_str} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert_eq!(status, 303);
    let lower_head = head.to_ascii_lowercase();
    assert!(lower_head.contains("location: /"));
    assert!(lower_head.contains("httponly"));
    assert!(lower_head.contains("samesite=strict"));
    let cookie = extract_set_cookie_pair(&head).ok_or("missing Set-Cookie")?;

    let (reuse_status, _, _) = send_raw_http(
        port,
        &format!(
            "GET /auth?nonce={nonce_str} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert_eq!(reuse_status, 401);

    // 8. Authenticated /api/state, /api/history, /api/audit, and `/` with CSP nonce -> 200
    let (status, _, body) = send_raw_http(
        port,
        &format!(
            "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert_eq!(status, 200);
    assert!(body.contains("verifier"));

    let (status, _, _) = send_raw_http(
        port,
        &format!(
            "GET /api/history HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert_eq!(status, 200);

    let (status, _, _) = send_raw_http(
        port,
        &format!(
            "GET /api/audit HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert_eq!(status, 200);

    let (status, head, body) = send_raw_http(
        port,
        &format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert_eq!(status, 200);
    let csp_line = head
        .lines()
        .find(|line| {
            line.to_ascii_lowercase()
                .starts_with("content-security-policy:")
        })
        .ok_or("missing CSP header on authenticated /")?;
    assert!(
        csp_line.contains("script-src 'nonce-"),
        "CSP must enforce nonce on script-src: {csp_line}"
    );
    assert!(
        !csp_line.contains("script-src 'unsafe-inline'"),
        "script-src must not allow unsafe-inline: {csp_line}"
    );
    let nonce_prefix = "script-src 'nonce-";
    let nonce_start =
        csp_line.find(nonce_prefix).ok_or("missing nonce prefix")? + nonce_prefix.len();
    let nonce_val = csp_line[nonce_start..]
        .split('\'')
        .next()
        .ok_or("unterminated nonce")?;
    assert!(
        body.contains(&format!("<script type=\"module\" nonce=\"{nonce_val}\">")),
        "HTML must inject matching CSP nonce into module script"
    );

    // 9. Authenticated /ws -> 101, receives snapshot + scrubbed live event
    let ws_stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let (ws_read, mut ws_write) = tokio::io::split(ws_stream);
    let ws_auth_req = format!(
        "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nCookie: {cookie}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    ws_write.write_all(ws_auth_req.as_bytes()).await?;
    let mut ws_reader = BufReader::new(ws_read);
    let mut upgrade_head = String::new();
    loop {
        let mut line = String::new();
        let _ = ws_reader.read_line(&mut line).await?;
        if line == "\r\n" || line.is_empty() {
            break;
        }
        upgrade_head.push_str(&line);
    }
    assert!(
        upgrade_head.starts_with("HTTP/1.1 101"),
        "unexpected WS upgrade head: {upgrade_head}"
    );

    let snapshot_frame = read_ws_text_frame(&mut ws_reader).await?;
    assert!(snapshot_frame.contains("\"type\":\"snapshot\""));

    let _ = harness
        .store
        .record_event(NormalizedEvent {
            seq: 0,
            timestamp_ms: 1_766_700_005_000,
            provider: ProviderKind::ProcessMonitor,
            agent_id: "agent-1".to_owned(),
            kind: EventKind::LogLine {
                message: "Authorization: Bearer secret_ws_token_123456".to_owned(),
            },
        })
        .await?;
    let event_frame = read_ws_text_frame(&mut ws_reader).await?;
    assert!(event_frame.contains("\"type\":\"event\""));
    assert!(!event_frame.contains("secret_ws_token_123456"));
    assert!(event_frame.contains("[REDACTED:TOKEN]"));

    drop(ws_write);
    drop(ws_reader);
    server_cancel.cancel();
    let _ = web_task.await;
    Ok(())
}

#[tokio::test]
async fn named_pipe_enforces_owner_only_sddl_single_instance_and_policy() -> TestResult {
    let sid = current_user_sid()?;
    assert!(sid.starts_with("S-1-"));

    let nonce_bytes = random_token_32()?;
    let suffix = format!(
        "t-{:02x}{:02x}{:02x}{:02x}",
        nonce_bytes[0], nonce_bytes[1], nonce_bytes[2], nonce_bytes[3]
    );
    let pipe_name = build_scoped_pipe_name(&sid, &suffix)?;

    let first_pipe = create_secure_pipe_server(&pipe_name, &sid, true)?;
    let sddl = inspect_pipe_dacl_sddl(&first_pipe)?;
    assert!(
        sddl.contains("D:P") && sddl.contains(&sid),
        "unexpected pipe DACL SDDL: {sddl}"
    );
    assert!(
        !sddl.contains(";;;WD)") && !sddl.contains(";;;AU)"),
        "pipe DACL must not grant access to Everyone or Authenticated Users: {sddl}"
    );

    // Single-instance check: second server with first_pipe_instance=true must fail.
    assert!(create_secure_pipe_server(&pipe_name, &sid, true).is_err());

    let harness = build_harness(4780)?;
    let expected_proc = ProcessIdentity {
        pid: 4242,
        start_time_secs: 1_766_699_000,
        executable_path: r"C:\Program Files\Agent\agy.exe".to_owned(),
        cpu_percent: Some(1.0),
        memory_bytes: Some(1024),
    };
    harness
        .store
        .upsert_agent(sample_agent(Some(expected_proc.clone())))
        .await?;
    harness
        .store
        .raise_alert(Alert {
            id: "alert-1".to_owned(),
            agent_id: Some("agent-1".to_owned()),
            rule_id: "test_rule".to_owned(),
            severity: AlertSeverity::Warning,
            title: "Test".to_owned(),
            detail: "Detail".to_owned(),
            created_at_ms: 1_766_700_000_000,
            acknowledged: false,
            acknowledged_at_ms: None,
            resolved: false,
            resolved_at_ms: None,
            resolution_reason: None,
        })
        .await?;

    let ipc_cancel = harness.cancel.clone();
    let ipc_svc = Arc::clone(&harness.service);
    let ipc_pipe_name = pipe_name.clone();
    let ipc_sid = sid.clone();
    let ipc_task = tokio::spawn(async move {
        run_ipc_server(first_pipe, ipc_pipe_name, ipc_sid, ipc_svc, ipc_cancel).await
    });

    let client = IpcClient::new(&pipe_name);

    let ping = client.call(IpcOp::Ping).await?;
    assert_eq!(ping["status"], "ok");

    // Non-allowlisted task must be rejected and audited.
    let denied_launch = client
        .call(IpcOp::LaunchAllowedTask {
            actor: "mcp".to_owned(),
            task_id: "arbitrary-shell".to_owned(),
        })
        .await;
    assert!(matches!(denied_launch, Err(ServerError::Policy(_))));

    // Allowlisted task succeeds.
    let ok_launch = client
        .call(IpcOp::LaunchAllowedTask {
            actor: "mcp".to_owned(),
            task_id: "safe-task".to_owned(),
        })
        .await?;
    assert_eq!(ok_launch["status"], "started");

    // Anti-TOCTOU mismatch denies termination.
    if let Ok(mut guard) = harness.inspector.0.lock() {
        *guard = Some(ProcessIdentity {
            start_time_secs: 1_766_699_999,
            ..expected_proc.clone()
        });
    }
    let toctou_err = client
        .call(IpcOp::StopAgent {
            actor: "mcp".to_owned(),
            agent_id: "agent-1".to_owned(),
            reason: "PID reused".to_owned(),
        })
        .await;
    assert!(matches!(toctou_err, Err(ServerError::Policy(_))));
    assert!(
        harness
            .terminator
            .0
            .lock()
            .map(|g| g.is_empty())
            .unwrap_or(false)
    );

    // Exact identity allows termination.
    if let Ok(mut guard) = harness.inspector.0.lock() {
        *guard = Some(expected_proc);
    }
    let stopped = client
        .call(IpcOp::StopAgent {
            actor: "human-ui".to_owned(),
            agent_id: "agent-1".to_owned(),
            reason: "Confirmed HITL".to_owned(),
        })
        .await?;
    assert_eq!(stopped["status"], "stopped");
    assert_eq!(
        harness
            .terminator
            .0
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default(),
        vec![4242]
    );

    // Audit log records all outcomes append-only.
    let audit = client.call(IpcOp::AppGetAuditLog { limit: 20 }).await?;
    let arr = audit.as_array().ok_or("audit log not array")?;
    assert!(arr.len() >= 4);

    // SID validation rejects malformed SID shapes.
    assert!(agent_control_center::ipc::validate_sid("S-").is_err());
    assert!(agent_control_center::ipc::validate_sid("S-1-").is_err());
    assert!(agent_control_center::ipc::validate_sid("S-1-S-5").is_err());
    assert!(agent_control_center::ipc::validate_sid(&sid).is_ok());

    harness.cancel.cancel();
    let _ = ipc_task.await;
    Ok(())
}

#[tokio::test]
async fn stop_agent_denies_missing_process_and_audits_without_blocking() -> TestResult {
    let harness = build_harness(4780)?;
    let expected_proc = ProcessIdentity {
        pid: 4242,
        start_time_secs: 1_766_699_000,
        executable_path: r"C:\Program Files\Agent\agy.exe".to_owned(),
        cpu_percent: None,
        memory_bytes: None,
    };
    harness
        .store
        .upsert_agent(sample_agent(Some(expected_proc)))
        .await?;

    // Process vanished before stop_agent runs -> denied and audited.
    if let Ok(mut guard) = harness.inspector.0.lock() {
        *guard = None;
    }
    let res = harness
        .service
        .stop_agent("human-ui", "agent-1", "stale pid check")
        .await;
    assert!(matches!(res, Err(ServerError::Policy(_))));

    let audit = harness.service.app_get_audit_log(10).await?;
    assert!(
        audit
            .iter()
            .any(|entry| entry.action == "stop_agent" && entry.outcome == "denied")
    );
    Ok(())
}

struct CountingInspector(Mutex<usize>);

impl ProcessInspector for CountingInspector {
    fn inspect_process(&self, _pid: u32) -> Option<ProcessIdentity> {
        if let Ok(mut guard) = self.0.lock() {
            *guard += 1;
        }
        None
    }
}

#[tokio::test]
async fn stop_agent_checks_rate_limit_before_os_process_inspection() -> TestResult {
    let cancel = CancellationToken::new();
    let store = Arc::new(StateStore::open(
        StoreConfig::new(PathBuf::from(":memory:")),
        cancel,
    )?);
    let mut cfg = test_allowlist();
    cfg.control_limits.stop_agent_max_per_minute = 1;
    let clock = Arc::new(FakeClock::new(1_766_700_000_000));
    let counting_inspector = Arc::new(CountingInspector(Mutex::new(0)));
    let expected_proc = ProcessIdentity {
        pid: 4242,
        start_time_secs: 1_766_699_000,
        executable_path: r"C:\Program Files\Agent\agy.exe".to_owned(),
        cpu_percent: None,
        memory_bytes: None,
    };
    let service = DaemonService::with_dependencies(
        Arc::clone(&store),
        cfg,
        4780,
        Arc::clone(&counting_inspector) as Arc<dyn ProcessInspector + Send + Sync>,
        Arc::new(FakeTerminator(Mutex::new(Vec::new()))),
        Arc::new(FakeLauncher(Mutex::new(Vec::new()))),
        clock,
    )?;

    store
        .upsert_agent(sample_agent(Some(expected_proc)))
        .await?;

    // First call inspects once and consumes the single rate-limit slot (fails on missing proc).
    let first = service.stop_agent("human-ui", "agent-1", "first").await;
    assert!(matches!(first, Err(ServerError::Policy(_))));
    assert_eq!(counting_inspector.0.lock().map(|g| *g).unwrap_or(0), 1);

    // Second call within the minute is rejected by pre-check BEFORE inspect_process runs.
    let second = service.stop_agent("human-ui", "agent-1", "second").await;
    assert!(matches!(second, Err(ServerError::Policy(_))));
    assert_eq!(counting_inspector.0.lock().map(|g| *g).unwrap_or(0), 1);
    Ok(())
}

struct MockMcpBackend;

impl McpBackend for MockMcpBackend {
    fn execute<'a>(
        &'a self,
        op: IpcOp,
    ) -> Pin<Box<dyn Future<Output = Result<Value, ServerError>> + Send + 'a>> {
        Box::pin(async move {
            match op {
                IpcOp::Ping => Ok(json!({ "status": "ok", "port": 4780 })),
                IpcOp::ListAgents => Ok(json!([{ "id": "agent-1" }])),
                IpcOp::AppPollState { since_seq, .. } => {
                    Ok(json!({ "events": [], "last_seq": since_seq }))
                }
                _ => Ok(json!({ "ok": true })),
            }
        })
    }
}

async fn send_mcp_jsonrpc<W: AsyncWriteExt + Unpin, R: AsyncBufReadExt + Unpin>(
    writer: &mut W,
    reader: &mut R,
    msg: &Value,
) -> Result<Value, Box<dyn std::error::Error>> {
    let mut line = serde_json::to_string(msg)?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    let mut resp = String::new();
    let _ = reader.read_line(&mut resp).await?;
    Ok(serde_json::from_str(&resp)?)
}

#[tokio::test]
async fn mcp_exposes_app_resource_entrypoints_and_app_only_visibility() -> TestResult {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let proxy = McpProxy::new(Arc::new(MockMcpBackend));

    let server_task = tokio::spawn(async move {
        let running = proxy.serve_with_ct(server_io, server_cancel).await?;
        let _ = running.waiting().await?;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    });

    let (read_half, mut write_half) = tokio::io::split(client_io);
    let mut reader = BufReader::new(read_half);

    // 1. initialize
    let init_resp = send_mcp_jsonrpc(
        &mut write_half,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "0.1.0" }
            }
        }),
    )
    .await?;
    assert!(init_resp["result"]["capabilities"]["tools"].is_object());
    assert!(init_resp["result"]["capabilities"]["resources"].is_object());

    // notify initialized
    write_half
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await?;
    write_half.flush().await?;

    // 2. tools/list
    let tools_resp = send_mcp_jsonrpc(
        &mut write_half,
        &mut reader,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await?;
    let tools = tools_resp["result"]["tools"]
        .as_array()
        .ok_or("missing tools array")?;

    let find_tool = |name: &str| tools.iter().find(|t| t["name"] == name);

    let open_tool = find_tool("open_control_center").ok_or("missing open_control_center")?;
    assert_eq!(open_tool["_meta"]["ui"]["resourceUri"], APP_RESOURCE_URI);
    let entrypoints = open_tool["_meta"]["com.google.antigravity/ui"]["entrypoints"]
        .as_array()
        .ok_or("missing entrypoints")?;
    assert!(
        entrypoints
            .iter()
            .any(|ep| ep["type"] == "aux_pane" && ep["hideFloatingComposer"] == true)
    );
    assert!(entrypoints.iter().any(|ep| ep["type"] == "global"));

    for app_only in [
        "app_poll_state",
        "app_update_canvas_layout",
        "app_get_audit_log",
    ] {
        let tool = find_tool(app_only).ok_or(format!("missing {app_only}"))?;
        assert_eq!(tool["_meta"]["ui"]["visibility"], json!(["app"]));
    }

    assert!(find_tool("run_shell").is_none());
    assert!(find_tool("update_allowlist").is_none());

    // 3. resources/list & resources/read
    let res_list = send_mcp_jsonrpc(
        &mut write_half,
        &mut reader,
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {} }),
    )
    .await?;
    let res_item = res_list["result"]["resources"][0].clone();
    assert_eq!(res_item["uri"], APP_RESOURCE_URI);
    assert_eq!(res_item["mimeType"], APP_RESOURCE_MIME_TYPE);
    assert_eq!(res_item["_meta"]["ui"]["prefersBorder"], false);

    let res_read = send_mcp_jsonrpc(
        &mut write_half,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "resources/read",
            "params": { "uri": APP_RESOURCE_URI }
        }),
    )
    .await?;
    let content = &res_read["result"]["contents"][0];
    assert_eq!(content["mimeType"], APP_RESOURCE_MIME_TYPE);
    assert_eq!(content["_meta"]["ui"]["prefersBorder"], false);
    assert!(
        content["text"]
            .as_str()
            .is_some_and(|html| html.contains("<!doctype html>"))
    );

    // 4. Host entrypoint invokes open_control_center with empty `{}`
    let call_open = send_mcp_jsonrpc(
        &mut write_half,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "open_control_center", "arguments": {} }
        }),
    )
    .await?;
    let open_text = call_open["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing text result")?;
    assert!(open_text.contains(APP_RESOURCE_URI));

    // 5. list_agents call
    let call_agents = send_mcp_jsonrpc(
        &mut write_half,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "list_agents", "arguments": {} }
        }),
    )
    .await?;
    let agents_text = call_agents["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing agents text")?;
    assert!(agents_text.contains("agent-1"));

    cancel.cancel();
    drop(write_half);
    drop(reader);
    let _ = server_task.await;
    Ok(())
}

#[tokio::test]
async fn ingest_event_persists_history_and_resolves_stale_step_timeout_alerts() -> TestResult {
    let harness = build_harness(0)?;
    let now_ms = harness.clock.now_ms();

    let mut rx = harness.store.subscribe();
    for (id, rule_id) in [
        ("stale-timeout-1", "step_timeout"),
        ("stale-auth-1", "auth_blocked"),
        ("stale-errors-1", "consecutive_errors"),
    ] {
        harness
            .store
            .raise_alert(Alert {
                id: id.to_owned(),
                agent_id: Some("ag:hist-1".to_owned()),
                rule_id: rule_id.to_owned(),
                severity: AlertSeverity::Warning,
                title: "Stale alert".to_owned(),
                detail: "old run".to_owned(),
                created_at_ms: now_ms - 5_000_000,
                acknowledged: false,
                acknowledged_at_ms: None,
                resolved: false,
                resolved_at_ms: None,
                resolution_reason: None,
            })
            .await?;
    }

    let mut node = sample_agent(None);
    node.id = "ag:hist-1".to_owned();
    node.provider = ProviderKind::AntigravityTranscript;
    node.status = AgentStatus::Completed;
    node.updated_at_ms = now_ms - 3_600_000;
    node.completed_at_ms = Some(now_ms - 3_600_000);

    harness
        .service
        .ingest_event(NormalizedEvent {
            seq: 0,
            timestamp_ms: node.updated_at_ms,
            provider: ProviderKind::AntigravityTranscript,
            agent_id: node.id.clone(),
            kind: EventKind::AgentUpserted {
                node: Box::new(node),
            },
        })
        .await;

    let history = harness.service.get_history(None, 20).await?;
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].id, "ag:hist-1");
    assert_eq!(history[0].status, AgentStatus::Completed);

    let open_alerts = harness.service.get_alerts(true, 20).await?;
    assert!(
        open_alerts.is_empty(),
        "stale transient alerts must be auto-resolved when agent completes"
    );
    let all_alerts = harness.service.get_alerts(false, 20).await?;
    assert!(
        all_alerts
            .iter()
            .all(|a| a.resolved && a.resolution_reason.is_some())
    );

    let mut saw_alert_resolved = false;
    while let Ok(ev) = rx.try_recv() {
        if matches!(ev.kind, EventKind::AlertResolved { .. }) {
            saw_alert_resolved = true;
        }
    }
    assert!(saw_alert_resolved, "expected AlertResolved broadcast");

    harness.cancel.cancel();
    if let Ok(owned) = Arc::try_unwrap(harness.store) {
        let _ = owned.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
async fn app_poll_state_excludes_unpinned_completed_sessions_and_restores_pinned() -> TestResult {
    let harness = build_harness(0)?;
    let now_ms = harness.clock.now_ms();

    let mut active = sample_agent(None);
    active.id = "ag:active-1".to_owned();
    active.provider = ProviderKind::AntigravityTranscript;
    active.status = AgentStatus::Active;
    active.updated_at_ms = now_ms;

    let mut done_unpinned = sample_agent(None);
    done_unpinned.id = "ag:done-unpinned".to_owned();
    done_unpinned.provider = ProviderKind::AntigravityTranscript;
    done_unpinned.status = AgentStatus::Completed;
    done_unpinned.updated_at_ms = now_ms - 10_000;
    done_unpinned.completed_at_ms = Some(now_ms - 10_000);

    let mut done_pinned = sample_agent(None);
    done_pinned.id = "ag:done-pinned".to_owned();
    done_pinned.provider = ProviderKind::AntigravityTranscript;
    done_pinned.status = AgentStatus::Completed;
    done_pinned.updated_at_ms = now_ms - 20_000;
    done_pinned.completed_at_ms = Some(now_ms - 20_000);

    let mut done_alerted = sample_agent(None);
    done_alerted.id = "ag:done-alerted".to_owned();
    done_alerted.provider = ProviderKind::AntigravityTranscript;
    done_alerted.status = AgentStatus::Completed;
    done_alerted.updated_at_ms = now_ms - 30_000;
    done_alerted.completed_at_ms = Some(now_ms - 30_000);

    for node in [active, done_unpinned, done_pinned, done_alerted] {
        harness.store.upsert_agent(node).await?;
    }

    harness
        .store
        .upsert_canvas_node(acc_core::model::CanvasNodeState {
            agent_id: "ag:done-pinned".to_owned(),
            x: 100.0,
            y: 120.0,
            pinned: true,
            hidden: false,
            updated_at_ms: now_ms,
        })
        .await?;

    harness
        .store
        .raise_alert(Alert {
            id: "open-alert-1".to_owned(),
            agent_id: Some("ag:done-alerted".to_owned()),
            rule_id: "auth_blocked".to_owned(),
            severity: AlertSeverity::Critical,
            title: "Open alert".to_owned(),
            detail: "Needs attention".to_owned(),
            created_at_ms: now_ms,
            acknowledged: false,
            acknowledged_at_ms: None,
            resolved: false,
            resolved_at_ms: None,
            resolution_reason: None,
        })
        .await?;

    let snap = harness.service.app_poll_state(0, 100).await?;
    let returned_ids: std::collections::HashSet<&str> = snap["agents"]
        .as_array()
        .ok_or("missing agents array")?
        .iter()
        .filter_map(|a| a["id"].as_str())
        .collect();
    assert!(returned_ids.contains("ag:active-1"));
    assert!(returned_ids.contains("ag:done-pinned"));
    assert!(returned_ids.contains("ag:done-alerted"));
    assert!(!returned_ids.contains("ag:done-unpinned"));

    // All 4 remain accessible in Historial.
    let history = harness.service.get_history(None, 20).await?;
    assert_eq!(history.len(), 4);

    // Also verify live list_agents excludes terminal sessions.
    let live_only = harness.service.list_agents()?;
    assert_eq!(live_only.len(), 1);
    assert_eq!(live_only[0].id, "ag:active-1");

    harness.cancel.cancel();
    if let Ok(owned) = Arc::try_unwrap(harness.store) {
        let _ = owned.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
async fn subagents_endpoint_and_counts_work_with_auth_and_exclude_processes() -> TestResult {
    let listener = bind_loopback_listener(0).await?;
    let port = listener.local_addr()?.port();
    let harness = build_harness(port)?;
    let now_ms = harness.clock.now_ms();
    let server_cancel = harness.cancel.clone();
    let web_state = WebState {
        service: Arc::clone(&harness.service),
        port,
        cancel: server_cancel.clone(),
    };
    let web_task = tokio::spawn(async move { serve_web(listener, web_state).await });

    let mut parent = sample_agent(None);
    parent.id = "ag:root-1".to_owned();
    parent.provider = ProviderKind::AntigravityTranscript;
    harness.store.upsert_agent(parent).await?;

    let mut child = sample_agent(None);
    child.id = "ag:sub-1".to_owned();
    child.parent_id = Some("ag:root-1".to_owned());
    child.provider = ProviderKind::AntigravityTranscript;
    child.status = AgentStatus::Completed;
    child.completed_at_ms = Some(now_ms);
    harness.store.upsert_agent(child).await?;

    let mut proc_child = sample_agent(None);
    proc_child.id = "proc:999:1".to_owned();
    proc_child.parent_id = Some("ag:root-1".to_owned());
    proc_child.provider = ProviderKind::ProcessMonitor;
    harness.store.upsert_agent(proc_child).await?;

    let (unauth_status, _, _) = send_raw_http(
        port,
        &format!(
            "GET /api/subagents?parent_id=ag:root-1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert_eq!(unauth_status, 401);

    let nonce_val = harness.service.issue_auth_nonce()?;
    let nonce_str = nonce_val["nonce"].as_str().ok_or("missing nonce")?;
    let (_, head, _) = send_raw_http(
        port,
        &format!(
            "GET /auth?nonce={nonce_str} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    let cookie = extract_set_cookie_pair(&head).ok_or("missing Set-Cookie")?;

    let (ok_status, _, body) = send_raw_http(
        port,
        &format!(
            "GET /api/subagents?parent_id=ag:root-1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert_eq!(ok_status, 200);
    assert!(body.contains("ag:sub-1"));
    assert!(!body.contains("proc:999:1"));

    let snap = harness.service.app_poll_state(0, 100).await?;
    assert_eq!(snap["subagent_counts"]["ag:root-1"]["total"], 1);
    assert_eq!(snap["subagent_counts"]["ag:root-1"]["completed"], 1);

    // Persisted timeline fallback works for events stored in SQLite even when ring buffer is cold.
    let _ = harness
        .store
        .record_event(NormalizedEvent {
            seq: 0,
            timestamp_ms: now_ms,
            provider: ProviderKind::AntigravityTranscript,
            agent_id: "ag:sub-1".to_owned(),
            kind: EventKind::LogLine {
                message: "persisted log".to_owned(),
            },
        })
        .await?;
    let timeline = harness.service.get_timeline("ag:sub-1", 10).await?;
    assert_eq!(timeline.len(), 1);

    server_cancel.cancel();
    let _ = web_task.await;
    Ok(())
}
