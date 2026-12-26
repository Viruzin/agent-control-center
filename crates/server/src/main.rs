#![forbid(unsafe_code)]

//! CLI entry point for `agent-control-center.exe` (`--mode daemon`, `--mode mcp`, `--open`).
//!
//! All diagnostic logs go exclusively to `stderr` with ANSI disabled so `--mode mcp` never
//! corrupts JSON-RPC 2.0 framing over `stdout`.

use std::fs;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use acc_core::model::is_safe_http_url;
use acc_core::store::{StateStore, StoreConfig};
use agent_control_center::config::{
    CliMode, ServerError, default_db_path, load_allowlist, parse_cli_args,
};
use agent_control_center::ipc::{
    IpcClient, IpcOp, build_pipe_name, create_secure_pipe_server, current_user_sid, run_ipc_server,
};
use agent_control_center::mcp::run_mcp_stdio;
use agent_control_center::service::DaemonService;
use agent_control_center::web::{WebState, bind_loopback_listener, serve_web};
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    init_stderr_tracing();

    let args = match parse_cli_args(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(err) => {
            error!(error = %err, "failed to parse arguments");
            std::process::exit(2);
        }
    };

    let result = match args.mode {
        CliMode::Daemon => run_daemon(args.port, args.allowlist_path, args.db_path).await,
        CliMode::Mcp => run_mcp(args.port).await,
        CliMode::Open => run_open(args.port).await,
    };

    if let Err(err) = result {
        error!(error = %err, "agent-control-center exited with error");
        std::process::exit(1);
    }
}

fn init_stderr_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_env_filter(filter)
        .try_init();
}

async fn run_daemon(
    port: u16,
    allowlist_path: Option<std::path::PathBuf>,
    db_path: Option<std::path::PathBuf>,
) -> Result<(), ServerError> {
    let sid = current_user_sid()?;
    let pipe_name = build_pipe_name(&sid)?;

    // Acquire single-instance Named Pipe ownership with protected owner-only SDDL FIRST.
    let first_pipe = create_secure_pipe_server(&pipe_name, &sid, true)?;

    let resolved_db = db_path.unwrap_or_else(default_db_path);
    if let Some(parent) = resolved_db.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            ServerError::Io(format!("create data dir '{}': {err}", parent.display()))
        })?;
    }
    let allowlist = load_allowlist(allowlist_path.as_deref())?;

    let cancel = CancellationToken::new();
    let store = Arc::new(
        StateStore::open(StoreConfig::new(&resolved_db), cancel.clone())
            .map_err(|err| ServerError::Store(err.to_string()))?,
    );

    let listener = bind_loopback_listener(port).await?;
    let bound_port = listener
        .local_addr()
        .map_err(|err| ServerError::Io(err.to_string()))?
        .port();

    let service = Arc::new(DaemonService::new(
        Arc::clone(&store),
        allowlist,
        bound_port,
    )?);
    let adapter_handle = service.spawn_adapters(cancel.clone());

    let ipc_svc = Arc::clone(&service);
    let ipc_cancel = cancel.clone();
    let ipc_handle = tokio::spawn(async move {
        run_ipc_server(first_pipe, pipe_name, sid, ipc_svc, ipc_cancel).await
    });

    let web_state = WebState {
        service: Arc::clone(&service),
        port: bound_port,
        cancel: cancel.clone(),
    };
    let web_handle = tokio::spawn(async move { serve_web(listener, web_state).await });

    info!(port = bound_port, db = %resolved_db.display(), "daemon started");

    if let Err(err) = tokio::signal::ctrl_c().await {
        warn!(error = %err, "ctrl_c listener failed");
    }
    info!("shutdown signal received; stopping daemon cleanly");
    cancel.cancel();

    let _ = web_handle.await;
    let _ = ipc_handle.await;
    let _ = adapter_handle.await;

    drop(service);
    if let Ok(owned_store) = Arc::try_unwrap(store) {
        if let Err(err) = owned_store.shutdown().await {
            warn!(error = %err, "SQLite WAL shutdown checkpoint reported error");
        }
    } else {
        warn!("StateStore still referenced during shutdown; skipping synchronous unwrap");
    }

    Ok(())
}

async fn run_mcp(port: u16) -> Result<(), ServerError> {
    let sid = current_user_sid()?;
    let pipe_name = build_pipe_name(&sid)?;
    ensure_daemon_running(&pipe_name, port).await?;

    let cancel = CancellationToken::new();
    let signal_cancel = cancel.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            signal_cancel.cancel();
        }
    });

    run_mcp_stdio(pipe_name, cancel).await
}

async fn run_open(port: u16) -> Result<(), ServerError> {
    let sid = current_user_sid()?;
    let pipe_name = build_pipe_name(&sid)?;
    ensure_daemon_running(&pipe_name, port).await?;

    let client = IpcClient::new(&pipe_name);
    let resp = client.call(IpcOp::IssueAuthNonce).await?;
    let auth_url = resp
        .get("auth_url")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ServerError::Ipc("daemon response missing auth_url".into()))?;

    if !is_safe_http_url(auth_url) || !auth_url.starts_with("http://127.0.0.1:") {
        return Err(ServerError::Security(
            "refusing to open non-loopback or unsafe auth URL".into(),
        ));
    }

    // Direct process launch via System32 path without invoking `cmd.exe` (zero CWE-78).
    let sys_root = std::env::var_os("SystemRoot")
        .filter(|val| !val.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    let rundll = sys_root.join("System32").join("rundll32.exe");
    let _ = Command::new(rundll)
        .args(["url.dll,FileProtocolHandler", auth_url])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| ServerError::Io(format!("open default browser: {err}")))?;

    Ok(())
}

async fn ensure_daemon_running(pipe_name: &str, port: u16) -> Result<(), ServerError> {
    let client = IpcClient::new(pipe_name);
    match client.call(IpcOp::Ping).await {
        Ok(_) => return Ok(()),
        Err(ServerError::IpcNotRunning) => {}
        Err(err) => return Err(err),
    }

    let exe = std::env::current_exe()
        .map_err(|err| ServerError::Io(format!("resolve current_exe: {err}")))?;
    info!(exe = %exe.display(), port, "auto-starting background daemon");

    let _ = Command::new(exe)
        .args(["--mode", "daemon", "--port", &port.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| ServerError::Io(format!("auto-start daemon: {err}")))?;

    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        if client.call(IpcOp::Ping).await.is_ok() {
            return Ok(());
        }
    }

    Err(ServerError::Ipc(
        "daemon failed to respond on Named Pipe after auto-start timeout".into(),
    ))
}
