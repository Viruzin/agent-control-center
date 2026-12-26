//! Windows Named Pipe IPC restricted strictly to the current user SID via protected SDDL DACL.
//!
//! This is the **only** module in the entire workspace permitted to contain `unsafe` FFI code.
//! Every Win32 call is isolated in `win32_ffi`, wrapped with RAII guards (`CloseHandle` /
//! `LocalFree`), and documented with a `// SAFETY:` invariant.

use std::sync::Arc;
use std::time::Duration;

use acc_core::model::CanvasNodeState;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::config::ServerError;
use crate::service::DaemonService;

/// Maximum accepted JSON-line IPC request size (256 KiB).
pub const MAX_IPC_REQUEST_BYTES: usize = 256 * 1024;
/// Maximum accepted JSON-line IPC response size (2 MiB).
pub const MAX_IPC_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum concurrent Named Pipe clients handled simultaneously by the daemon.
const MAX_CONCURRENT_IPC_CLIENTS: usize = 32;
/// Total Named Pipe instances allowed (`MAX_CONCURRENT_IPC_CLIENTS + 1` so the listener can
/// always allocate the next instance while `MAX_CONCURRENT_IPC_CLIENTS` handlers are active).
const MAX_PIPE_INSTANCES: usize = MAX_CONCURRENT_IPC_CLIENTS + 1;
/// Backoff applied after transient Named Pipe accept/create failures.
const IPC_RETRY_BACKOFF: Duration = Duration::from_millis(50);
/// Per-connection idle timeout while waiting for the next IPC request frame.
const IPC_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum grace period to drain active IPC handler tasks during daemon shutdown.
const IPC_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// Win32 `ERROR_FILE_NOT_FOUND` returned when no daemon pipe instance exists.
const ERROR_FILE_NOT_FOUND: i32 = 2;
/// Win32 `ERROR_PIPE_BUSY` returned when all pipe instances are momentarily busy.
const ERROR_PIPE_BUSY: i32 = 231;

/// Validates that a Windows SID string matches the strict shape `S-1-<digits>(-<digits>)*`.
pub fn validate_sid(sid: &str) -> Result<(), ServerError> {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return Err(ServerError::Security(format!(
            "invalid Windows SID '{sid}'"
        )));
    };
    if sid.len() > 128
        || rest.is_empty()
        || !rest
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(ServerError::Security(format!(
            "invalid Windows SID '{sid}'"
        )));
    }
    Ok(())
}

/// Builds the canonical per-user Named Pipe path `\\.\pipe\agent-control-center-<SID>`.
pub fn build_pipe_name(sid: &str) -> Result<String, ServerError> {
    validate_sid(sid)?;
    Ok(format!(r"\\.\pipe\agent-control-center-{sid}"))
}

/// Builds an isolated pipe path for tests (`\\.\pipe\agent-control-center-<SID>-<suffix>`).
pub fn build_scoped_pipe_name(sid: &str, suffix: &str) -> Result<String, ServerError> {
    validate_sid(sid)?;
    if suffix.is_empty()
        || suffix.len() > 64
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(ServerError::Security(format!(
            "invalid pipe suffix '{suffix}'"
        )));
    }
    Ok(format!(r"\\.\pipe\agent-control-center-{sid}-{suffix}"))
}

/// Formats the strict protected DACL SDDL granting full access exclusively to `sid`.
pub fn build_owner_only_sddl(sid: &str) -> Result<String, ServerError> {
    validate_sid(sid)?;
    Ok(format!("D:P(A;;GA;;;{sid})"))
}

/// Returns the current process owner's Windows SID string (e.g., `S-1-5-21-...`).
pub fn current_user_sid() -> Result<String, ServerError> {
    win32_ffi::query_current_user_sid()
}

/// Creates a Named Pipe server instance bound to `pipe_name` with `.reject_remote_clients(true)`
/// and protected DACL `"D:P(A;;GA;;;<SID>)"`.
pub fn create_secure_pipe_server(
    pipe_name: &str,
    sid: &str,
    first_instance: bool,
) -> Result<NamedPipeServer, ServerError> {
    let sddl = build_owner_only_sddl(sid)?;
    win32_ffi::create_pipe_with_sddl(pipe_name, &sddl, first_instance)
}

/// Reads the active DACL SDDL string of a live [`NamedPipeServer`] handle (for audit/tests).
pub fn inspect_pipe_dacl_sddl(pipe: &NamedPipeServer) -> Result<String, ServerError> {
    win32_ffi::query_pipe_dacl_sddl(pipe)
}

/// Operation dispatched from `--mode mcp` or `--open` to the running daemon over Named Pipe.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcOp {
    /// Lightweight liveness probe returning `{ version, pid, port }`.
    Ping,
    /// Mints a single-use 30-second authentication nonce for `--open`.
    IssueAuthNonce,
    /// Lists live observed agents.
    ListAgents,
    /// Returns full detail and recent scrubbed events for an agent.
    GetAgentDetail {
        /// Stable agent identifier.
        agent_id: String,
    },
    /// Returns recent scrubbed events for an agent.
    GetTimeline {
        /// Stable agent identifier.
        agent_id: String,
        /// Maximum events to return.
        limit: usize,
    },
    /// Lists child subagents (active and completed) belonging to `parent_id`.
    GetSubagents {
        /// Parent agent identifier.
        parent_id: String,
    },
    /// Lists persisted alerts.
    GetAlerts {
        /// If true, only return unacknowledged alerts.
        only_unacked: bool,
        /// Maximum alerts to return.
        limit: usize,
    },
    /// Lists historical sessions with optional keyset cursor.
    GetHistory {
        /// Cursor `updated_at_ms`.
        cursor_updated_at_ms: Option<i64>,
        /// Cursor tie-breaker agent ID.
        cursor_id: Option<String>,
        /// Maximum records to return.
        limit: usize,
    },
    /// Lists pre-authorized tasks from `allowlist.json` (read-only).
    GetAllowedTasks,
    /// Launches an allowlisted task strictly by ID.
    LaunchAllowedTask {
        /// Actor recorded in audit log.
        actor: String,
        /// Pre-approved task ID.
        task_id: String,
    },
    /// Requests anti-TOCTOU termination of a monitored agent process.
    StopAgent {
        /// Actor recorded in audit log.
        actor: String,
        /// Target agent identifier.
        agent_id: String,
        /// Human/caller justification recorded in audit log.
        reason: String,
    },
    /// Acknowledges an alert by ID.
    AckAlert {
        /// Actor recorded in audit log.
        actor: String,
        /// Alert identifier.
        alert_id: String,
    },
    /// App-only state poll (`visibility: ["app"]`).
    AppPollState {
        /// Last sequence number seen by the caller.
        since_seq: u64,
        /// Maximum events returned.
        limit: usize,
    },
    /// App-only canvas coordinate persistence (`visibility: ["app"]`).
    AppUpdateCanvasLayout {
        /// Actor recorded in audit log.
        actor: String,
        /// Canvas card states to upsert.
        nodes: Vec<CanvasNodeState>,
    },
    /// App-only append-only audit log read (`visibility: ["app"]`).
    AppGetAuditLog {
        /// Maximum audit entries returned.
        limit: usize,
    },
}

/// JSON-line request envelope sent over the Named Pipe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcRequest {
    /// Request correlation identifier.
    pub id: u64,
    /// Requested daemon operation.
    pub op: IpcOp,
}

/// Structured error returned inside [`IpcResponse`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcErrorPayload {
    /// Machine-readable error category.
    pub code: String,
    /// Sanitized human-readable message.
    pub message: String,
}

/// JSON-line response envelope returned over the Named Pipe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    /// Correlation identifier copied from [`IpcRequest`].
    pub id: u64,
    /// Successful JSON payload, if any.
    pub ok: Option<Value>,
    /// Error payload, if the operation failed.
    pub error: Option<IpcErrorPayload>,
}

/// Serves Named Pipe IPC requests until `cancel` is triggered.
///
/// The caller creates `first_server` via [`create_secure_pipe_server`] with
/// `first_instance = true` before binding HTTP or opening SQLite, guaranteeing single-instance
/// ownership.
pub async fn run_ipc_server(
    first_server: NamedPipeServer,
    pipe_name: String,
    sid: String,
    service: Arc<DaemonService>,
    cancel: CancellationToken,
) -> Result<(), ServerError> {
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CLIENTS));
    let mut join_set = tokio::task::JoinSet::new();
    let mut current_server = first_server;

    loop {
        while join_set.try_join_next().is_some() {}

        tokio::select! {
            () = cancel.cancelled() => {
                debug!("IPC server shutting down");
                break;
            }
            connect_res = current_server.connect() => {
                if let Err(err) = connect_res {
                    warn!(error = %err, "Named Pipe connect failed; backing off");
                    tokio::select! {
                        () = cancel.cancelled() => break,
                        () = tokio::time::sleep(IPC_RETRY_BACKOFF) => continue,
                    }
                }

                let connected = current_server;
                let accepted = match Arc::clone(&semaphore).try_acquire_owned() {
                    Ok(permit) => Some((connected, permit)),
                    Err(_) => {
                        warn!("IPC client concurrency cap reached; dropping connection before re-listen");
                        drop(connected);
                        None
                    }
                };

                let Some(next_server) =
                    recreate_pipe_with_backoff(&pipe_name, &sid, &cancel).await
                else {
                    break;
                };
                current_server = next_server;

                if let Some((pipe, permit)) = accepted {
                    let svc = Arc::clone(&service);
                    let conn_cancel = cancel.clone();
                    join_set.spawn(async move {
                        let _permit = permit;
                        handle_ipc_connection(pipe, svc, conn_cancel).await;
                    });
                }
            }
        }
    }

    drain_ipc_handlers(&mut join_set).await;
    Ok(())
}

async fn recreate_pipe_with_backoff(
    pipe_name: &str,
    sid: &str,
    cancel: &CancellationToken,
) -> Option<NamedPipeServer> {
    loop {
        match create_secure_pipe_server(pipe_name, sid, false) {
            Ok(server) => return Some(server),
            Err(err) => {
                warn!(error = %err, "transient failure allocating next Named Pipe instance; retrying");
                tokio::select! {
                    () = cancel.cancelled() => return None,
                    () = tokio::time::sleep(IPC_RETRY_BACKOFF) => {}
                }
            }
        }
    }
}

async fn drain_ipc_handlers(join_set: &mut tokio::task::JoinSet<()>) {
    let drain = async { while join_set.join_next().await.is_some() {} };
    if tokio::time::timeout(IPC_SHUTDOWN_DRAIN_TIMEOUT, drain)
        .await
        .is_err()
    {
        warn!(
            remaining = join_set.len(),
            "IPC handler drain timed out; aborting remaining tasks"
        );
        join_set.abort_all();
        while join_set.join_next().await.is_some() {}
    }
}

async fn handle_ipc_connection(
    pipe: NamedPipeServer,
    service: Arc<DaemonService>,
    cancel: CancellationToken,
) {
    let (read_half, mut write_half) = tokio::io::split(pipe);
    let mut reader = BufReader::new(read_half);

    loop {
        let maybe_line = tokio::select! {
            () = cancel.cancelled() => break,
            res = tokio::time::timeout(
                IPC_READ_IDLE_TIMEOUT,
                read_line_bounded(&mut reader, MAX_IPC_REQUEST_BYTES),
            ) => match res {
                Ok(Ok(line)) => line,
                Ok(Err(err)) => {
                    let _ = write_json_line(&mut write_half, &IpcResponse {
                        id: 0,
                        ok: None,
                        error: Some(IpcErrorPayload {
                            code: "invalid_frame".to_owned(),
                            message: err.to_string(),
                        }),
                    }).await;
                    break;
                }
                Err(_) => {
                    debug!("IPC connection idle timeout reached; closing");
                    break;
                }
            }
        };

        let Some(line) = maybe_line else {
            break;
        };
        if line.trim().is_empty() {
            continue;
        }

        let req: IpcRequest = match serde_json::from_str(&line) {
            Ok(req) => req,
            Err(err) => {
                let _ = write_json_line(
                    &mut write_half,
                    &IpcResponse {
                        id: 0,
                        ok: None,
                        error: Some(IpcErrorPayload {
                            code: "parse_error".to_owned(),
                            message: err.to_string(),
                        }),
                    },
                )
                .await;
                continue;
            }
        };

        let response = match service.dispatch_ipc(req.op).await {
            Ok(val) => IpcResponse {
                id: req.id,
                ok: Some(val),
                error: None,
            },
            Err(err) => IpcResponse {
                id: req.id,
                ok: None,
                error: Some(error_to_payload(&err)),
            },
        };

        if write_json_line(&mut write_half, &response).await.is_err() {
            break;
        }
    }
}

fn error_to_payload(err: &ServerError) -> IpcErrorPayload {
    let code = match err {
        ServerError::Policy(_) => "policy_denied",
        ServerError::Security(_) => "security_violation",
        ServerError::NotFound(_) => "not_found",
        ServerError::Config(_) | ServerError::Cli(_) => "invalid_argument",
        _ => "internal_error",
    };
    IpcErrorPayload {
        code: code.to_owned(),
        message: err.to_string(),
    }
}

async fn write_json_line<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    value: &impl Serialize,
) -> Result<(), ServerError> {
    let mut encoded = serde_json::to_vec(value)
        .map_err(|err| ServerError::Internal(format!("serialize IPC frame: {err}")))?;
    if encoded.len() > MAX_IPC_RESPONSE_BYTES {
        return Err(ServerError::Internal(
            "IPC frame exceeded maximum allowed size".to_owned(),
        ));
    }
    encoded.push(b'\n');
    writer
        .write_all(&encoded)
        .await
        .map_err(|err| ServerError::Ipc(format!("write IPC frame: {err}")))?;
    writer
        .flush()
        .await
        .map_err(|err| ServerError::Ipc(format!("flush IPC frame: {err}")))
}

async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, ServerError> {
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|err| ServerError::Ipc(format!("read IPC frame: {err}")))?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            let text = String::from_utf8(buf)
                .map_err(|err| ServerError::Ipc(format!("non-UTF8 IPC frame: {err}")))?;
            return Ok(Some(text));
        }

        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos.saturating_add(1);
            if buf.len().saturating_add(pos) > max_bytes {
                reader.consume(take);
                return Err(ServerError::Ipc("IPC frame exceeded max byte limit".into()));
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(take);
            if buf.last() == Some(&b'\r') {
                let _ = buf.pop();
            }
            let text = String::from_utf8(buf)
                .map_err(|err| ServerError::Ipc(format!("non-UTF8 IPC frame: {err}")))?;
            return Ok(Some(text));
        }

        let len = available.len();
        if buf.len().saturating_add(len) > max_bytes {
            return Err(ServerError::Ipc("IPC frame exceeded max byte limit".into()));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
}

/// Thin async client talking to the daemon over the owner-only Windows Named Pipe.
#[derive(Debug, Clone)]
pub struct IpcClient {
    pipe_name: String,
    timeout: Duration,
}

impl IpcClient {
    /// Creates a client targeting `pipe_name` with a 10-second per-call timeout.
    #[must_use]
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            timeout: Duration::from_secs(10),
        }
    }

    /// Sends one [`IpcOp`] and returns the decoded JSON payload.
    pub async fn call(&self, op: IpcOp) -> Result<Value, ServerError> {
        let fut = async {
            let client = self.connect_with_retry().await?;
            let (read_half, mut write_half) = tokio::io::split(client);
            let req = IpcRequest { id: 1, op };
            write_json_line(&mut write_half, &req).await?;

            let mut reader = BufReader::new(read_half);
            let line = read_line_bounded(&mut reader, MAX_IPC_RESPONSE_BYTES)
                .await?
                .ok_or_else(|| ServerError::Ipc("daemon closed IPC pipe unexpectedly".into()))?;
            let resp: IpcResponse = serde_json::from_str(&line)
                .map_err(|err| ServerError::Ipc(format!("invalid IPC response JSON: {err}")))?;
            if let Some(err) = resp.error {
                return Err(match err.code.as_str() {
                    "policy_denied" => ServerError::Policy(err.message),
                    "security_violation" => ServerError::Security(err.message),
                    "not_found" => ServerError::NotFound(err.message),
                    _ => ServerError::Ipc(err.message),
                });
            }
            resp.ok
                .ok_or_else(|| ServerError::Ipc("IPC response missing payload".into()))
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| ServerError::Ipc("IPC call timed out".into()))?
    }

    async fn connect_with_retry(&self) -> Result<NamedPipeClient, ServerError> {
        let mut attempts = 0u32;
        loop {
            match ClientOptions::new().open(&self.pipe_name) {
                Ok(client) => return Ok(client),
                Err(err) if err.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => {
                    return Err(ServerError::IpcNotRunning);
                }
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 20 => {
                    attempts = attempts.saturating_add(1);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(err) => {
                    return Err(ServerError::Ipc(format!(
                        "open pipe '{}': {err}",
                        self.pipe_name
                    )));
                }
            }
        }
    }
}

#[allow(unsafe_code)]
mod win32_ffi {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;

    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::{ServerError, validate_sid};

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an owned Win32 token handle returned by `OpenProcessToken`
                // and has not been closed anywhere else.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalMemGuard(*mut c_void);

    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by a Win32 API documented to require `LocalFree`
                // (`ConvertSidToStringSidW`, `ConvertStringSecurityDescriptorToSecurityDescriptorW`,
                // `ConvertSecurityDescriptorToStringSecurityDescriptorW`, or `GetSecurityInfo`).
                unsafe {
                    let _ = LocalFree(self.0);
                }
            }
        }
    }

    fn to_wide_null(input: &str) -> Vec<u16> {
        input.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn wide_ptr_to_string(ptr: *const u16) -> Result<String, ServerError> {
        if ptr.is_null() {
            return Err(ServerError::Security(
                "Win32 returned null string pointer".into(),
            ));
        }
        let mut len = 0usize;
        // SAFETY: `ptr` is a non-null NUL-terminated UTF-16 buffer allocated by Win32;
        // we cap iteration at 4096 code units to prevent unbounded memory reads.
        unsafe {
            while len < 4096 && *ptr.add(len) != 0 {
                len = len.saturating_add(1);
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            String::from_utf16(slice)
                .map_err(|err| ServerError::Security(format!("invalid UTF-16 from Win32: {err}")))
        }
    }

    pub(super) fn query_current_user_sid() -> Result<String, ServerError> {
        let mut raw_token: HANDLE = null_mut();
        // SAFETY: `GetCurrentProcess()` returns the current process pseudo-handle and
        // `raw_token` is a valid out-pointer; on success `HandleGuard` closes it on drop.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) };
        if opened == 0 {
            return Err(ServerError::Security(format!(
                "OpenProcessToken failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let token = HandleGuard(raw_token);

        let mut needed: u32 = 0;
        // SAFETY: First sizing call with null buffer and zero length is the documented Win32
        // pattern to retrieve required byte count into `needed`.
        unsafe {
            let _ = GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut needed);
        }
        let needed_usize = usize::try_from(needed)
            .map_err(|_| ServerError::Security("token buffer length overflow".into()))?;
        if needed_usize < size_of::<TOKEN_USER>() || needed_usize > 65_536 {
            return Err(ServerError::Security(
                "unexpected TokenUser buffer size from Win32".into(),
            ));
        }

        let mut buffer = vec![0u8; needed_usize];
        let mut returned: u32 = 0;
        // SAFETY: `buffer` is valid writable memory of `needed` bytes and `token.0` is an open
        // handle with `TOKEN_QUERY` access.
        let ok = unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                buffer.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut returned,
            )
        };
        if ok == 0 {
            return Err(ServerError::Security(format!(
                "GetTokenInformation failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        // SAFETY: `buffer.len() >= size_of::<TOKEN_USER>()` was checked above and Win32 populated
        // a valid `TOKEN_USER` structure; `read_unaligned` avoids alignment UB.
        let token_user: TOKEN_USER =
            unsafe { std::ptr::read_unaligned(buffer.as_ptr().cast::<TOKEN_USER>()) };
        if token_user.User.Sid.is_null() {
            return Err(ServerError::Security("TOKEN_USER.User.Sid is null".into()));
        }

        let mut sid_str_ptr: *mut u16 = null_mut();
        // SAFETY: `token_user.User.Sid` points into live `buffer` owned in this frame, and
        // `sid_str_ptr` is freed via `LocalMemGuard` immediately after decoding.
        let converted = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_str_ptr) };
        if converted == 0 {
            return Err(ServerError::Security(format!(
                "ConvertSidToStringSidW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _sid_guard = LocalMemGuard(sid_str_ptr.cast::<c_void>());
        let sid = wide_ptr_to_string(sid_str_ptr)?;
        validate_sid(&sid)?;
        Ok(sid)
    }

    pub(super) fn create_pipe_with_sddl(
        pipe_name: &str,
        sddl: &str,
        first_instance: bool,
    ) -> Result<NamedPipeServer, ServerError> {
        let wide_sddl = to_wide_null(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `wide_sddl` is a NUL-terminated UTF-16 SDDL string, `SDDL_REVISION_1` is valid,
        // and on success `sd` is immediately owned by `LocalMemGuard` (`LocalFree` on drop).
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(ServerError::Security(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _sd_guard = LocalMemGuard(sd);

        let n_length = u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
            .map_err(|_| ServerError::Internal("SECURITY_ATTRIBUTES size overflow".into()))?;
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: n_length,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };

        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .max_instances(super::MAX_PIPE_INSTANCES);

        let sa_ptr: *mut c_void = (&mut sa as *mut SECURITY_ATTRIBUTES).cast::<c_void>();
        // SAFETY: `sa` and its referenced `sd` remain live and immutable for the entire duration
        // of `create_with_security_attributes_raw`. The Windows kernel copies the descriptor.
        let server = unsafe { opts.create_with_security_attributes_raw(pipe_name, sa_ptr) }
            .map_err(|err| ServerError::Ipc(format!("create Named Pipe '{pipe_name}': {err}")))?;
        Ok(server)
    }

    pub(super) fn query_pipe_dacl_sddl(pipe: &NamedPipeServer) -> Result<String, ServerError> {
        let handle = pipe.as_raw_handle() as HANDLE;
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `handle` is borrowed from the live `NamedPipeServer` (not closed here), and
        // `GetSecurityInfo` writes a `LocalAlloc`-backed security descriptor freed by `_sd_guard`.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        };
        if status != 0 || sd.is_null() {
            return Err(ServerError::Security(format!(
                "GetSecurityInfo failed with status {status}"
            )));
        }
        let _sd_guard = LocalMemGuard(sd);

        let mut out_ptr: *mut u16 = null_mut();
        let mut out_len: u32 = 0;
        // SAFETY: `sd` is a valid security descriptor owned by `_sd_guard`, and `out_ptr` is
        // freed via `LocalMemGuard` on drop.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut out_ptr,
                &mut out_len,
            )
        };
        if ok == 0 || out_ptr.is_null() {
            return Err(ServerError::Security(format!(
                "ConvertSecurityDescriptorToStringSecurityDescriptorW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _out_guard = LocalMemGuard(out_ptr.cast::<c_void>());
        wide_ptr_to_string(out_ptr)
    }
}
