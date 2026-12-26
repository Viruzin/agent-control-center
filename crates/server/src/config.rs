#![forbid(unsafe_code)]

//! Lightweight CLI parsing, configuration loading, CSPRNG secret helpers, and shared errors.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use acc_core::policy::{
    AllowlistConfig, ControlLimitsConfig, MAX_ALLOWLIST_BYTES, VerifierRulesConfig,
    WatchedSourcesConfig,
};
use tracing::warn;
use zeroize::Zeroizing;

/// Default loopback HTTP/WebSocket port for the daemon.
pub const DEFAULT_PORT: u16 = 4780;

/// Session token / nonce byte length (256-bit entropy).
pub const TOKEN_BYTES: usize = 32;

/// Operating mode selected on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliMode {
    /// Run the single-instance background daemon (adapters, SQLite, IPC pipe, HTTP/WS).
    Daemon,
    /// Run the thin `rmcp` stdio proxy forwarding requests to the daemon over Named Pipe.
    Mcp,
    /// Ensure daemon is running, mint a one-time 30s nonce, and open the browser at `/auth`.
    Open,
}

/// Parsed command-line arguments for `agent-control-center.exe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliArgs {
    /// Selected execution mode.
    pub mode: CliMode,
    /// Loopback TCP port bound by the daemon HTTP/WS server.
    pub port: u16,
    /// Optional explicit path to `allowlist.json`.
    pub allowlist_path: Option<PathBuf>,
    /// Optional explicit path to the SQLite WAL database file.
    pub db_path: Option<PathBuf>,
}

/// Unified error type across daemon configuration, IPC, web, and MCP layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerError {
    /// Invalid CLI flag or argument value.
    Cli(String),
    /// Configuration or allowlist validation error.
    Config(String),
    /// Filesystem or OS I/O error.
    Io(String),
    /// Named Pipe IPC failure.
    Ipc(String),
    /// Named Pipe does not exist (daemon not currently running).
    IpcNotRunning,
    /// Security boundary rejection (bad SID, bad host/origin, unsafe URL, auth failure).
    Security(String),
    /// Policy engine or anti-TOCTOU denial.
    Policy(String),
    /// SQLite store error.
    Store(String),
    /// Requested entity was not found.
    NotFound(String),
    /// Internal runtime or serialization failure.
    Internal(String),
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cli(msg) => write!(f, "CLI error: {msg}"),
            Self::Config(msg) => write!(f, "configuration error: {msg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::Ipc(msg) => write!(f, "IPC error: {msg}"),
            Self::IpcNotRunning => f.write_str("daemon IPC pipe is not running"),
            Self::Security(msg) => write!(f, "security violation: {msg}"),
            Self::Policy(msg) => write!(f, "policy denied: {msg}"),
            Self::Store(msg) => write!(f, "store error: {msg}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::Internal(msg) => write!(f, "internal error: {msg}"),
        }
    }
}

impl std::error::Error for ServerError {}

/// Parses CLI arguments without pulling in heavy parser dependencies (`clap`).
pub fn parse_cli_args(args: impl IntoIterator<Item = String>) -> Result<CliArgs, ServerError> {
    let mut iter = args.into_iter();
    let mut mode: Option<CliMode> = None;
    let mut port: u16 = DEFAULT_PORT;
    let mut allowlist_path: Option<PathBuf> = None;
    let mut db_path: Option<PathBuf> = None;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--mode" => {
                let value = iter
                    .next()
                    .ok_or_else(|| ServerError::Cli("--mode requires 'daemon' or 'mcp'".into()))?;
                let parsed = match value.as_str() {
                    "daemon" => CliMode::Daemon,
                    "mcp" => CliMode::Mcp,
                    other => {
                        return Err(ServerError::Cli(format!(
                            "unsupported --mode '{other}' (expected 'daemon' or 'mcp')"
                        )));
                    }
                };
                if mode.is_some_and(|existing| existing != parsed) {
                    return Err(ServerError::Cli(
                        "conflicting mode flags (--mode / --open)".into(),
                    ));
                }
                mode = Some(parsed);
            }
            "--open" => {
                if mode.is_some_and(|existing| existing != CliMode::Open) {
                    return Err(ServerError::Cli(
                        "conflicting mode flags (--mode / --open)".into(),
                    ));
                }
                mode = Some(CliMode::Open);
            }
            "--port" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| ServerError::Cli("--port requires a TCP port number".into()))?;
                let parsed: u16 = raw
                    .parse()
                    .map_err(|_| ServerError::Cli(format!("invalid --port value '{raw}'")))?;
                if parsed == 0 {
                    return Err(ServerError::Cli(
                        "--port must be between 1 and 65535".into(),
                    ));
                }
                port = parsed;
            }
            "--allowlist" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| ServerError::Cli("--allowlist requires a file path".into()))?;
                allowlist_path = Some(PathBuf::from(raw));
            }
            "--db" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| ServerError::Cli("--db requires a file path".into()))?;
                db_path = Some(PathBuf::from(raw));
            }
            "--help" | "-h" => {
                return Err(ServerError::Cli(
                    "usage: agent-control-center [--mode daemon|mcp | --open] [--port 4780] [--allowlist <path>] [--db <path>]".into(),
                ));
            }
            other => {
                return Err(ServerError::Cli(format!("unexpected argument '{other}'")));
            }
        }
    }

    Ok(CliArgs {
        mode: mode.unwrap_or(CliMode::Open),
        port,
        allowlist_path,
        db_path,
    })
}

/// Resolves the per-user data directory (`%LOCALAPPDATA%\agent-control-center`) without relying
/// on `process::cwd()`.
#[must_use]
pub fn default_data_dir() -> PathBuf {
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
        && !local_app_data.is_empty()
    {
        return PathBuf::from(local_app_data).join("agent-control-center");
    }
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
        .unwrap_or_else(std::env::temp_dir)
        .join("agent-control-center-data")
}

/// Resolves the default SQLite WAL database path inside [`default_data_dir`].
#[must_use]
pub fn default_db_path() -> PathBuf {
    default_data_dir().join("state.db")
}

/// Resolves a regular `.exe` path for `agy.exe` without invoking a shell (strictly rejects
/// `.cmd`/`.bat` shims and symlinks/reparse points).
#[must_use]
pub fn resolve_agy_exe_path() -> Option<PathBuf> {
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
        && !local_app_data.is_empty()
    {
        let candidate = PathBuf::from(local_app_data)
            .join("agy")
            .join("bin")
            .join("agy.exe");
        if is_safe_exe_file(&candidate) {
            return Some(candidate);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("agy.exe");
            if is_safe_exe_file(&candidate) {
                return Some(candidate);
            }
        }
    }

    None
}

fn is_safe_exe_file(path: &Path) -> bool {
    let is_exe = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
    if !is_exe {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    fs::canonicalize(path)
        .ok()
        .is_some_and(|canon| canon.is_file())
}

/// Loads and validates `allowlist.json`. If no explicit path is provided and no default file
/// exists next to the executable, falls back to a strict empty allowlist (zero launchable tasks).
pub fn load_allowlist(explicit_path: Option<&Path>) -> Result<AllowlistConfig, ServerError> {
    if let Some(path) = explicit_path {
        return read_and_parse_allowlist(path);
    }

    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("config").join("allowlist.json"));
        candidates.push(dir.join("allowlist.json"));
    }
    candidates.push(default_data_dir().join("allowlist.json"));

    for candidate in candidates {
        if candidate.is_file() {
            return read_and_parse_allowlist(&candidate);
        }
    }

    warn!("no allowlist.json found; starting with strict empty allowlist");
    Ok(default_empty_allowlist())
}

fn read_and_parse_allowlist(path: &Path) -> Result<AllowlistConfig, ServerError> {
    let meta = fs::metadata(path)
        .map_err(|err| ServerError::Config(format!("stat '{}': {err}", path.display())))?;
    let max_u64 = u64::try_from(MAX_ALLOWLIST_BYTES).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return Err(ServerError::Config(format!(
            "allowlist '{}' exceeds {MAX_ALLOWLIST_BYTES} bytes",
            path.display()
        )));
    }
    let raw = fs::read_to_string(path)
        .map_err(|err| ServerError::Config(format!("read '{}': {err}", path.display())))?;
    AllowlistConfig::from_json_str(&raw).map_err(|err| ServerError::Config(err.to_string()))
}

/// Returns a minimal, secure fallback [`AllowlistConfig`] with zero launchable tasks.
#[must_use]
pub fn default_empty_allowlist() -> AllowlistConfig {
    let brain_dir = std::env::var_os("USERPROFILE")
        .map(|home| {
            PathBuf::from(home)
                .join(".gemini")
                .join("antigravity")
                .join("brain")
                .to_string_lossy()
                .into_owned()
        })
        .unwrap_or_else(|| "C:\\Users\\invalid\\.gemini\\antigravity\\brain".to_owned());

    AllowlistConfig {
        schema_version: 1,
        watched_sources: WatchedSourcesConfig {
            headless_ndjson: Vec::new(),
            antigravity_brain_dir: brain_dir,
            process_names: vec!["agy.exe".to_owned()],
        },
        allowed_tasks: Vec::new(),
        verifier_rules: VerifierRulesConfig {
            default_step_timeout_seconds: 900,
            max_consecutive_errors: 3,
            stale_lock_minutes: 45,
            enforce_allowed_extensions: true,
        },
        control_limits: ControlLimitsConfig {
            stop_agent_max_per_minute: 5,
            launch_task_max_per_minute: 3,
            circuit_breaker_failure_threshold: 3,
            circuit_breaker_reset_seconds: 120,
        },
    }
}

/// Generates 32 CSPRNG bytes wrapped in [`Zeroizing`].
pub fn random_token_32() -> Result<Zeroizing<[u8; TOKEN_BYTES]>, ServerError> {
    let mut buf = Zeroizing::new([0u8; TOKEN_BYTES]);
    getrandom::fill(buf.as_mut())
        .map_err(|err| ServerError::Security(format!("CSPRNG failure: {err}")))?;
    Ok(buf)
}

/// Encodes raw secret bytes as lowercase hex inside [`Zeroizing<String>`].
#[must_use]
pub fn encode_hex_secret(bytes: &[u8]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Zeroizing::new(String::with_capacity(bytes.len().saturating_mul(2)));
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// Decodes a 64-character hex string into 32 bytes wrapped in [`Zeroizing`].
#[must_use]
pub fn decode_hex_secret_32(raw: &str) -> Option<Zeroizing<[u8; TOKEN_BYTES]>> {
    if raw.len() != TOKEN_BYTES * 2 {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut out = Zeroizing::new([0u8; TOKEN_BYTES]);
    for i in 0..TOKEN_BYTES {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn parses_cli_modes_and_rejects_conflicts() -> TestResult {
        let daemon = parse_cli_args(["--mode", "daemon", "--port", "4999"].map(str::to_owned))?;
        assert_eq!(daemon.mode, CliMode::Daemon);
        assert_eq!(daemon.port, 4999);

        let mcp = parse_cli_args(["--mode", "mcp"].map(str::to_owned))?;
        assert_eq!(mcp.mode, CliMode::Mcp);
        assert_eq!(mcp.port, DEFAULT_PORT);

        let open = parse_cli_args(["--open"].map(str::to_owned))?;
        assert_eq!(open.mode, CliMode::Open);

        assert!(parse_cli_args(["--mode", "daemon", "--open"].map(str::to_owned)).is_err());
        assert!(parse_cli_args(["--port", "0"].map(str::to_owned)).is_err());
        assert!(parse_cli_args(["--mode", "shell"].map(str::to_owned)).is_err());
        assert!(parse_cli_args(["--unknown"].map(str::to_owned)).is_err());
        Ok(())
    }

    #[test]
    fn secret_hex_round_trip() -> TestResult {
        let token = random_token_32()?;
        let hex = encode_hex_secret(token.as_ref());
        assert_eq!(hex.len(), 64);
        let decoded = decode_hex_secret_32(hex.as_str()).ok_or("decode failed")?;
        assert_eq!(*decoded, *token);
        assert!(decode_hex_secret_32("short").is_none());
        assert!(decode_hex_secret_32(&"z".repeat(64)).is_none());
        Ok(())
    }
}
