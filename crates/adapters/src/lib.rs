#![forbid(unsafe_code)]

//! Safe source adapters for Agent Control Center (CWE-59 checks, bounded streaming readers,
//! headless NDJSON logs, Antigravity transcripts, and OS process monitoring).

pub mod antigravity_transcript;
pub mod fs_safe;
pub mod headless_ndjson;
pub mod process_monitor;

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use acc_core::model::{NormalizedEvent, ProviderKind};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Boxed `Send` future returned by [`AgentSourceAdapter::run`] (avoids `async-trait`).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors emitted by source adapters and filesystem/network helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterError {
    /// Filesystem or stream I/O failure.
    Io(String),
    /// Path traversal, reparse point, SSRF, or other security policy violation.
    SecurityViolation(String),
    /// Malformed payload or timestamp encountered during parsing.
    Parse(String),
    /// Filesystem watcher initialization or runtime error.
    Watcher(String),
    /// Event consumer channel closed unexpectedly.
    ChannelClosed,
    /// Subprocess execution failure (e.g., `agy usage --json`).
    Process(String),
    /// Local HTTP/Connect RPC error when querying `ConversationService`.
    Http(String),
    /// Invalid adapter configuration.
    Config(String),
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "adapter I/O error: {msg}"),
            Self::SecurityViolation(msg) => write!(f, "adapter security violation: {msg}"),
            Self::Parse(msg) => write!(f, "adapter parse error: {msg}"),
            Self::Watcher(msg) => write!(f, "filesystem watcher error: {msg}"),
            Self::ChannelClosed => f.write_str("adapter event channel closed"),
            Self::Process(msg) => write!(f, "process execution error: {msg}"),
            Self::Http(msg) => write!(f, "local RPC HTTP error: {msg}"),
            Self::Config(msg) => write!(f, "adapter configuration error: {msg}"),
        }
    }
}

impl std::error::Error for AdapterError {}

/// Normalized contract implemented by every live agent telemetry adapter.
pub trait AgentSourceAdapter: Send + Sync {
    /// Human-readable adapter identifier used in structured logs.
    fn name(&self) -> &'static str;

    /// Source provider tag emitted on normalized events from this adapter.
    fn provider(&self) -> ProviderKind;

    /// Runs the adapter loop until `cancel` is triggered or a fatal error occurs.
    fn run<'a>(
        &'a self,
        event_tx: mpsc::Sender<NormalizedEvent>,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<(), AdapterError>>;
}
