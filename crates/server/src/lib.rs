#![deny(unsafe_code)]

//! Agent Control Center single-binary daemon, owner-only Named Pipe IPC, hardened loopback
//! web/WebSocket server, and official `rmcp` stdio MCP proxy.

pub mod config;
pub mod ipc;
pub mod mcp;
pub mod service;
pub mod web;
