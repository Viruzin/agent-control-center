#![forbid(unsafe_code)]

//! Core domain model and deterministic secret scrubbing (MCP01) for Agent Control Center.

pub mod model;
pub mod policy;
pub mod scrub;
pub mod store;
pub mod verifier;
