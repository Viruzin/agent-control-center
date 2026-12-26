---
title: Fase 2 — Daemon Único y Proxy MCP en Rust
type: phase
phase: 2
status: in-progress
prev: "[[fase-1-cimientos]]"
next: "[[roadmap-pendiente]]"
updated: 2026-12-26
tags:
  - fase
  - rust
  - daemon
---

# Fase 2 — Daemon Único y Proxy MCP en Rust

Anterior (hermano): [[fase-1-cimientos|Fase 1 — Endurecimiento Inicial y Cimientos]] · Siguiente (hermano): [[roadmap-pendiente|Roadmap Pendiente (Fases 3–5 y Release)]]

## Hijos

- Sesión: [[2026-12-26-c2697011|2026-12-26 — Fase 2.1 Workspace Rust y Core Base]]

## Prerrequisito Fase 2 — Toolchain Rust

- [x] Instalar Visual Studio 2022 Build Tools (carga `Microsoft.VisualStudio.Workload.VCTools`) — `17.14.47`, MSVC `14.44.35207`.
- [x] Instalar `rustup` (`rustc` + `cargo`) — `rustup 1.29.3`, `rustc 1.100.1`, `cargo 1.100.1` (`clippy`, `rustfmt`).
- [x] Instalar `cargo-audit` y `cargo-deny` (`cargo install --locked cargo-audit cargo-deny`) — `cargo-audit 0.23.0`, `cargo-deny 0.22.3`.

## Tareas de Fase 2 (`crates/{core,adapters,server}`)

- [x] **2.1 Workspace + Core base:** `Cargo.toml` (workspace + lints `clippy` deny + `profile.release` abort/overflow-checks), `Cargo.lock`, `deny.toml` (`[licenses.private] ignore = true`), `crates/core` (`#![forbid(unsafe_code)]`, `model.rs` incluyendo `AgentRole::Verifier` y `is_safe_http_url`, `scrub.rs` Secret Scrubber MCP01 idempotente + 13 tests unitarios).
- [x] **2.2 Persistencia, Verificador y Políticas:** `Cargo.toml` (`rust-version = "1.89"`, `rusqlite 0.44` `default-features = false` + `bundled`, `tokio 1.55`, `tokio-util 0.7.20`, `getrandom 0.4.4`, `tracing 0.1.45`), `crates/core` (`policy.rs` allowlist `deny_unknown_fields`/anti-TOCTOU/CWE-59/NTFS/rate-limit/circuit-breaker/ASI01 spotlighting con nonce aleatorio, `verifier.rs` determinista 0 tokens con histéresis/cooldown/poda/`VerifierStatus`, `store.rs` SQLite WAL + actor `spawn_blocking` tras canal acotado + `std::sync::RwLock` + `broadcast` + paginación *keyset* + triggers *append-only* + `PRAGMA wal_checkpoint(TRUNCATE)` vía `query_row` + saneamiento MCP01; 30/30 tests).
- [ ] **2.3 Adaptadores de fuentes:** `crates/adapters` (`#![forbid(unsafe_code)]`, utilidades FS seguras CWE-59 + límite duro de bytes por línea, `headless_ndjson.rs` con `notify` + rescan por offset, `antigravity_transcript.rs`, `process_monitor.rs` + tests con fixtures).
- [ ] **2.4 Servidor Daemon + IPC + MCP + Web:** `crates/server` (`ipc.rs` Windows Named Pipe con DACL SDDL y `// SAFETY:`, `web.rs` `axum` en `127.0.0.1` con validación `Host`/`Origin`/nonce/cookie `HttpOnly; SameSite=Strict`/WS, `mcp.rs` vía `rmcp` `transport-io`, `main.rs` `--mode daemon|mcp` y `--open` + tests de seguridad).

## Decisiones clave

- `#![forbid(unsafe_code)]` aplicado a nivel crate en `crates/core` (y en `crates/adapters` al crearlo) en lugar de a nivel workspace, para aislar el único `unsafe` FFI Win32 de Named Pipe/DACL en `crates/server/src/ipc.rs` con `// SAFETY:`.
- `deny.toml` conserva las licencias futuras en `allow = [...]` y añade `[licenses.private] ignore = true` para crates internas con `publish = false` sin inventar una licencia de repositorio.
- Sin *ghost scaffolding*: solo existe `crates/core` en `Cargo.toml` hasta iniciar 2.3 y 2.4.
