---
title: Fase 2 — Daemon Único y Proxy MCP en Rust
type: phase
phase: 2
status: done
prev: "[[fase-1-cimientos]]"
next: "[[fase-3-frontend-ui]]"
updated: 2026-12-26
tags:
  - fase
  - rust
  - daemon
---

# Fase 2 — Daemon Único y Proxy MCP en Rust

Anterior (hermano): [[fase-1-cimientos|Fase 1 — Endurecimiento Inicial y Cimientos]] · Siguiente (hermano): [[fase-3-frontend-ui|Fase 3 — Frontend Autocontenido (ui/) y Plugin Antigravity]]

## Hijos

- Sesión: [[2026-12-26-1989ed81|2026-12-26 — Fase 2.4 Servidor Daemon, IPC, MCP y Web]]
- Sesión: [[2026-12-26-629f8a2e|2026-12-26 — Investigación y Fase 2.3 Adaptadores de Fuentes]]
- Sesión: [[2026-12-26-c2697011|2026-12-26 — Fase 2.1 Workspace Rust y Core Base]]

## Prerrequisito Fase 2 — Toolchain Rust

- [x] Instalar Visual Studio 2022 Build Tools (carga `Microsoft.VisualStudio.Workload.VCTools`) — `17.14.47`, MSVC `14.44.35207`.
- [x] Instalar `rustup` (`rustc` + `cargo`) — `rustup 1.29.3`, `rustc 1.100.1`, `cargo 1.100.1` (`clippy`, `rustfmt`).
- [x] Instalar `cargo-audit` y `cargo-deny` (`cargo install --locked cargo-audit cargo-deny`) — `cargo-audit 0.23.0`, `cargo-deny 0.22.3`.

## Tareas de Fase 2 (`crates/{core,adapters,server}`)

- [x] **2.1 Workspace + Core base:** `Cargo.toml` (workspace + lints `clippy` deny + `profile.release` abort/overflow-checks), `Cargo.lock`, `deny.toml` (`[licenses.private] ignore = true`), `crates/core` (`#![forbid(unsafe_code)]`, `model.rs` incluyendo `AgentRole::Verifier` y `is_safe_http_url`, `scrub.rs` Secret Scrubber MCP01 idempotente + 13 tests unitarios).
- [x] **2.2 Persistencia, Verificador y Políticas:** `Cargo.toml` (`rust-version = "1.89"`, `rusqlite 0.44` `default-features = false` + `bundled`, `tokio 1.55`, `tokio-util 0.7.20`, `getrandom 0.4.4`, `tracing 0.1.45`), `crates/core` (`policy.rs` allowlist `deny_unknown_fields`/anti-TOCTOU/CWE-59/NTFS/rate-limit/circuit-breaker/ASI01 spotlighting con nonce aleatorio, `verifier.rs` determinista 0 tokens con histéresis/cooldown/poda/`VerifierStatus`, `store.rs` SQLite WAL + actor `spawn_blocking` tras canal acotado + `std::sync::RwLock` + `broadcast` + paginación *keyset* + triggers *append-only* + `PRAGMA wal_checkpoint(TRUNCATE)` vía `query_row` + saneamiento MCP01; 30/30 tests).
- [x] **2.3 Adaptadores de fuentes:** `Cargo.toml` (`members` += `crates/adapters`, `notify-debouncer-mini 0.8` con `notify 9.0.1` y `DebouncedEventBatch::{Events, Rescan}`, `sysinfo 0.38` `default-features = false` + `["system"]`), `crates/adapters` (`#![forbid(unsafe_code)]`, `acc-core = { version = "0.1.0", path = "../core" }`, `fs_safe.rs` CWE-59/NTFS/`FILE_ATTRIBUTE_REPARSE_POINT`/apertura compartida `OpenOptionsExt`/reader acotado `fill_buf`+`consume` O(1) RAM/RFC 3339 puro, `headless_ndjson.rs`, `antigravity_transcript.rs` + cliente `ConversationService` loopback puro anti-SSRF, `process_monitor.rs` + `ProcessInspector`; 3 fixtures + 10/10 tests; 40/40 workspace).
- [x] **2.4 Servidor Daemon + IPC + MCP + Web:** `Cargo.toml` (`members` += `crates/server`, `axum 0.8.9` `ws`, `tower-http 0.6.11` `limit`/`timeout`, `rmcp 3.17.0` `server`/`macros`/`transport-io`/`schemars`, `schemars 1.2.3`, `subtle 2.6.1`, `zeroize 1.9.2`, `tracing-subscriber 0.3.24` sin ANSI a `stderr`, `windows-sys 0.61.2`), `crates/server` (`config.rs` CLI ligero/tokens CSPRNG `Zeroizing`, `ipc.rs` Windows Named Pipe DACL SDDL `"D:P(A;;GA;;;<SID>)"` con único `unsafe` aislado + `// SAFETY:` + RAII `CloseHandle`/`LocalFree`, `service.rs` `AuthManager`/anti-TOCTOU/allowlist/auditoría/adaptadores + join en shutdown, `web.rs` `axum 0.8` en `127.0.0.1` con `from_fn_with_state` (`axum::extract::Request`), `Host`/`Origin` `403`, `/auth?nonce=...` → cookie `HttpOnly; SameSite=Strict` + `303 /`, `/ws` autenticado pre-upgrade, `mcp.rs` `rmcp 3.17` `ui://control-center/app.html` + `aux_pane`/`global` + `visibility: ["app"]`, `main.rs` `--mode daemon|mcp` y `--open` con auto-arranque). Redacción `Debug` de `csrf_token` en `antigravity_transcript.rs`. 6/6 tests en `agent-control-center` (47/47 workspace).

## Decisiones clave

- `#![deny(unsafe_code)]` en `crates/server/src/lib.rs` (y `#![forbid(unsafe_code)]` en `config.rs`, `service.rs`, `web.rs`, `mcp.rs`, `main.rs`), aislando el único `unsafe` FFI Win32 de Named Pipe/DACL en `win32_ffi` dentro de `crates/server/src/ipc.rs` con `// SAFETY:` y guards RAII.
- En `rmcp 3.17.0`, los parámetros opcionales de herramientas usan structs con `#[serde(default)]` (evitando `Parameters<Option<T>>`, que carece de raíz `"type": "object"` en JSON Schema).
- `deny.toml` conserva las licencias futuras en `allow = [...]` y añade `[licenses.private] ignore = true` para crates internas con `publish = false` sin inventar una licencia de repositorio.
- Fase 2 completada con los 3 crates del workspace (`crates/core`, `crates/adapters`, `crates/server`).
