---
title: Investigación Fase 2.4 — Servidor Daemon, IPC, MCP y Web
type: research
status: active
parent: "[[scout-log]]"
updated: 2026-12-26
tags:
  - investigacion
  - fase-2-4
---

# Investigación Fase 2.4 — Servidor (`crates/server`)

Padre: [[scout-log|Scout Log]]

**Actualizado:** 2026-12-26 · **Presupuesto:** `10%` de `gemini-5h` (máx. `30m`). Complementa `docs/research/2026-12-26-rmcp-transport-io.md`.

## Archivos Temáticos

- [[docs/research/fase-2-4/ipc-named-pipe-sddl|ipc.rs — Named Pipe DACL SDDL e Instancia Única]]
- [[docs/research/fase-2-4/web-axum-hardening|web.rs — Endurecimiento HTTP/WS con axum 0.8]]
- [[docs/research/fase-2-4/mcp-app-rmcp-metadata|mcp.rs — Metadatos MCP App en rmcp 3.17]]

## Orden de Implementación Recomendado

1. Añadir `crates/server` (`agent-control-center`) al workspace (`axum 0.8`, `tower-http 0.6`, `rmcp 3.17`, `schemars 1.0`, `subtle 2.6`, `zeroize 1.9`, `tracing-subscriber 0.3`, `windows-sys 0.61`) y correr `cargo deny check`.
2. **`ipc.rs`:** SID usuario + pipe `\\.\pipe\agent-control-center-<SID>` con SDDL `"D:P(A;;GA;;;<SID>)"` (único `unsafe` + `// SAFETY:`).
3. **`web.rs`:** `127.0.0.1`, validación `Host`/`Origin` (`403`), `/auth?nonce=...` → cookie `HttpOnly; SameSite=Strict` + `303 /`, y `/ws`.
4. **`mcp.rs` + `main.rs`:** proxy `rmcp` `stdio` hacia el daemon (auto-arranque), recurso `ui://control-center/app.html`, `visibility: ["app"]`, `--mode daemon|mcp` y `--open`.

## Trampas Clave

- En `axum 0.8`, `from_fn` usa `axum::extract::Request`.
- Liberar `SECURITY_DESCRIPTOR` y `SID` con `LocalFree` y tokens con `CloseHandle`.
- Cero `println!` en `--mode mcp`; `tracing` solo a `stderr` sin ANSI.

## Sesiones

| Fecha | Duración | Cuota consumida | Temas agregados |
| :--- | :--- | :--- | :--- |
| 2026-12-26 | `2m 34s` | `1.00%` (`gemini-5h`: 31.38% → 30.38%) / `0.00%` (`gemini-weekly`: 82.74%) | `ipc-named-pipe-sddl.md`, `web-axum-hardening.md`, `mcp-app-rmcp-metadata.md` (cierre: tema agotado) |
