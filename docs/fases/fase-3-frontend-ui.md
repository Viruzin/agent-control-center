---
title: Fase 3 — Frontend Autocontenido (ui/) y Plugin Antigravity
type: phase
phase: 3
status: done
prev: "[[fase-2-daemon-rust]]"
next: "[[fase-4-godot-streaming]]"
updated: 2026-12-26
tags:
  - fase
  - frontend
  - preact
  - mcp-app
---

# Fase 3 — Frontend Autocontenido (`ui/`) y Plugin Antigravity

Anterior (hermano): [[fase-2-daemon-rust|Fase 2 — Daemon Único y Proxy MCP en Rust]] · Siguiente (hermano): [[fase-4-godot-streaming|Fase 4 — Streaming en Vivo (Godot Runner)]]

## Hijos

- Sesión: [[2026-12-26-f5c57c5c|2026-12-26 — Fase 3 Frontend Autocontenido y Plugin Antigravity]]

## Tareas de Fase 3 (`ui/`, `crates/server`, `dist/plugin/`)

- [x] **3.1 Esqueleto `ui/`:** Preact `11.3.0` + TypeScript `7.1.2` + `@preact/preset-vite` `2.10.6` + `vite-plugin-singlefile` `2.3.4` + `@modelcontextprotocol/ext-apps` `2.2.0` bajo `ui/.npmrc` (`ignore-scripts=true`, `save-exact=true`, `engine-strict=true`, `minimum-release-age=1440`; `overrides` para `domutils@4.1.2` y `css-what@8.1.0`), `pnpm audit` limpio (0 vulnerabilidades) y bundle único `ui/dist/index.html` de `286.51 kB` (`< 300 KB` objetivo, `< 1 MiB` tope). Nota de compilación: ejecutar `pnpm --dir ui build` antes de `cargo build`/`cargo test` para generar `ui/dist/index.html`.
- [x] **3.2 Transporte dual y seguridad UI:** `ui/src/transport.ts` (MCP App vía `@modelcontextprotocol/ext-apps` con `app_poll_state`, `app_update_canvas_layout`, `app_get_audit_log`, `get_history`, `get_timeline`, `applyHostStyleVariables`, `applyDocumentTheme` vs WebSocket standalone `ws:///ws` + `/api/state`, `/api/history`, `/api/audit`, `/api/timeline`, `POST /api/actions/{stop,launch,ack}`, `POST /api/canvas` + pantalla de desbloqueo ante `401`), `ui/src/security.ts::isSafeHttpUrl` (validado también en `openExternalUrl`), `ErrorBoundary` + estados `loading`/`error` con reintento, cero `innerHTML`/`dangerouslySetInnerHTML`, + `7/7` tests unitarios en `ui/tests/security_transport.test.ts`.
- [x] **3.3 Cuadrícula (Canvas) y barra global:** SVG Bézier padre→hijo, pan/zoom sobre `viewBox`, grilla punteada, *Fit*, barra lateral con buscador/ojo/mira/ocultar todos, higiene automática 2h, vista lista/árbol compacta (`ResizeObserver <= 560px`) para `aux_pane`, barra superior con cuota global (`gemini-5h`, `gemini-weekly`, tokens totales) y widget `VERIFICADOR: ACTIVO`.
- [x] **3.4 Pestañas e HITL:** `Historial`, `Tareas y Alertas` (lanzador allowlist, bandeja de alertas, auditoría *append-only*), drawer `Inspeccionar` / `Cómo resolver` y modal de confirmación HITL obligatorio antes de `stop_agent`.
- [x] **3.5 Integración y Plugin:** `EMBEDDED_UI_HTML` incrustado en `crates/server/src/{lib.rs,web.rs,mcp.rs}`, CSP `script-src 'nonce-<csprng>'` sin `'unsafe-inline'` en `web.rs`, `scripts/build-plugin.ps1` empaquetando `dist/plugin/` (`plugin.json`, `mcp_config.json`, `agent-control-center.exe` release) y `scripts/install-plugin.ps1`.
- [x] **Nota heredada:** `PolicyEngine::can_attempt_control` verifica rate-limit/circuit breaker en `crates/server/src/service.rs::stop_agent` antes de invocar `inspector.inspect_process`.
