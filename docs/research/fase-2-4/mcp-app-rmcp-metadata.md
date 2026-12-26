---
title: Investigación Fase 2.4 — Metadatos MCP App en rmcp 3.17
type: research
status: active
parent: "[[docs/research/fase-2-4/INDICE]]"
updated: 2026-12-26
tags:
  - investigacion
  - fase-2-4
  - rmcp
  - mcp-app
---

# Metadatos MCP App en `rmcp 3.17` (`crates/server/src/mcp.rs`)

Padre: [[docs/research/fase-2-4/INDICE|Índice — Investigación Fase 2.4]]

**Actualizado:** 2026-12-26 · Complementa `docs/research/2026-12-26-rmcp-transport-io.md` sin duplicarlo.

## 1. Capacidades y Recurso `ui://`

- Declarar `.enable_tools().enable_resources()` en `ServerCapabilities::builder()` al construir `ServerConfig::new(...)`.
- Implementar `list_resources` y `read_resource` en `ServerHandler` para `ui://control-center/app.html` con:
  - `mime_type: "text/html;profile=mcp-app"` (límite host `10 MiB`).
  - `_meta: { "ui": { "prefersBorder": false } }`.
  - En Fase 2.4 servir HTML autocontenido mínimo (placeholder); en Fase 3 incrustar el bundle único Preact.

## 2. Metadatos `_meta` por Herramienta (`Tool::with_meta`)

- **`open_control_center` (entrypoint UI):**
  ```json
  {
    "ui": { "resourceUri": "ui://control-center/app.html" },
    "com.google.antigravity/ui": {
      "entrypoints": [
        { "type": "aux_pane", "title": "Agent Control Center", "hideFloatingComposer": true },
        { "type": "global", "title": "Agent Control Center" }
      ]
    }
  }
  ```
  Hacer todos los parámetros opcionales: el host invoca entrypoints con `{}`.
- **Herramientas app-only (`app_poll_state`, `app_update_canvas_layout`, `app_get_audit_log`):**
  - `_meta: { "ui": { "visibility": ["app"] } }` — ocultas al modelo y exclusivas del iframe.
- **Límite de payload:** `CallToolResult` queda acotado a `1 MiB` en la trayectoria; servir snapshots grandes mediante `app_poll_state`.
- **Seguridad `stdout`:** cero `println!`/`print!`; `tracing-subscriber` exclusivamente hacia `stderr` sin ANSI.

## Fuentes

- Skill local: `mcp-app-development` (SEP-1865 / extensiones Antigravity).
- Docs.rs: `rmcp` (`ServerHandler::{list_resources, read_resource}`, `Tool::with_meta`).
