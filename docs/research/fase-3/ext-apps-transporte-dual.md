---
title: Investigación Fase 3 — @modelcontextprotocol/ext-apps 2.x y Transporte Dual
type: research
status: active
parent: "[[docs/research/fase-3/INDICE]]"
updated: 2026-12-26
tags:
  - investigacion
  - fase-3
  - mcp-app
---

# `@modelcontextprotocol/ext-apps 2.x` y Transporte Dual (`src/transport.ts`)

Padre: [[docs/research/fase-3/INDICE|Índice — Investigación Fase 3]]

**Actualizado:** 2026-12-26

## 1. Contrato Principal del SDK (`2.0.4`)

- Instanciar `const app = new App({ name: "Agent Control Center", version: "0.1.0" })` y llamar `await app.connect()`.
- **Invocación de herramientas app-only:**
  ```ts
  const result = await app.callServerTool({
    name: "app_poll_state",
    arguments: { since_seq: lastSeq, limit: 100 },
  });
  ```
- **Temas del host (opcional):** `applyDocumentTheme(ctx.theme)` (`data-theme` y `color-scheme` en `document.documentElement`) y `applyHostStyleVariables(ctx.styles.variables)`.
- **Eventos recomendados:** preferir `app.addEventListener("toolresult", handler)` / `toolinput` / `hostcontextchanged` (también existen propiedades heredadas `ontoolinput`, `ontoolresult`, `onhostcontextchanged`).

## 2. Diseño de Transporte Dual

- **Modo MCP App (iframe Antigravity):** cuando existe bridge padre (`window.parent !== window` / `app.connect()` exitoso en timeout corto), sondear incrementalmente `app_poll_state(since_seq)`, persistir layout con `app_update_canvas_layout`, leer auditoría con `app_get_audit_log` y ejecutar acciones acotadas (`launch_allowed_task`, `stop_agent`, `ack_alert`).
- **Modo Standalone (navegador `--open`):** conectar WebSocket `ws://${location.host}/ws` usando automáticamente la cookie `HttpOnly; SameSite=Strict` (cero tokens en `localStorage` ni query strings). Enviar acciones mutantes con `POST /api/actions/*` (`stop`, `launch`, `ack`) y `POST /api/canvas` (incluyen `Origin` automáticamente en mismo origen). Ante `401`, mostrar pantalla local de desbloqueo.

## Fuentes

- npmjs.com / GitHub `modelcontextprotocol/ext-apps`: API `App`, `callServerTool`, `applyDocumentTheme`, `applyHostStyleVariables`.
