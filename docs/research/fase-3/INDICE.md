---
title: Investigación Fase 3 — Frontend Autocontenido (ui/) y Plugin Antigravity
type: research
status: active
parent: "[[scout-log]]"
updated: 2026-12-26
tags:
  - investigacion
  - fase-3
---

# Investigación Fase 3 — Frontend Autocontenido (`ui/`) y Plugin

Padre: [[scout-log|Scout Log]]

**Actualizado:** 2026-12-26 · **Presupuesto:** `10%` de `gemini-5h` (máx. `30m`).

## Archivos Temáticos

- [[docs/research/fase-3/stack-pnpm-singlefile|Stack Preact + Vite + vite-plugin-singlefile bajo pnpm 10.33]]
- [[docs/research/fase-3/ext-apps-transporte-dual|@modelcontextprotocol/ext-apps 2.x y Transporte Dual]]
- [[docs/research/fase-3/canvas-svg-csp-y-plugin|Canvas SVG Bézier, CSP sin unsafe-inline y Empaquetado]]

## Orden de Implementación Recomendado (Fase 3)

1. **3.1 Esqueleto `ui/`:** Preact + TypeScript + `@preact/preset-vite` (`2.10.6`) + `vite-plugin-singlefile` + `@modelcontextprotocol/ext-apps` (`2.0.4`), respetando `ui/.npmrc` (`ignore-scripts=true`, `save-exact=true`, `engine-strict=true`, `minimum-release-age=1440`). Verificar si `@esbuild/win32-x64` funciona sin postinstall antes de valorar cualquier `allowBuilds` explícito; validar `pnpm audit` y tamaño bundle `< 1 MiB` (objetivo `< 300 KB`).
2. **3.2 Transporte dual y seguridad:** `src/transport.ts` detectando iframe MCP App (`App.connect()`, `callServerTool('app_poll_state', ...)`, `applyHostStyleVariables`, `applyDocumentTheme`) vs WebSocket standalone (`ws://${location.host}/ws`, puerto por defecto `4780`, con cookie `HttpOnly; SameSite=Strict` + pantalla de desbloqueo), validación estricta `http://`/`https://` y cero `innerHTML`/`dangerouslySetInnerHTML`.
3. **3.3 Canvas SVG Bézier y barra global:** pan/zoom sobre `viewBox`, grilla punteada, *fit to view*, higiene 2h, barra superior con cuota global + widget `VERIFICADOR: ACTIVO`, y vista lista/árbol compacta automática para `aux_pane`.
4. **3.4 Pestañas e HITL:** `Historial`, `Tareas y Alertas`, drawer `Inspeccionar` / `Cómo resolver` y modal HITL obligatorio antes de `POST /api/actions/stop` o `stop_agent`.
5. **3.5 Integración y Plugin:** incrustar `ui/dist/index.html` en `crates/server/src/{web.rs,mcp.rs}`, ajustar `script-src` en la CSP de `web.rs` con hash `sha256-...` (o nonce por petición, evitando `'unsafe-inline'`), generar `dist/plugin/` y `scripts/install-plugin.ps1`.

## Sesiones

| Fecha | Duración | Cuota consumida | Temas agregados |
| :--- | :--- | :--- | :--- |
| 2026-12-26 | `1m 46s` | `0.79%` (`gemini-5h`: 18.86% → 18.07%) / `0.00%` (`gemini-weekly`: 79.12% → 79.32%, jitter de muestreo) | `stack-pnpm-singlefile.md`, `ext-apps-transporte-dual.md`, `canvas-svg-csp-y-plugin.md` (cierre: tema agotado) |
