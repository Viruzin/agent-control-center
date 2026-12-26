---
title: Investigación Fase 3 — Canvas SVG Bézier, CSP y Plugin Antigravity
type: research
status: active
parent: "[[docs/research/fase-3/INDICE]]"
updated: 2026-12-26
tags:
  - investigacion
  - fase-3
  - csp
  - svg
---

# Canvas SVG Bézier, CSP Estricta y Plugin Antigravity

Padre: [[docs/research/fase-3/INDICE|Índice — Investigación Fase 3]]

**Actualizado:** 2026-12-26

## 1. Canvas Propio Sin React Flow ni `innerHTML`

- Renderizar curvas cúbicas Bézier (`<path d="M ... C ...">`), grilla `<pattern>` y nodos exclusivamente mediante JSX/VDOM de Preact (cero `innerHTML` / `dangerouslySetInnerHTML` / `eval` / `onclick` inline).
- **Pan & Zoom:** transformar `viewBox="x y w h"` calculando las coordenadas del ratón en espacio SVG (`viewBox.x + (mouseX / rect.width) * viewBox.w`) para zoom centrado en cursor, más tarjetas HTML posicionadas con `transform: translate(...) scale(...)` en contenedor sincronizado.
- **Modo compacto `aux_pane`:** usar `ResizeObserver` o `@media (max-width: 520px)` para conmutar automáticamente a vista lista/árbol compacta (`hideFloatingComposer: true` ya declarado en `crates/server/src/mcp.rs`).
- **URLs seguras:** helper `isSafeHttpUrl(raw)` que solo permita `http:` y `https:` (usando `new URL(raw)` dentro de `try/catch`, rechazando `javascript:`, `data:`, `file:` y credenciales embebidas).

## 2. CSP Sin `'unsafe-inline'` en `script-src`

- `vite-plugin-singlefile` incrusta el script JS dentro de `dist/index.html`. La CSP actual en `crates/server/src/web.rs` bloquea scripts inline (`default-src 'none'`).
- **Solución recomendada al incrustar `ui/dist/index.html` en Fase 3.5:**
  - En `web.rs`, evitar `'unsafe-inline'` en `script-src`: calcular el hash `'sha256-<base64>'` del contenido exacto de la etiqueta `<script>` generada en el build (o estampar un nonce por petición en `web.rs` con `getrandom` tanto en la cabecera CSP como en el atributo `nonce="..."` del `<script>` para la ruta standalone).
  - Para el recurso MCP App (`ui://control-center/app.html`), mantener cero CDN/fuentes/URLs externas para respetar la CSP estricta del iframe del host.

## 3. Empaquetado de Plugin (`dist/plugin/`)

- Preparar `dist/plugin/` con `plugin.json`, `mcp_config.json` (invocando `agent-control-center.exe --mode mcp`) y el binario release compilado (`cargo build --release --locked`).
- Proveer `scripts/install-plugin.ps1` para copiar hacia `$env:USERPROFILE\.gemini\config\plugins\agent-control-center\` (no escribir directamente allí sin confirmación humana).

## Fuentes

- npmjs.com: `vite-plugin-singlefile` (notas CSP, `useRecommendedBuildConfig`, `removeViteModuleLoader`).
- Skill local / `plan.md`: `mcp-app-development`, estructura `dist/plugin/`.
