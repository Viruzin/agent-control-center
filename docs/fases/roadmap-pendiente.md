---
title: Roadmap Pendiente (Fases 3–5 y Release)
type: phase
phase: 3
status: planned
prev: "[[fase-2-daemon-rust]]"
updated: 2026-12-26
tags:
  - fase
  - roadmap
---

# Roadmap Pendiente (Fases 3–5 y Release)

Anterior (hermano): [[fase-2-daemon-rust|Fase 2 — Daemon Único y Proxy MCP en Rust]]

> [!note] División progresiva
> Al iniciar cada fase (p. ej. Fase 3 o Fase 4), crear su nodo dedicado `docs/fases/fase-N-<slug>.md`, mover sus checkboxes allí y encadenarla con `prev`/`next` a su fase hermana siguiendo `docs/DOC_STANDARDS.md` (sin enlazar todas a `docs/index.md`).

## Fase 3 — Frontend Autocontenido (`ui/`) y Plugin Antigravity

- [ ] **3.1 Esqueleto UI:** inicializar `ui/` (Preact + TypeScript + Vite + `vite-plugin-singlefile` + `@modelcontextprotocol/ext-apps`) respetando `ui/.npmrc`, verificar `pnpm audit` y bundle único `< 1 MiB` (objetivo `< 300 KB`).
- [ ] **3.2 Transporte dual y seguridad UI:** `src/transport.ts` (MCP App vs WebSocket standalone + pantalla de desbloqueo), validación estricta `http://`/`https://`, cero `innerHTML` inseguro + tests unitarios.
- [ ] **3.3 Cuadrícula (Canvas) y barra global:** SVG Bézier padre→hijo, pan/zoom/grid/fit, barra lateral, higiene automática 2h, vista lista/árbol compacta para `aux_pane`, barra superior con cuota global y widget `VERIFICADOR: ACTIVO`.
- [ ] **3.4 Pestañas y control HITL:** `Historial`, `Tareas y Alertas`, drawer `Inspeccionar` / `Cómo resolver` y modal de confirmación HITL para `Interrumpir`.
- [ ] **3.5 Empaquetado plugin:** `dist/plugin/` (`plugin.json`, `mcp_config.json`, binario) + `scripts/install-plugin.ps1`.

## Fase 4 — Streaming en Vivo (Godot Runner)

- [ ] **4.1** Actualizar `run-daily-godot-research.ps1` para escritura en streaming línea a línea hacia `.ndjson` manteniendo 100% ASCII puro y auditoría post-ejecución; validar con `Parser::ParseFile`.

## Cierre y Release `v0.1.0`

- [ ] Verificación completa Rust + UI + pruebas manuales (`--open` y MCP App en Antigravity).
- [ ] Code review 5 ejes (`code-review-and-quality`), promoción `develop` → `main` y etiqueta `v0.1.0`.

## Fase 5 — Pool de Verificadores IA Simultáneos (`v0.2.0`)

- [ ] **5.1 Motor de pool y anti-falsos positivos (`crates/core`):** implementar `verifier_pool.rs` (cola acotada priorizada `Critical > Checkpoint > Periodic`, *checkpoints estables* con debounce, *stale-job superseding* por hash/mtime, deduplicación/cooldown, afinidad fija `agent_id → verifier_id`, rebalanceo seguro y pausa por umbral de cuota degradando a Capa A). Mantener `AgentRole::Verifier` en `model.rs` desde Fase 2.1.
- [ ] **5.2 Gestión segura del pool (`crates/server`):** exponer `get_verifier_pool_status` (solo lectura en MCP para UI + Overseer) y aislar `app_toggle_verifier_pool` / `app_scale_verifier_pool(desired_count)` con **`visibility: ["app"]`** (exclusivas de UI humana / HTTP autenticado con `Host`/`Origin` + cookie `HttpOnly; SameSite=Strict`, prohibido que modelos/agentes activen, pausen o escalen vía MCP), usando perfiles preautorizados y tope `max_verifiers` en `config/allowlist.json` (actualizar `config/allowlist.example.json`, cero CWE-78), payloads MCP01/ASI01, *rate-limit* y auditoría *append-only*.
- [ ] **5.3 UI opt-in y visualización (`ui/`):** añadir botón **`Activar verificador`** / **`Pausar`**, selector `1..N` + auto-escalado opcional acotado, cuota del pool, nodos `Verifier` con enlaces punteados a agentes asignados y estados por severidad (`Advisory`, `Soft Nudge` máx. 2 ciclos → `PENDING_ISSUES`, `Critical` HITL).
- [ ] **5.4 Tests Fase 5:** cobertura de debounce, `superseded`, afinidad multi-verificador, tope 2 ciclos → `PENDING_ISSUES`, pausa por cuota, HITL crítico, validación de `allowlist.json` y aislamiento **`visibility: ["app"]`** (verificando que `app_toggle_verifier_pool` / `app_scale_verifier_pool` son inaccesibles/rechazadas para llamadas del modelo vía MCP).
