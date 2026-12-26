---
title: Fase 1 — Endurecimiento Inicial y Cimientos
type: phase
phase: 1
status: done
parent: "[[index]]"
next: "[[fase-2-daemon-rust]]"
updated: 2026-12-20
tags:
  - fase
  - cimientos
---

# Fase 1 — Endurecimiento Inicial y Cimientos

Padre: [[index|Índice]] · Siguiente (hermano): [[fase-2-daemon-rust|Fase 2 — Daemon Único y Proxy MCP en Rust]]

## Hijos

- Sesión: [[2026-12-20-451398c6|2026-12-20 — Cimientos, Skills y Vault Obsidian]]

## Fase 0 — Bootstrap del Repositorio

- [x] Crear `plan.md`, `AGENTS.md`, `.gitignore` y estructura inicial en `main`/`develop` (`9dcc435`, `840e0e9`, `a3ff26b`).

## Fase 1 — Endurecimiento Inicial y Cimientos

- [x] Mover referencia visual a `docs/prototipo_img/Gemini_Generated_Image_89294407f0f0f77c.jpeg` (`65cc511`, `79d9aed`).
- [x] Crear `ui/.npmrc` (`ignore-scripts=true`, `save-exact=true`, `engine-strict=true`, `minimum-release-age=1440`).
- [x] Crear `deny.toml` (formato v2 para `cargo deny check`).
- [x] Crear `config/allowlist.example.json` (plantilla sanitizada sin rutas personales).
- [x] Crear registro inicial con trazabilidad por `Conversation ID`, quality gate y `docs/skills-catalogo.md` (`142ba28`, `846b3d4`).
- [x] Crear `docs/DOC_STANDARDS.md` (buenas prácticas AI-ready, SSOT y plantilla ADR) y enlazarlo desde `AGENTS.md` (`818dfb8`, `9711e98`).
- [x] Migrar registro monolítico a vault modular de Obsidian en `docs/` (`index.md`, `tablero.base`, `skills-catalogo.md`), añadir `.obsidian/` y `.trash/` a `.gitignore`, corregir duplicación en `AGENTS.md` (origen: `d251e24`) y sincronizar `develop` con `origin/develop`.

## Decisiones clave

- Mantener `AGENTS.md` compacto (30–45 líneas) y delegar guías e historial a nodos bajo demanda en `docs/`.
- No crear `config/allowlist.json` ni `docs/adr/` vacías para evitar *ghost scaffolding*.
- Mantener intactos `SECURITY_STANDARDS.md` y la rama `main`.
