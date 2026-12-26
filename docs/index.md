---
title: Agent Control Center — Índice
type: index
status: active
updated: 2026-12-26
tags:
  - moc
  - project
---

# Agent Control Center — Índice

> Punto de entrada compacto (MOC) del vault `docs/`. Lee este índice primero y abre únicamente el nodo de la fase o sesión que necesites.

## Estado Actual del Entorno (verificado 2026-12-20)

| Componente | Estado | Detalle |
| :--- | :--- | :--- |
| **Node.js / pnpm** | Instalado | `node v24.14.0`, `pnpm 10.33.0` |
| **Obsidian + Plugin** | Instalado | Vault local en `docs/` (`.obsidian/` ignorado en Git) |
| **Graphify** | `ready` | `Viruzin/agent-control-center` indexado |
| **VS 2022 Build Tools (C++)** | Instalado | `17.14.47` (MSVC `14.44.35207`, `link.exe` x64 y Windows SDK) |
| **Rust (`rustup` / `rustc` / `cargo`)** | Instalado | `rustup 1.29.3`, `rustc 1.100.1`, `cargo 1.100.1` (`clippy`, `rustfmt`) |
| **Auditoría Rust (`cargo-audit`, `cargo-deny`)** | Instalado | `cargo-audit 0.23.0`, `cargo-deny 0.22.3` |
| **Git / Remoto** | Pendiente push | Rama `develop` por delante de `origin/develop` (`main` intacto) |

## Vistas y Referencias

- [[tablero.base|Tablero de Fases y Sesiones]]
- [[DOC_STANDARDS|Estándares de Documentación AI-Ready]]
- [[skills-catalogo|Catálogo de Skills y Plugins]]
- [[scout-log|Scout Log — Investigación Técnica]]
- [[prototipo_img/Gemini_Generated_Image_89294407f0f0f77c.jpeg|Prototipo Visual]]

## Fases

- [[fase-1-cimientos|Fase 1 — Endurecimiento Inicial y Cimientos]] — `done` (siguiente: `docs/fases/fase-2-daemon-rust.md` — `done`, `docs/fases/fase-3-frontend-ui.md` — `done`, `docs/fases/fase-4-godot-streaming.md` — `done`, luego `docs/fases/roadmap-pendiente.md` — `planned`)

## Sesiones Recientes

- `docs/sesiones/2026-12-26-130e1f1d-hierarchy.md` — hija de Fase 4 (agentes reales, ciclo de subagentes y temporizadores, colocación inteligente en grilla, `Inspeccionar` y alertas resueltas).
- `docs/sesiones/2026-12-26-130e1f1d-fix.md` — hija de Fase 4 (higiene de telemetría, filtro `.exe` y panel activo vs historial).
- `docs/sesiones/2026-12-26-130e1f1d.md` — hija de Fase 4 (consultar todas en [[tablero.base|Tablero]] → vista *Sesiones*).
- `docs/sesiones/2026-12-26-f5c57c5c.md` — hija de Fase 3.
- `docs/sesiones/2026-12-26-1989ed81.md` — hija de Fase 2.
- `docs/sesiones/2026-12-26-629f8a2e.md` — hija de Fase 2.
- `docs/sesiones/2026-12-26-c2697011.md` — hija de Fase 2.
- `docs/sesiones/2026-12-20-451398c6.md` — hija de Fase 1.

## Protocolo de lectura rápida

1. Entra por este índice antes de abrir cualquier otro archivo en `docs/`.
2. Abre solo el nodo de la fase activa o la sesión pertinente.
3. Para buscar código, símbolos, dependencias o impacto, usa **Graphify** antes de leer múltiples archivos completos.
