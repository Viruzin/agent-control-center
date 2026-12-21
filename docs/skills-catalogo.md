---
title: Catálogo de Skills y Plugins
type: reference
status: active
parent: "[[index]]"
updated: 2026-12-20
tags:
  - referencia
  - skills
---

# Catálogo de Skills y Plugins

Padre: [[index|Índice]]

## 1. Plugins activos en Antigravity

| Plugin | Estado | Aporte al proyecto |
| :--- | :--- | :--- |
| **Obsidian** | Instalado + app local | Gestiona el vault `docs/` (`tablero.base`, `DOC_STANDARDS.md`) con `obsidian-markdown`, `obsidian-bases` y `obsidian-cli` |
| **Graphify** | Conectado (`index: ready`) | Búsqueda indexada de símbolos, dependencias, impacto y memoria de `Viruzin/agent-control-center` sin leer archivos completos |
| **project-verifier** | Local (`.agents/plugins/project-verifier/`) | Subagente híbrido `verifier` (`v0.2.1`) con `references/criteria.md` (objetivo, buenas prácticas y ciberseguridad), máx. 2 ciclos de corrección (3.ª revisión registra pendientes sin bucle) y hook `Stop` para código, docs y planes |

## 2. Skills instaladas en `.agents/skills` (globales)

| Skill | Cuándo usarla | Aporte al proyecto |
| :--- | :--- | :--- |
| `spec-driven-development` | Antes de codificar cada rodaja vertical compleja | Redacta contrato/especificación breve para esquemas IPC, MCP, SQLite y UI |
| `code-review-and-quality` | Quality gate obligatorio antes de cada merge a `develop`/`main` | Revisión de 5 ejes (corrección, legibilidad, arquitectura, seguridad, rendimiento) y cambios acotados (~100–300 líneas) |
| `debugging-and-error-recovery` | Ante fallos de compilación, tests, Tokio/Named Pipes o Vite | Diagnóstico sistemático de causa raíz en lugar de parches por prueba y error |
| `git-commit` | Al cerrar cada unidad lógica | Conventional Commits atómicos y staging ordenado |
| `find-skills` | Al detectar un vacío de capacidad puntual | Descubrir skills verificadas en `skills.sh` |
| `obsidian-project-vault` | Al configurar u organizar Obsidian en cualquier proyecto | Inicializa vaults `docs/` AI-ready (`~/.gemini/config/skills/`), ajustes `.obsidian/`, `tablero.base` y reglas de grafo |

## 3. Skills built-in de Antigravity críticas para este stack

| Skill | Cuándo usarla | Aporte al proyecto |
| :--- | :--- | :--- |
| `mcp-app-development` | Fase 3 (UI embebida en Antigravity) | Construir, tematizar y depurar `ui://control-center/app.html`, `aux_pane`, `global`, `hideFloatingComposer` y CSP |
| `plugin` | Fase 3.5 (empaquetado) | Estructurar y validar `dist/plugin/` (`plugin.json`, `mcp_config.json`) |
| `conversations` | Fase 2.3 (`AntigravityTranscriptAdapter`) | Consultar `ConversationService` local sobre HTTP+JSON para `runState`, títulos y `parentConversationId` |
| `run-workflow` | Auditorías o revisiones grandes | Fan-out paralelo cuando el código crezca |

## 4. Skills externas recomendadas (opcionales — instalar solo con confirmación)

| Origen / Skill | Estado / Confianza | Uso en este proyecto | Comando de instalación |
| :--- | :--- | :--- | :--- |
| `anthropics/skills` — `frontend-design` | Oficial Anthropic (`100K+` installs según `find-skills`) | Dirección visual intencional para Fase 3 (`ui/`) | `npx skills add anthropics/skills --skill frontend-design -g -y` |
| `vercel-labs/agent-skills` — `web-design-guidelines` | Oficial Vercel Labs (`100K+` installs según `find-skills`) | Auditoría de accesibilidad, contraste, espaciado y UX pre-PR en Fase 3 | `npx skills add vercel-labs/agent-skills --skill web-design-guidelines -g -y` |
| Comunitarias Rust (`actionbook/rust-skills` / `leonardomso/rust-skills`) | Opcional — **verificar estrellas y fuente antes de instalar** | Patrones idiomáticos de Rust (hoy `AGENTS.md` + `SECURITY_STANDARDS.md` + `clippy`/`deny.toml` ya cubren las reglas críticas) | Evaluar antes de instalar |
