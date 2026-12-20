# BITACORA.md — Agent Control Center

> Registro persistente de estado, trazabilidad por `Conversation ID`, tareas hechas/pendientes y catálogo de skills de calidad y productividad.

## Protocolo de Registro

Al cerrar cada sesión o hito relevante, el agente **debe**:
1. Añadir una entrada nueva en **Historial de Conversaciones** con: Fecha, `Conversation ID`, Rama/Commits, Qué se hizo, Verificación ejecutada y Siguientes pasos/Bloqueadores.
2. Actualizar los checkboxes del **Roadmap** y el **Estado Actual del Entorno** si cambió alguna herramienta o versión.

---

## Estado Actual del Entorno (verificado 2026-12-20)

| Componente | Estado | Detalle |
| :--- | :--- | :--- |
| **Node.js / pnpm** | Instalado | `node v24.14.0`, `pnpm 10.33.0` |
| **Visual Studio 2022 Build Tools (C++)** | **Pendiente** | Bloquea compilación MSVC en Fase 2 |
| **Rust (`rustup` / `rustc` / `cargo`)** | **Pendiente** | Bloquea Fase 2 (`cargo_bin_exists: False`) |
| **Auditoría Rust (`cargo-audit`, `cargo-deny`)** | **Pendiente** | Instalar tras `rustup` |
| **Rama activa** | `develop` | `main` reservado para releases estables |

---

## Roadmap de Tareas (Hechas y Pendientes)

### Fase 0 — Bootstrap del Repositorio
- [x] Crear `plan.md`, `AGENTS.md`, `.gitignore` y estructura inicial en `main`/`develop` (`9dcc435`, `840e0e9`, `a3ff26b`).

### Fase 1 — Endurecimiento Inicial y Cimientos
- [x] Mover referencia visual a `docs/prototipo_img/Gemini_Generated_Image_89294407f0f0f77c.jpeg` (`65cc511`, `79d9aed`).
- [x] Crear `ui/.npmrc` (`ignore-scripts=true`, `save-exact=true`, `engine-strict=true`, `minimum-release-age=1440`).
- [x] Crear `deny.toml` (formato v2 para `cargo deny check`).
- [x] Crear `config/allowlist.example.json` (plantilla sanitizada sin rutas personales).
- [x] Crear `BITACORA.md` y actualizar `AGENTS.md` con trazabilidad por `Conversation ID`, quality gate y catálogo de skills.
- [x] Crear `docs/DOC_STANDARDS.md` (buenas prácticas de documentación AI-ready, SSOT y plantilla ADR) y enlazarlo desde `AGENTS.md`.

### Prerrequisito Fase 2 — Toolchain Rust
- [ ] Instalar Visual Studio 2022 Build Tools (carga `Microsoft.VisualStudio.Workload.VCTools`).
- [ ] Instalar `rustup` (`rustc` + `cargo`).
- [ ] Instalar `cargo-audit` y `cargo-deny` (`cargo install --locked cargo-audit cargo-deny`).

### Fase 2 — Daemon Único y Proxy MCP en Rust (`crates/{core,adapters,server}`)
- [ ] **2.1 Workspace + Core base:** `Cargo.toml` (workspace + lints `clippy` deny + `profile.release` abort/overflow-checks), `crates/core` (`#![forbid(unsafe_code)]`, `model.rs`, `scrub.rs` Secret Scrubber MCP01 + tests unitarios).
- [ ] **2.2 Persistencia, Verificador y Políticas:** `crates/core` (`store.rs` SQLite WAL + worker `spawn_blocking` tras canal acotado, `verifier.rs` determinista 0 tokens, `policy.rs` allowlist/anti-TOCTOU/rate-limit/circuit-breaker/ASI01 + tests).
- [ ] **2.3 Adaptadores de fuentes:** `crates/adapters` (`#![forbid(unsafe_code)]`, utilidades FS seguras CWE-59 + límite duro de bytes por línea, `headless_ndjson.rs` con `notify` + rescan por offset, `antigravity_transcript.rs`, `process_monitor.rs` + tests con fixtures).
- [ ] **2.4 Servidor Daemon + IPC + MCP + Web:** `crates/server` (`ipc.rs` Windows Named Pipe con DACL SDDL y `// SAFETY:`, `web.rs` `axum` en `127.0.0.1` con validación `Host`/`Origin`/nonce/cookie `HttpOnly; SameSite=Strict`/WS, `mcp.rs` vía `rmcp` `transport-io`, `main.rs` `--mode daemon|mcp` y `--open` + tests de seguridad).

### Fase 3 — Frontend Autocontenido (`ui/`) y Plugin Antigravity
- [ ] **3.1 Esqueleto UI:** inicializar `ui/` (Preact + TypeScript + Vite + `vite-plugin-singlefile` + `@modelcontextprotocol/ext-apps`) respetando `ui/.npmrc`, verificar `pnpm audit` y bundle único `< 1 MiB` (objetivo `< 300 KB`).
- [ ] **3.2 Transporte dual y seguridad UI:** `src/transport.ts` (MCP App vs WebSocket standalone + pantalla de desbloqueo), validación estricta `http://`/`https://`, cero `innerHTML` inseguro + tests unitarios.
- [ ] **3.3 Cuadrícula (Canvas) y barra global:** SVG Bézier padre→hijo, pan/zoom/grid/fit, barra lateral, higiene automática 2h, vista lista/árbol compacta para `aux_pane`, barra superior con cuota global y widget `VERIFICADOR: ACTIVO`.
- [ ] **3.4 Pestañas y control HITL:** `Historial`, `Tareas y Alertas`, drawer `Inspeccionar` / `Cómo resolver` y modal de confirmación HITL para `Interrumpir`.
- [ ] **3.5 Empaquetado plugin:** `dist/plugin/` (`plugin.json`, `mcp_config.json`, binario) + `scripts/install-plugin.ps1`.

### Fase 4 — Streaming en Vivo (Godot Runner)
- [ ] **4.1** Actualizar `run-daily-godot-research.ps1` para escritura en streaming línea a línea hacia `.ndjson` manteniendo 100% ASCII puro y auditoría post-ejecución; validar con `Parser::ParseFile`.

### Cierre y Release `v0.1.0`
- [ ] Verificación completa Rust + UI + pruebas manuales (`--open` y MCP App en Antigravity).
- [ ] Code review 5 ejes (`code-review-and-quality`), promoción `develop` → `main` y etiqueta `v0.1.0`.

---

## Catálogo de Skills Organizado (Calidad y Productividad)

### 1. Skills instaladas en `.agents/skills` (globales) usadas en este proyecto

| Skill | Cuándo usarla | Aporte al proyecto |
| :--- | :--- | :--- |
| `spec-driven-development` | Antes de codificar cada rodaja vertical compleja | Redacta contrato/especificación breve para esquemas IPC, MCP, SQLite y UI |
| `code-review-and-quality` | Quality gate obligatorio antes de cada merge a `develop`/`main` | Revisión de 5 ejes (corrección, legibilidad, arquitectura, seguridad, rendimiento) y cambios acotados (~100–300 líneas) |
| `debugging-and-error-recovery` | Ante fallos de compilación, tests, Tokio/Named Pipes o Vite | Diagnóstico sistemático de causa raíz en lugar de parches por prueba y error |
| `git-commit` | Al cerrar cada unidad lógica | Conventional Commits atómicos y staging ordenado |
| `find-skills` | Al detectar un vacío de capacidad puntual | Descubrir skills verificadas en `skills.sh` |

### 2. Skills built-in de Antigravity críticas para este stack

| Skill | Cuándo usarla | Aporte al proyecto |
| :--- | :--- | :--- |
| `mcp-app-development` | Fase 3 (UI embebida en Antigravity) | Construir, tematizar y depurar `ui://control-center/app.html`, `aux_pane`, `global`, `hideFloatingComposer` y CSP |
| `plugin` | Fase 3.5 (empaquetado) | Estructurar y validar `dist/plugin/` (`plugin.json`, `mcp_config.json`) |
| `conversations` | Fase 2.3 (`AntigravityTranscriptAdapter`) | Consultar `ConversationService` local sobre HTTP+JSON para `runState`, títulos y `parentConversationId` |
| `run-workflow` | Auditorías o revisiones grandes | Fan-out paralelo cuando el código crezca |

### 3. Skills externas recomendadas (opcionales — instalar solo con confirmación)

| Origen / Skill | Estado / Confianza | Uso en este proyecto | Comando de instalación |
| :--- | :--- | :--- | :--- |
| `anthropics/skills` — `frontend-design` | Oficial Anthropic (`100K+` installs según `find-skills`) | Dirección visual intencional para Fase 3 (`ui/`) | `npx skills add anthropics/skills --skill frontend-design -g -y` |
| `vercel-labs/agent-skills` — `web-design-guidelines` | Oficial Vercel Labs (`100K+` installs según `find-skills`) | Auditoría de accesibilidad, contraste, espaciado y UX pre-PR en Fase 3 | `npx skills add vercel-labs/agent-skills --skill web-design-guidelines -g -y` |
| Comunitarias Rust (`actionbook/rust-skills` / `leonardomso/rust-skills`) | Opcional — **verificar estrellas y fuente antes de instalar** | Patrones idiomáticos de Rust (hoy `AGENTS.md` + `SECURITY_STANDARDS.md` + `clippy`/`deny.toml` ya cubren las reglas críticas) | Evaluar antes de instalar |

---

## Historial de Conversaciones

### 2026-12-20 — Conversation ID: `451398c6-5cbb-466e-9cfe-aa49c19646b1`
- **Rama / Commits:** `develop` (`65cc511`, `79d9aed`, `142ba28`, `846b3d4`, y el merge de `docs/ai-documentation-standards`).
- **Hecho:**
  - Auditoría inicial del workspace, Git Flow y toolchain.
  - Completada Fase 1: imagen de prototipo movida a `docs/prototipo_img/`, creados `ui/.npmrc`, `deny.toml` y `config/allowlist.example.json` (merge `--no-ff` `79d9aed` en `develop`).
  - Creada `BITACORA.md` y actualizada `AGENTS.md` con trazabilidad por `Conversation ID`, quality gate obligatorio y catálogo organizado de skills (`142ba28`, merge `846b3d4`).
  - Investigación de buenas prácticas de documentación AI-ready (Anthropic Engineering, Martin Fowler / Thoughtworks, estándar abierto `AGENTS.md` / OpenAI & GitHub Docs), creación de `docs/DOC_STANDARDS.md` con mapa SSOT y plantilla ADR, enlace compacto en `AGENTS.md` y auditoría anti-duplicados de `AGENTS.md`, `docs/DOC_STANDARDS.md` y `BITACORA.md`.
- **Verificado:**
  - Ruta destino y ausencia en raíz de la imagen de prototipo.
  - Sintaxis JSON válida en `config/allowlist.example.json`.
  - Árbol Git limpio en `develop`.
  - Detección real de toolchain: `node v24.14.0` y `pnpm 10.33.0` operativos; `rustc`/`cargo`/`rustup`/`cargo-audit`/`cargo-deny`/VS Build Tools pendientes (`cargo_bin_exists: False`).
  - Catálogo de skills contrastado con `.agents/skills` local, built-ins y búsqueda en `skills.sh` / marketplace.
  - Re-lectura íntegra de `AGENTS.md` (40 líneas, ≤ 45), `docs/DOC_STANDARDS.md` y `BITACORA.md`: cero duplicaciones, cero contradicciones y cero carpetas vacías.
- **Pendiente inmediato / Bloqueadores:**
  - **Bloqueador de Fase 2:** instalar toolchain de Rust (Visual Studio 2022 Build Tools + `rustup` + `cargo-audit` + `cargo-deny`).
  - Alternativa inmediata sin esperar Rust: arrancar **Fase 3.1** (esqueleto `ui/` con `pnpm`) o **Fase 4.1** (streaming en `run-daily-godot-research.ps1`), y opcionalmente instalar `frontend-design` / `web-design-guidelines`.
