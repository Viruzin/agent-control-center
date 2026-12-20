# AGENTS.md — Agent Control Center

## 🎯 1. Ámbito y Stack

- **Motor único Rust:** workspace `crates/{core,adapters,server}` (`tokio`, `tokio-util`, `axum`, `tower-http`, `rmcp`, `notify` + `notify-debouncer-mini`, `sysinfo`, `rusqlite` bundled WAL, `subtle`, `zeroize`, `getrandom`, `regex-lite`, `windows-sys`, `tracing`).
- **Binario único (`agent-control-center.exe`):** modos `--mode daemon` (instancia única), `--mode mcp` (proxy `stdio` vía `rmcp`) y `--open` (navegador).
- **Frontend autocontenido (`ui/`):** **Preact** (~11.9 KB min, 0 deps) + TypeScript + Vite + `vite-plugin-singlefile` + `@modelcontextprotocol/ext-apps` (SVG Bézier + HTML; objetivo `< 300 KB`, tope `< 1 MiB`).
- **Gestores obligatorios:** `cargo` con `Cargo.lock` (`--locked`) y `pnpm` exclusivo con `ui/.npmrc` (`ignore-scripts=true`, `save-exact=true`, `engine-strict=true`, `minimum-release-age=1440`).

## ⛔ 2. Prohibiciones Críticas (Líneas Rojas)

- **Prohibido Electron, React Flow, `npm`/`yarn` y shell libre (CWE-78):** ninguna herramienta MCP ni ruta HTTP acepta comandos arbitrarios.
- **Prohibido `unsafe` en lógica de negocio:** aplicar `#![forbid(unsafe_code)]` en `core` y `adapters`; aislar el único `unsafe` en FFI Win32 de Named Pipe/DACL con comentario `// SAFETY:`.
- **Prohibido panics en producción:** `[workspace.lints.clippy]` con `deny` en `unwrap_used`, `expect_used`, `panic`, `todo`, `dbg_macro` y `await_holding_lock`; `panic = "abort"` y `overflow-checks = true` en `release`.
- **Prohibido `println!`/`print!` en `--mode mcp`:** corrompe el framing JSON-RPC 2.0 sobre `stdio`; dirigir `tracing` exclusivamente a `stderr` o archivo.
- **Prohibido canales Tokio sin cota (`unbounded_channel`)** y llamadas síncronas/bloqueantes (`rusqlite`, FS pesado) directamente en tareas `async`.
- **Prohibido capturar o inyectar credenciales en UI/MCP** y prohibido modificar `allowlist.json` o reglas del Verificador desde herramientas MCP/HTTP.
- **Prohibido `innerHTML` con salidas de agentes** y commits directos a `main`.

## 🛡️ 3. Reglas Específicas del Dominio

- **Daemon único + IPC seguro:** bind estricto `127.0.0.1` (nunca `0.0.0.0`); IPC `--mode mcp` ↔ daemon por Windows Named Pipe con DACL SDDL restringida solo al usuario actual.
- **Web/WS endurecido (`axum`):** validar `Host` (DNS Rebinding) y `Origin` (CSWSH) devolviendo `403`; aplicar límites de body y timeouts por petición.
- **Autenticación en memoria:** generar tokens/nonces con CSPRNG (`getrandom`), compararlos en tiempo constante (`subtle`) y limpiarlos al salir de ámbito (`zeroize`); `--open` intercambia nonce único (30s) → cookie `HttpOnly; SameSite=Strict` + `303 /`.
- **Concurrencia, MCP y cierre limpio:** implementar `--mode mcp` con SDK oficial `rmcp` (`transport-io`); serializar SQLite (`rusqlite` WAL + `busy_timeout`) en worker `spawn_blocking` tras canal acotado; cierre ordenado con `CancellationToken` + `ctrl_c`.
- **OWASP MCP / ASI:** aplicar _Secret Scrubber_ determinista (MCP01, `regex-lite`) antes de SQLite/UI/MCP; separar metadatos confiables de texto externo acotado para el Overseer (ASI01).
- **Control con guardrails:** `launch_allowed_task` solo por ID de `allowlist.json`; `stop_agent` exige anti-TOCTOU `(PID + start_time + ruta canónica)`, _rate-limit/circuit breaker_, confirmación modal HITL y auditoría _append-only_.
- **FS, URLs y datos reales:** vigilar logs con `notify` + `notify-debouncer-mini` más rescan periódico de respaldo por offset (contra `ERROR_NOTIFY_ENUM_DIR`); límite duro de bytes por línea al leer `.ndjson`/`.jsonl`; rechazar symlinks/junctions fuera de directorios permitidos (CWE-59); aceptar solo `http://` y `https://`; métricas 100% reales (`update_steps` o fallback acciones/tiempo; cuota global solo arriba).

## 🏗️ 4. Desarrollo y Verificación

- **Metodología:** Skeleton-First por rodajas verticales sin ghost scaffolding; prohibido modificar `SECURITY_STANDARDS.md` sin confirmación explícita.
- **Git Flow simplificado:** `main` (producción/releases estables) y `develop` (desarrollo activo). Toda rama de trabajo sale de `develop` (`feat/<slug>`, `fix/<slug>`, `chore/<slug>`, `docs/<slug>`, `refactor/<slug>`) y vuelve a `develop`.
- **Releases y hotfixes:** promocionar `develop` → `main` solo con verificación verde; `hotfix/<slug>` sale de `main` y se fusiona tanto a `main` como a `develop`.
- **Versionado SemVer y commits:** mantener versión sincronizada `MAJOR.MINOR.PATCH` entre `Cargo.toml` y `ui/package.json`; etiquetar cada release en `main` con `git tag -a vX.Y.Z -m "..."`; usar Conventional Commits (`feat:`, `fix:`, `security:`, `chore:`, `docs:`).
- **Verificación Rust:** `cargo fmt --check` → `cargo clippy --workspace --all-targets --locked -- -D warnings` → `cargo test --workspace --locked` → `cargo audit` → `cargo deny check`.
- **Verificación UI:** `pnpm install --frozen-lockfile` → `pnpm audit` → `pnpm build` (bundle único `< 1 MiB`, cero `innerHTML` inseguro).
- **Bitácora obligatoria (`BITACORA.md`):** al cerrar cada sesión o hito, registrar fecha, `Conversation ID`, rama/commits, tareas hechas, verificaciones y pendientes.
- **Quality gate:** cambios atómicos (~100–300 líneas por rodaja) con revisión multi-eje (`code-review-and-quality`) antes de fusionar a `develop` o `main`.
- **Documentación AI-ready (`docs/DOC_STANDARDS.md`):** aplicar _progressive disclosure_ y SSOT (cero duplicación entre archivos, sin árboles manuales que caduquen), registrar decisiones no obvias en ADRs inmutables solo cuando apliquen y actualizar docs en la misma rama que el código.

## 🧰 5. Skills Disponibles en este Proyecto

- **Globales (`.agents/skills`):** `spec-driven-development` (contratos pre-código), `code-review-and-quality` (gate pre-merge), `debugging-and-error-recovery` (causa raíz), `git-commit` (commits convencionales), `find-skills` (nuevas capacidades).
- **Built-in Antigravity:** `mcp-app-development` (MCP App `ui://`, `aux_pane`, CSP), `plugin` (empaquetado `dist/plugin/`), `conversations` (`ConversationService` local). Ver detalle y catálogo opcional en `BITACORA.md`.
- **Bitácora obligatoria (`BITACORA.md`):** al cerrar cada sesión o hito, registrar fecha, `Conversation ID`, rama/commits, tareas hechas, verificaciones y pendientes.
- **Quality gate:** cambios atómicos (~100–300 líneas por rodaja) con revisión multi-eje (`code-review-and-quality`) antes de fusionar a `develop` o `main`.

## 🧰 5. Skills Disponibles en este Proyecto

- **Globales (`.agents/skills`):** `spec-driven-development` (contratos pre-código), `code-review-and-quality` (gate pre-merge), `debugging-and-error-recovery` (causa raíz), `git-commit` (commits convencionales), `find-skills` (nuevas capacidades).
- **Built-in Antigravity:** `mcp-app-development` (MCP App `ui://`, `aux_pane`, CSP), `plugin` (empaquetado `dist/plugin/`), `conversations` (`ConversationService` local). Ver detalle y catálogo opcional en `BITACORA.md`.
