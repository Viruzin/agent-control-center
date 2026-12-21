# Plan de Implementación — Agent Control Center

## Goal Description

Construir **Agent Control Center** (`C:\Users\pc-gamer\Documents\Proyectos_personales\agent-control-center`): un panel de control visual, rápido y seguro (**cero Electron**) para observar y gestionar agentes y subagentes en tiempo real, diseñado bajo una arquitectura **daemon-first de proceso único en Rust**:

1. **Daemon único en Rust** (`agent-control-center.exe --mode daemon`, `tokio` + `tokio-util` + `axum` + `tower-http` + `notify` + `notify-debouncer-mini` + `sysinfo` + `rusqlite` bundled WAL + `windows-sys` + `subtle` + `zeroize` + `getrandom` + `regex-lite` + `tracing`, con lock/mutex de instancia única) que concentra en un solo proceso:
   - Adaptadores normalizados de fuentes en vivo.
   - **Secret Scrubber (MCP01)** determinista antes de persistir o emitir cualquier dato.
   - Event Bus concurrente (`tokio::sync::broadcast`) + **SQLite local** (`rusqlite` bundled, modo WAL, ACL restringida al usuario actual) para **Historial**, auditoría _append-only_, alertas y layout fijado del canvas.
   - **Motor Verificador determinista (0 tokens, 24/7)** + **Policy Engine** (allowlist inmutable, anti-TOCTOU, _rate-limit / circuit breaker_, defensa ASI01).
   - **IPC local por Windows Named Pipe** (`\\.\pipe\agent-control-center-<user-sid>`) con DACL restringida exclusivamente al usuario actual.
   - **Servidor local HTTP + WebSocket (`127.0.0.1`)** con validación estricta de `Host` / `Origin`, comparación de tokens en tiempo constante y autenticación por cookie `HttpOnly; SameSite=Strict`.
2. **Proxy MCP fino (`--mode mcp`, `stdio` vía SDK oficial `rmcp`)** en el mismo binario:
   - Usa `rmcp` (`server`, `macros`, `transport-io`, `schemars`) en lugar de JSON-RPC 2.0 manual para garantizar handshake, capacidades y conformidad con el protocolo MCP.
   - Se conecta al daemon único vía Named Pipe (y lo **auto-arranca** si no está activo).
   - Expone herramientas acotadas y el recurso `ui://control-center/app.html` como **MCP App** en Antigravity (`aux_pane` + `global`).
   - Garantiza estado vivo, layout del canvas, alertas e `Historial` **100% compartidos** entre Antigravity, navegador standalone y Overseer (evitando pérdida de estado por descarte de `localStorage` en iframes MCP).
3. **Acceso standalone seguro (`--open`)**:
   - Abre el dashboard en el navegador intercambiando un **nonce de un solo uso y corta vida** (30s) en `/auth` por una cookie `HttpOnly; SameSite=Strict` y redirige `303` a `/`. El token de sesión nunca se expone en query strings persistentes ni en el historial del navegador.
   - Si se accede directamente a `/` sin cookie válida, muestra una pantalla local de desbloqueo.
4. **Modelo normalizado por adaptadores (`trait AgentSourceAdapter`)**:
   - **V1:**
     - `HeadlessNdjsonAdapter` (lee `*.ndjson` en streaming incremental de `agy.exe`, `running.lock`, `BITACORA.md` y cuota vía `agy usage --json`).
     - `AntigravityTranscriptAdapter` (solo lectura incremental de `<appDataDir>\brain\<uuid>\.system_generated\logs\transcript.jsonl` + jerarquía de subagentes, con enriquecimiento opcional vía `ConversationService` local para `runState`, títulos y `parentConversationId` cuando Antigravity esté abierto).
     - `ProcessMonitorAdapter` (sondeo ligero vía `sysinfo` cada 2s de procesos `agy.exe` y subprocesos asociados: PID, `start_time`, ruta canónica, CPU, RAM y tiempo activo).
   - **Extensible:** diseñado para enchufar adaptadores de **OpenCode** o **Claude Code** en el futuro sin modificar la UI ni el contrato MCP.
5. **Frontend ligero autocontenido** (**Preact** ~11.9 KB min / 0 dependencias + TypeScript + Vite + `vite-plugin-singlefile` + `@modelcontextprotocol/ext-apps`, **sin React Flow**):
   - Motor propio de lienzo con **SVG para curvas Bézier padre → hijo + tarjetas HTML** renderizadas por Preact (escapado por defecto, cero `innerHTML`), objetivo `< 300 KB` (tope duro `< 1 MiB`), compatible con la CSP estricta de Antigravity.
   - Estética oscura táctica inspirada en el prototipo visual (**Agent Control Center**), con soporte opcional al tema del host de Antigravity y **cambio automático a vista lista/árbol compacta** en anchos estrechos (`aux_pane` con `hideFloatingComposer: true`).

```mermaid
flowchart LR
    subgraph Sources["Fuentes (Adaptadores Rust)"]
        A1["HeadlessNdjsonAdapter\n(*.ndjson + running.lock + usage)"]
        A2["AntigravityTranscriptAdapter\n(brain/<uuid>/.system_generated/logs/transcript.jsonl\n+ ConversationService opcional)"]
        A3["ProcessMonitorAdapter\n(PID / start_time / exe / CPU / RAM)"]
        A4["Futuro: OpenCode / Claude Code"]
    end

    subgraph Daemon["Daemon Único Rust (agent-control-center.exe --mode daemon)"]
        SCRUB["Secret Scrubber\n(MCP01 determinista)"]
        EB["Event Bus + SQLite WAL\n(Estado, Historial, Layout, Auditoría)"]
        VER["Verificador Determinista (0 tokens)\n+ Policy Engine (Allowlist / Anti-TOCTOU)"]
        PIPE["IPC Named Pipe\n(DACL solo usuario actual)"]
        WEB["HTTP + WS 127.0.0.1\n(Host/Origin + Cookie HttpOnly)"]
    end

    subgraph Surfaces["Superficies (Cero Electron)"]
        MCP["Proxy MCP fino (--mode mcp, stdio)"]
        UI1["Antigravity MCP App\n(global + aux_pane compacto)"]
        UI2["Dashboard Web Local\n(--open, nonce → cookie)"]
        OV["Pool Verificadores IA\n(opt-in dashboard / Overseer bajo demanda)"]
    end

    A1 & A2 & A3 -.-> SCRUB
    A4 -.-> SCRUB
    SCRUB --> EB
    EB <--> VER
    EB --> PIPE & WEB
    VER --> PIPE & WEB
    PIPE --> MCP
    MCP --> UI1 & OV
    WEB --> UI2
```

---

## Alcance Funcional V1, Datos Reales y Diseño Visual

### Nivel de control V1 (observabilidad rica + control seguro realizable hoy)

- **Inspección y telemetría:** árbol dinámico padre → subagentes, tarea actual, archivo en edición/lectura, web visitada, bloqueos (`Trancado Auth`, `Pregunta Abierta`, `Error`), pasos, tokens y métricas del proceso.
- **Control seguro acotado:**
  - `stop_agent(agent_id, reason)`: únicamente sobre procesos monitoreados verificando anti-TOCTOU `(PID + start_time exacto + ruta canónica del ejecutable)`, con modal de confirmación humana (HITL) en UI y registro _append-only_.
  - `launch_allowed_task(task_id)`: únicamente por ID declarado en `config/allowlist.json` (inmutable para agentes/MCP, cero shell libre CWE-78).
  - **Bloqueos (`Trancado Auth`, `Pregunta Abierta`, `Error`):** botón seguro **`Cómo resolver`** / atajo para abrir en Antigravity o resolver manualmente **fuera** del dashboard. **Prohibido** capturar, almacenar o inyectar API keys, contraseñas o tokens en la UI o por MCP.

### Métricas 100% reales (sin estimaciones inventadas)

- **Por tarjeta de agente/subagente:**
  - Cabecera: nombre, rol, estado + temporizador en vivo.
  - Cuerpo: `Tarea`, `Archivo` actual, `Web` (enlace solo si cumple esquema `http://` o `https://`), motivo de bloqueo o pregunta abierta si aplica.
  - **Anillo de progreso real:** muestra pasos `X / Y` exclusivamente cuando el agente reporta checklist con `update_steps`. Si no existe checklist, fallback limpio a `N acciones / tiempo activo`.
  - **Consumo propio:** tokens consumidos por ese agente/subagente (cuando el log los reporta).
  - **Botones por tarjeta:** `Inspeccionar` (abre drawer lateral con pasos, herramienta actual, últimos eventos saneados, archivos tocados y duración; cambia a **`Cómo resolver`** cuando el agente está bloqueado), `Interrumpir` (modal HITL) y `Fijar en lienzo`.
- **Barra superior global:**
  - Contadores de estado: `Agentes Totales`, `Activos / Codificando`, `Inactivos`, `Trancados Auth`, `Preguntas Abiertas`.
  - **Cuota global de la cuenta** (`gemini-5h` / `gemini-weekly` vía `agy usage --json`) y tokens agregados (separada del progreso individual de cada tarjeta).
  - **Widget superior derecho (`VERIFICADOR: ACTIVO`):** alimentado 24/7 por el motor verificador determinista local (0 tokens), mostrando la regla/agente en validación actual y estado de protecciones; el servidor MCP queda listo para invocar un agente **Overseer IA bajo demanda** ante alertas críticas o desde chat. En **Fase 5 (`v0.2.0`)**, este widget incorporará el botón **`Activar verificador`** (opt-in, apagado por defecto) y selector de instancias activas (`1..N` verificadores simultáneos) con degradación automática al verificador determinista local (Capa A, 0 tokens) si la cuota global baja del umbral de reserva.

### Pestañas y UX del Frontend (`ui/`)

1. **`Cuadrícula (Canvas)`:**
   - Pan, zoom, grilla punteada, _fit to view_ y curvas Bézier SVG padre → hijo con pulso de estado.
   - Panel lateral de control: buscador, toggle ojo (mostrar/ocultar), mira (centrar), `+ Añadir a cuadrícula`, `Ocultar Todos`, `Centrar Vista`.
   - **Higiene por defecto:** auto-mostrar únicamente agentes activos, con alerta/pregunta pendiente, fijados manualmente (`Fijar en lienzo`) o terminados en las últimas 2 horas. El resto pasa automáticamente a `Historial` y puede traerse de vuelta al canvas.
2. **`Historial`:**
   - Sesiones pasadas y alertas cerradas persistidas en SQLite, con filtros básicos y botón para añadir/fijar en el canvas.
3. **`Tareas y Alertas`:**
   - Lanzador de tareas autorizadas de `allowlist.json` en 1 clic, bandeja de alertas activas (`ack_alert`) y log de auditoría _append-only_ (actor, timestamp, acción, objetivo, motivo y resultado).
4. **Adaptación responsiva (`aux_pane`):**
   - En anchos estrechos (panel lateral de Antigravity), conmuta automáticamente a una **vista lista/árbol compacta** manteniendo legibilidad y acciones esenciales (`hideFloatingComposer: true`).

---

## User Review Required

> [!IMPORTANT]
> **1. Prerrequisitos de toolchain verificados en este equipo:**
>
> - **Ya instalados:** `Node v24.14.0` y `pnpm 10.33.0`.
> - **Pendientes de instalar antes de Fase 2:** `rustc` / `cargo` (`rustup`) y **Visual Studio C++ Build Tools** (o toolchain GNU para Windows), además de `cargo-audit` y `cargo-deny` para cumplir `SECURITY_STANDARDS.md`.

> [!IMPORTANT]
> **2. Instalación del plugin de Antigravity:**
> Los plugins de Antigravity se descubren desde `C:\Users\pc-gamer\.gemini\config\plugins\agent-control-center\`. Como `~/.gemini/config/` está protegido contra escritura directa del agente, el build generará el paquete listo en `dist/plugin/` y proveerá `scripts/install-plugin.ps1` para copiarlo con un solo comando (o con aprobación explícita).

> [!CAUTION]
> **3. Endurecimiento de seguridad (`SECURITY_STANDARDS.md` §1–§4 — OWASP MCP / ASI):**
>
> - **Cero shell libre (CWE-78):** ninguna herramienta MCP ni endpoint HTTP acepta comandos arbitrarios; `launch_allowed_task` solo ejecuta IDs de `config/allowlist.json` (inmutable para agentes).
> - **Daemons locales (`127.0.0.1` + IPC seguro):** bind estricto en loopback; validación obligatoria de `Host` (anti-DNS Rebinding) y `Origin` (anti-CSWSH) devolviendo `403`; comparación de tokens en tiempo constante (`subtle`); `--open` usa nonce de un solo uso → cookie `HttpOnly; SameSite=Strict`; IPC MCP ↔ Daemon vía Named Pipe con DACL del usuario actual.
> - **Defensa OWASP MCP / ASI:** _Secret Scrubbing_ determinista (MCP01) antes de persistir en SQLite o enviar a UI/Overseer; payloads estructurados y acotados separando metadatos confiables de texto externo no confiable de agentes (anti-prompt injection ASI01); _rate-limit / circuit breaker_ en herramientas de control; auditoría _append-only_ y HITL en acciones con efecto.
> - **Procesos, sistema de archivos y UI:** verificación anti-TOCTOU `(PID + start_time exacto + ruta canónica del ejecutable)` antes de `stop_agent`; límite duro de bytes por línea al leer logs (anti _log bombs_/OOM); canonicalización y rechazo de symlinks/junctions fuera de directorios autorizados (CWE-59); prohibición de `innerHTML` con salidas de agentes y validación estricta de URLs (`http://` / `https://` únicamente).
> - **Credenciales fuera del dashboard:** prohibido ingresar, guardar o mostrar API keys o tokens de sesión dentro de la UI o herramientas MCP.

---

## Proposed Changes

### Fase 1 — Endurecimiento Inicial y Cimientos (Skeleton-First)

Siguiendo `SECURITY_STANDARDS.md` (sin modificar el archivo maestro):

#### [NEW] `AGENTS.md`

- Reglas locales en 30–45 líneas con los 4 bloques obligatorios (`Ámbito y Stack`, `Prohibiciones Críticas`, `Reglas Específicas del Dominio`, `Desarrollo y Verificación`).

#### [NEW] `.gitignore`

- Creado y endurecido: bloquea `target/`, `node_modules/`, `dist/`, `.vite/`, `.pnpm-store/`, `coverage/`, `*.tsbuildinfo`, `**/*.rs.bk`, `*.pdb`, `*.profraw`, `*.profdata`, `.env*` (salvo `.env.example`), `*.pem`, `*.key`, `*.pfx`, `*.p12`, `id_rsa*`, `id_ed25519*`, `credentials.json`, `runtime-token`, `daemon.lock`, `running.lock`, `logs/`, `*.log`, `pnpm-debug.log*`, `*.ndjson`, `*.jsonl` (con excepciones explícitas `!**/fixtures/**/*.ndjson` y `!**/fixtures/**/*.jsonl` para tests), `*.db*`, `*.sqlite*`, `config/allowlist.json`, `config/*.local.json`, archivos de SO e IDEs (conservando `!.vscode/extensions.json`).

#### [NEW] `ui/.npmrc`

- `ignore-scripts=true`
- `save-exact=true`
- `engine-strict=true`
- `minimum-release-age=1440`

#### [NEW] `deny.toml`

- Configuración para `cargo deny check` (advisories, licencias, bans y orígenes permitidos).

#### [NEW] `config/allowlist.example.json`

- Plantilla de tareas autorizadas y directorios vigilados (incluye `daily-godot-research`). La copia operativa `config/allowlist.json` permanece ignorada por Git y es de solo lectura para los agentes/MCP.

---

### Fase 2 — Daemon Único y Proxy MCP en Rust (Workspace Cargo)

#### [NEW] `Cargo.toml`

- Workspace con tres crates: `crates/core`, `crates/adapters`, `crates/server`. Lockfile `Cargo.lock` fijado (`--locked`).

#### [NEW] `crates/core`

- `model.rs`: esquema normalizado (`AgentNode`, `AgentRole`, `AgentStatus`, `StepItem`, `ToolActivity`, `TokenUsage`, `QuotaBucket`, `Alert`, `CanvasNodeState`, `AuditEntry`, `NormalizedEvent`, `ProviderKind`).
- `scrub.rs`: **Secret Scrubber determinista (MCP01)** basado en `regex-lite` (patrones ASCII rápidos y bajo footprint) que redacta API keys, tokens `Bearer`, JWT, bloques PEM y valores `*_SECRET` / `*_KEY` antes de guardar en SQLite o emitir por MCP/WS.
- `store.rs`: estado concurrente en memoria (`Arc<RwLock<Registry>>`) con ring buffer acotado por agente + persistencia **SQLite local (`rusqlite` bundled, modo WAL, ACL solo usuario actual)** para sesiones históricas, alertas, estado del canvas (`pinned`, `hidden`, `(x, y)`) y log de auditoría _append-only_.
- `verifier.rs`: **motor verificador determinista local (0 tokens, 24/7)** que evalúa reglas objetivas (timeout excedido, bucles de error, bloqueos auth `401`/`403`, escrituras fuera de carpeta permitida, archivos no-`.md`, procesos huérfanos) y publica estado continuo al widget superior derecho.
- `policy.rs`: validación de `allowlist.json` inmutable, verificación anti-TOCTOU `(PID + start_time exacto + ruta canónica del ejecutable)` para `stop_agent`, _rate-limit / circuit breaker_ en herramientas de control, auditoría _append-only_ y construcción de payloads estructurados/acotados para el Overseer (separando metadatos confiables de texto externo no confiable — defensa ASI01).

#### [NEW] `crates/adapters`

- `lib.rs`: `#[async_trait] pub trait AgentSourceAdapter` + utilidades seguras de FS (canonicalización, rechazo de symlinks/junctions que escapen de carpetas permitidas — CWE-59, y **límite duro de bytes por línea**, p. ej. `256 KiB`–`512 KiB`, contra _log bombs_/OOM).
- `headless_ndjson.rs`: vigila carpetas configuradas con `notify` + `notify-debouncer-mini` como disparador rápido **y rescan periódico de respaldo por offset** cada 2–3s (mitiga pérdida de eventos por `ERROR_NOTIFY_ENUM_DIR` y guardados atómicos en Windows), parseando `*.ndjson` (`event: "init"`, `event: "step_update"`, `update_steps`, `invoke_subagent`, `usage`), `running.lock`, `BITACORA.md` y cuota global (`agy usage --json`).
- `antigravity_transcript.rs`: lectura incremental (con rescan periódico de respaldo por offset) de `<appDataDir>\brain\<uuid>\.system_generated\logs\transcript.jsonl` + enriquecimiento opcional vía `ConversationService` local (`runState`, títulos y `parentConversationId`) cuando Antigravity esté en ejecución.
- `process_monitor.rs`: sondeo ligero con `sysinfo` cada 2s filtrando procesos de agentes (`agy.exe` y subprocesos asociados) capturando `PID`, `start_time`, ruta canónica, CPU, RAM y tiempo activo.

#### [NEW] `crates/server`

- `main.rs`: binario único `agent-control-center.exe` con parseo CLI ligero (`std::env::args` o `lexopt`, evitando arrastrar `clap`) y `tracing` dirigido exclusivamente a `stderr`/archivo (nunca `stdout`), con tres modos/flags:
  - `--mode daemon --port 4780`: instancia única (lock/mutex) que levanta adaptadores, SQLite, Verificador, Named Pipe IPC y servidor HTTP+WS en `127.0.0.1`.
  - `--mode mcp`: proxy fino MCP por `stdio` usando **`rmcp`** (`transport-io`) que se conecta al daemon vía Named Pipe (auto-arrancándolo si está apagado).
  - `--open`: solicita un nonce efímero de un solo uso (30s) al daemon vía Named Pipe y abre `http://127.0.0.1:4780/auth?nonce=...` en el navegador.
- `ipc.rs`: servidor/cliente **Windows Named Pipe** (`\\.\pipe\agent-control-center-<user-sid>`) con DACL SDDL restringida exclusivamente al usuario actual vía `windows-sys` (único módulo con `unsafe` aislado y comentado con `// SAFETY:`).
- `mcp.rs`: herramientas MCP acotadas implementadas con el SDK oficial **`rmcp`** (`server`, `macros`, `transport-io`, `schemars`):
  - **Lectura (UI + Overseer bajo demanda):** `open_control_center` (`resourceUri: ui://control-center/app.html`, `entrypoints: aux_pane (hideFloatingComposer: true) + global`), `list_agents`, `get_agent_detail`, `get_timeline`, `get_alerts`, `get_history`.
  - **Control acotado (UI + Overseer con auditoría y _rate-limit_):** `launch_allowed_task(task_id)`, `stop_agent(agent_id, reason)`, `ack_alert(alert_id)`.
  - **App-only (`visibility: ["app"]`):** `app_poll_state(since_seq)`, `app_update_canvas_layout(...)` (persistido en SQLite), `app_get_audit_log(...)`.
- `web.rs`: servidor `axum` + `tower-http` (`RequestBodyLimitLayer`, `TimeoutLayer`) estrictamente en `127.0.0.1`:
  - Middleware de validación estricta de `Host` (anti-DNS Rebinding) y `Origin` (anti-CSWSH), rechazando orígenes no autorizados con `403`.
  - Generación de tokens/nonces con CSPRNG (`getrandom`), comparación en **tiempo constante** (`subtle`) y borrado en memoria (`zeroize`).
  - Endpoint `/auth` de un solo uso → establece cookie `HttpOnly; SameSite=Strict` y redirige `303` a `/`.
  - WebSocket `/ws` autenticado con cookie + validación de `Origin` para push instantáneo.

---

### Fase 3 — Frontend Visual Autocontenido (Single-File HTML, Cero Electron)

#### [NEW] `ui/`

- Stack: **Preact** (~11.9 KB min, 0 dependencias) + Vite + TypeScript + `vite-plugin-singlefile` + `@modelcontextprotocol/ext-apps` (gestionado exclusivamente con `pnpm` bajo `ui/.npmrc`). Sin React Flow ni librerías pesadas de grafos.
- **Seguridad frontend:** prohibido usar `innerHTML` con datos o salidas no confiables de agentes (construcción vía `textContent` / APIs DOM seguras); validación estricta permitiendo solo URLs `http://` y `https://` en enlaces externos.
- **Transporte dual (`src/transport.ts`):**
  - En iframe MCP App de Antigravity: `App` de `@modelcontextprotocol/ext-apps` (`app.connect()`, `app.callServerTool('app_poll_state', ...)`, soporte opcional a `applyHostStyleVariables`).
  - En navegador standalone: WebSocket directo a `ws://127.0.0.1:4780/ws` usando cookie `HttpOnly; SameSite=Strict` (y pantalla de desbloqueo si falta sesión).
- **Componentes propios:**
  - Barra superior con contadores globales, cuota `gemini-5h` / `gemini-weekly`, tokens agregados y widget `VERIFICADOR: ACTIVO`.
  - Motor de `Cuadrícula (Canvas)` con SVG Bézier, pan/zoom/grid/fit, barra lateral de control, higiene automática de 2h y persistencia de layout en backend (SQLite).
  - Modo compacto automático (lista/árbol) para `aux_pane`.
  - Pestañas `Historial` y `Tareas y Alertas`, drawer `Inspeccionar` / `Cómo resolver` y modal de confirmación HITL para `Interrumpir`.

#### [NEW] `scripts/install-plugin.ps1`

- Copia `dist/plugin/` (`plugin.json`, `mcp_config.json` apuntando a `--mode mcp` y el binario `agent-control-center.exe`) hacia `C:\Users\pc-gamer\.gemini\config\plugins\agent-control-center\`.

---

### Fase 4 — Streaming en Vivo para el Ejecutor de Godot

#### [MODIFY] `C:\Users\pc-gamer\Documents\Proyectos_personales\juegoDeMierda\tools\daily-godot-research\run-daily-godot-research.ps1`

- Reemplazar la captura en memoria (`$output = & $AgyExe ...`) por escritura **en streaming línea a línea** hacia `$EventsLogFile` (manteniendo el script 100% ASCII puro y la auditoría post-ejecución de archivos no-`.md`) para que **Agent Control Center** muestre cada paso de Scout, Verificador y Redactor en tiempo real.

---

### Fase 5 — Pool de Verificadores IA Simultáneos (Post-V1 / `v0.2.0`)

Arquitectura de **dos capas complementarias**: la **Capa A** (V1, siempre activa, 0 tokens en `crates/core/src/verifier.rs`) y la **Capa B** (opt-in desde el dashboard, para supervisar múltiples agentes en paralelo sin frenar el flujo normal ni disparar falsos positivos).

#### Preparación mínima en V1

- Incluir la variante `AgentRole::Verifier` en `crates/core/src/model.rs` desde Fase 2.1 para evitar reescrituras al activar el pool en Fase 5.

#### `crates/core` — Orquestación y defensas anti-falsos positivos (`verifier_pool.rs`)

- **Cola acotada priorizada** (`tokio::sync::mpsc`, sin `unbounded_channel`): prioridad `Critical > Checkpoint > Periodic`. En saturación, descarta/coalesce primero jobs `Periodic` para no bloquear adaptadores ni retrasar `Critical`; cierre ordenado vía `CancellationToken`.
- **Disparo por _Checkpoints Estables_ (nunca mid-edit):** encola un `VerificationJob` únicamente tras ventana de calma (_debounce_ configurable, p. ej. `10–20 s` sin nuevas mutaciones en ese agente), al completarse un paso en `update_steps`, ante fallos repetidos de build/test, al cerrar una rodaja/turno o ante alerta crítica de Capa A.
- **Descarte por obsolescencia (_Stale-Job Superseding_):** al terminar una auditoría, compara hash/mtime/versión del checkpoint; si el agente ya volvió a editar esos mismos archivos mientras se auditaba, el resultado se marca `superseded` y no interrumpe con hallazgos ya corregidos.
- **Severidad graduada (no-bloqueante por defecto):**
  - _Nivel 1 (`Advisory`)_: notas asíncronas en la tarjeta/drawer del agente sin detenerlo.
  - _Nivel 2 (`Soft Nudge`)_: desvío/bug confirmado tras debounce con evidencia real (`archivo:línea` + criterio de `references/criteria.md` / `AGENTS.md`); genera `PROMPT_DE_CORRECCION` en el siguiente punto seguro con **máx. 2 ciclos de corrección por checkpoint** (la 3.ª revisión registra `PENDING_ISSUES` en el dashboard sin reiniciar el ciclo).
  - _Nivel 3 (`Critical / Red Line`)_: violación crítica de seguridad (secreto real, CWE-78, escritura fuera de raíz permitida); alerta prioritaria que requiere confirmación humana **HITL** (`Interrumpir` + anti-TOCTOU `(PID + start_time + ruta canónica)`), nunca terminación automática ciega por inferencia LLM.
- **Deduplicación y cooldown** por `(agent_id, rule_id, file_path)` para evitar alertas repetidas en una misma rodaja.
- **Escalado multi-verificador con afinidad fija (_Per-Agent Sticky Affinity_):** cada `agent_id` se asigna a un único `verifier_id` para preservar contexto y evitar auditorías duplicadas o contradictorias. Al escalar `1 → N`, solo se reasignan agentes sin job en vuelo.
- **Presupuesto de cuota compartido:** contabiliza tokens del pool por separado y pausa automáticamente el pool si la cuota global (`gemini-5h`) cae bajo el umbral de reserva configurable (ej. `< 15%`), degradando limpiamente a Capa A (0 tokens).

#### `crates/server` — Control seguro y gobierno del pool

- **Separación estricta de visibilidad (PoLP / ASI01):**
  - Lectura (UI + Overseer vía MCP): `get_verifier_pool_status`.
  - **Solo control humano (`visibility: ["app"]` / HTTP autenticado):** `app_toggle_verifier_pool` y `app_scale_verifier_pool(desired_count)`, accesibles únicamente desde la UI humana (cookie `HttpOnly; SameSite=Strict` + validación `Host`/`Origin` devolviendo `403`). **Prohibido** exponer activación, pausa o escalado del pool a agentes/modelos vía MCP (evita que un agente apague su propia supervisión o agote cuota escalando).
- Arranque/escalado limitado estrictamente a perfiles preautorizados y tope duro `max_verifiers` declarados en `config/allowlist.json` (inmutable para agentes/MCP, cero shell libre CWE-78; actualizar plantilla `config/allowlist.example.json` al iniciar Fase 5).
- Payloads enviados al verificador saneados (_Secret Scrubber_ MCP01) y acotados separando metadatos confiables de texto externo (ASI01), con _rate-limit_ y auditoría _append-only_.

#### `ui/` — Control opt-in y visualización en canvas

- En el widget superior derecho `VERIFICADOR`: botón **`Activar verificador`** / **`Pausar verificador`** (apagado por defecto), selector de escala (`1..N`), toggle opcional de auto-escalado acotado (`1 verificador cada K agentes activos`) y consumo propio de cuota del pool.
- Cada instancia activa aparece en el canvas con rol `Verifier`, enlace SVG punteado hacia sus agentes asignados, estado en vivo (`Observando`, `Auditando <agente>`, `En pausa por cuota`) y cola pendiente.
- Bandeja y tarjetas reflejan la severidad graduada (`Advisory`, `Soft Nudge` con contador `N/2` o `PENDING_ISSUES`, y `Critical` con modal HITL).

---

## Verification Plan

### Automated Tests

1. **Rust (`cargo test --workspace --locked`):**
   - Parser de `HeadlessNdjsonAdapter` con fixture real recortado de `.ndjson` de `agy.exe` (pasos `update_steps`, subagentes, tokens y cuota).
   - Parser de `AntigravityTranscriptAdapter` sobre ruta `<uuid>/.system_generated/logs/transcript.jsonl`.
   - `Secret Scrubber` (MCP01): redacción determinista de API keys, Bearer tokens, JWT, bloques PEM y `*_SECRET` antes de SQLite/WS/MCP.
   - `PolicyEngine` + `Verifier`: rechazo de tareas fuera de `allowlist.json`, verificación anti-TOCTOU `(PID + start_time + ruta canónica)`, _rate-limit / circuit breaker_, auditoría _append-only_ y detección de archivos no-`.md` / bloqueos auth.
   - Límites de seguridad en adaptadores: corte/rechazo de líneas que superen el límite duro de bytes (anti _log bombs_) y rechazo de symlinks/junctions que escapen del directorio autorizado (CWE-59).
   - Seguridad HTTP/WS: rechazo `403` ante `Host` inválido (DNS Rebinding) y `Origin` no autorizado (CSWSH); nonce de un solo uso → cookie `HttpOnly; SameSite=Strict` (y rechazo de reutilización o expiración).
   - Protocolo MCP por Named Pipe: `initialize`, `tools/list`, `resources/read` devolviendo `text/html;profile=mcp-app` y visibilidad `["app"]` aislada del modelo.
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo audit`
   - `cargo deny check`
2. **Frontend (`ui/`):**
   - `pnpm install --frozen-lockfile` (con `ignore-scripts=true` y `minimum-release-age=1440`)
   - `pnpm audit`
   - `pnpm build` — verificar bundle único `< 1 MiB` (objetivo `< 300 KB`) sin referencias externas.
   - Verificación estática/tests unitarios: ausencia de `innerHTML` con entradas no confiables de agentes y rechazo de URLs con esquemas distintos de `http://` o `https://` (`javascript:`, `data:`, `file:`).
3. **Fase 5 — Pool de Verificadores IA Simultáneos (`v0.2.0`):**
   - Checkpoints estables con debounce (sin disparos mid-edit) y descarte `superseded` por hash/mtime ante ediciones concurrentes.
   - Deduplicación/cooldown por `(agent_id, rule_id, file_path)`, afinidad fija `agent_id → verifier_id` sin colisiones y rebalanceo seguro solo sin job en vuelo.
   - Tope de 2 ciclos de corrección por checkpoint → `PENDING_ISSUES`, pausa automática al cruzar el umbral de reserva de cuota global (degradando a Capa A), validación de perfiles/`max_verifiers` en `allowlist.json`, aislamiento `visibility: ["app"]` de `app_toggle_verifier_pool` / `app_scale_verifier_pool` (inaccesibles/rechazadas para llamadas del modelo vía MCP, solo lectura en `get_verifier_pool_status`) y confirmación HITL obligatoria en nivel `Critical`.
4. **Script PowerShell de Godot:**
   - Validación de 0 bytes no-ASCII y 0 errores de sintaxis con `Parser::ParseFile`.

### Manual Verification

1. **Daemon único + navegador standalone (`--open`):**
   - Ejecutar `agent-control-center.exe --open`; confirmar auto-arranque del daemon, intercambio `/auth?nonce=...` → cookie `HttpOnly; SameSite=Strict` sin token en la URL y apertura del dashboard **Agent Control Center**.
   - Disparar `Start-ScheduledTask -TaskName "InvestigacionDiariaGodot"` y comprobar nodos en vivo, anillo `update_steps` / fallback, cuota global arriba, widget `VERIFICADOR: ACTIVO` e `Historial` persistente tras reiniciar el daemon.
   - Probar `Interrumpir` (verificar modal HITL y parada limpia).
2. **MCP App dentro de Antigravity:**
   - Instalar `dist/plugin/` en `C:\Users\pc-gamer\.gemini\config\plugins\agent-control-center\`.
   - Confirmar que `--mode mcp` se conecta al daemon existente vía Named Pipe (mismo estado, alertas y posiciones fijadas que en el navegador).
   - Comprobar vista lista/árbol compacta en `aux_pane` y vista canvas completa en `global`.
   - Ejecutar una consulta como Overseer bajo demanda llamando a `list_agents` y `get_alerts` verificando que el payload viene saneado y acotado.
