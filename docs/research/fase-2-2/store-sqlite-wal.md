---
title: Investigación Fase 2.2 — Almacén SQLite WAL, Event Bus y Actor Concurrente (store.rs)
type: research
status: active
parent: "[[docs/research/fase-2-2/INDICE]]"
updated: 2026-12-26
tags:
  - investigacion
  - fase-2-2
  - sqlite
  - rust
---

# `store.rs` — SQLite WAL, Actor Concurrente y Auditoría Append-Only

Padre: [[docs/research/fase-2-2/INDICE|Índice — Investigación Fase 2.2]]

**Actualizado:** 2026-12-26

## 1. Dependencias y Licencias (`deny.toml`)

- **`rusqlite = { version = "0.44.0", features = ["bundled"] }`** (`libsqlite3-sys v0.41.0` en crates.io): compila SQLite moderno estáticamente sin depender de DLLs del sistema ni `vcpkg` en Windows MSVC.
- **Licencia:** tanto `rusqlite` como `libsqlite3-sys` son **MIT**; el código fuente embebido de SQLite es **Public Domain**.
  - `deny.toml` ya permite `MIT` y `CC0-1.0`. Si `cargo deny check` señala los términos de dominio público/*blessing* de `libsqlite3-sys`, añadir un bloque `[[licenses.clarify]]` específico para `libsqlite3-sys` (en vez de relajar la allowlist global).
- **Evitar `tokio-rusqlite` si no hace falta:** el actor propio con `mpsc::channel` acotado + `oneshot` + `CancellationToken` ocupa ~100 líneas, elimina una dependencia externa (`SECURITY_STANDARDS.md` §1.3) y permite garantizar cierre ordenado con `PRAGMA wal_checkpoint(TRUNCATE)`.
- **`tokio` mínimo en `acc-core`:** solo `features = ["sync"]` (para `mpsc`, `oneshot`, `broadcast`) si `store.rs` recibe un canal o usa `std::thread::spawn` dedicado. Mantener `#![forbid(unsafe_code)]` en `crates/core/src/lib.rs`.

## 2. Arquitectura Recomendada: Usar X / Evitar Y

| Dimensión | Usar | Evitar |
| :--- | :--- | :--- |
| Propiedad de `Connection` | **Actor de hilo dedicado** (`std::thread::spawn` o `spawn_blocking`) dueño exclusivo de `rusqlite::Connection` | `Arc<Mutex<Connection>>` tocado desde tareas `async` (riesgo de deadlocks y *starvation*) |
| Cola de comandos | **`tokio::sync::mpsc::channel(256)`** acotado (aplica *backpressure*) + `oneshot` por petición | `mpsc::unbounded_channel` (prohibido en `AGENTS.md`; riesgo de OOM) |
| Estado en vivo en memoria | **`std::sync::RwLock<Registry>`** con bloqueos cortos **síncronos** (soltar guard antes de cualquier `.await`) | Mantener guards de `RwLock` (std o tokio) cruzando puntos `.await` (`await_holding_lock = "deny"`) |
| Push de eventos | **`tokio::sync::broadcast::channel(512)`** (ring buffer fijo); en `RecvError::Lagged(n)`, registrar métrica y re-sincronizar snapshot desde `Registry`/SQLite | Tratar `Lagged` como error fatal o cerrar el stream |
| Cierre ordenado | Drenar comandos pendientes al cancelar `CancellationToken`, ejecutar `PRAGMA wal_checkpoint(TRUNCATE);` y cerrar `Connection` | Matar el proceso dejando frames sin checkpoint en `-wal` |
| Tests unitarios | `Connection::open_in_memory()` con esquema + triggers reales y pruebas de rechazo de `UPDATE`/`DELETE` | Depender de rutas temporales fijas en disco |

## 3. Pragmas Obligatorios y Esquema SQLite

Ejecutar inmediatamente al abrir la conexión (antes de cualquier lectura/escritura):

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;
PRAGMA wal_autocheckpoint = 500;
```

- **Migraciones ligeras sin deps externas:** usar `PRAGMA user_version;` (`0 -> 1`). Ejecutar cada migración dentro de una transacción (`BEGIN IMMEDIATE ... COMMIT`) que actualice `PRAGMA user_version = 1;`.
- **Tablas mínimas V1** alineadas con `crates/core/src/model.rs`:
  - `agent_sessions` (snapshot histórico y estado final saneado con `SecretScrubber`).
  - `alerts` (alertas activas y cerradas, con índice por `(acknowledged, created_at_ms)`).
  - `canvas_layout` (`agent_id PRIMARY KEY`, `x`, `y`, `pinned`, `hidden`, `updated_at_ms`).
  - `audit_log` (`seq INTEGER PRIMARY KEY AUTOINCREMENT`, `timestamp_ms`, `actor`, `action`, `target`, `reason`, `outcome`).
- **Auditoría *append-only* a nivel de motor:** bloquear modificaciones y borrados con triggers `BEFORE UPDATE` y `BEFORE DELETE` usando `RAISE(ABORT, ...)`:

```sql
CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
BEFORE UPDATE ON audit_log
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only: UPDATE forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
BEFORE DELETE ON audit_log
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only: DELETE forbidden');
END;
```

> [!note] Invariante MCP01
> **Ningún método de `Store` acepta texto sin pasar antes por `SecretScrubber`** (`crates/core/src/scrub.rs`). Sanear campos de texto en `AgentNode`, `Alert` y `AuditEntry` antes de encolar la escritura para impedir que secretos queden en `.db` o en `.db-wal`.

## 4. Seguridad Windows para `.db`, `-wal` y `-shm`

- En modo WAL, SQLite crea dinámicamente **`app.db-wal`** y **`app.db-shm`** en el mismo directorio que `app.db` y exige permisos de escritura sobre el directorio padre incluso para lectores.
- **Riesgos en carpetas compartidas:** exposición de datos sin checkpoint en `-wal`, y DoS / `SQLITE_IOERR` si otro usuario local pre-crea archivos `-wal`/`-shm` con ACL restrictivas.
- **Mitigación concreta:**
  - Guardar la DB en un directorio de datos dedicado por usuario (p. ej. `%LOCALAPPDATA%\agent-control-center\data\`), nunca en `Temp` ni `Public`.
  - Romper herencia y restringir la ACL del directorio padre exclusivamente al usuario actual (Fase 2.4 lo refuerza vía FFI Win32 / SDDL en `crates/server`, manteniendo `crates/core` libre de `unsafe`).
  - Mantener transacciones cortas (y agrupar ráfagas de telemetría en batches de ~50 ms dentro de una sola transacción) para reducir fsyncs y tiempo de permanencia de frames en `-wal`.
  - Ejecutar `PRAGMA wal_checkpoint(TRUNCATE);` en shutdown limpio.

## 5. Snippet Mínimo del Actor (Rust 2024, cero `unwrap`/`expect`/`panic`)

```rust
use rusqlite::Connection;
use tokio::sync::{mpsc, oneshot};

pub enum DbCommand {
    AppendAudit {
        timestamp_ms: i64,
        actor: String,
        action: String,
        target: String,
        reason: String,
        outcome: String,
        reply: oneshot::Sender<Result<i64, String>>,
    },
    Shutdown {
        reply: oneshot::Sender<Result<(), String>>,
    },
}

pub fn run_db_actor(conn: Connection, mut rx: mpsc::Receiver<DbCommand>) {
    while let Some(cmd) = rx.blocking_recv() {
        match cmd {
            DbCommand::AppendAudit {
                timestamp_ms, actor, action, target, reason, outcome, reply,
            } => {
                let res = conn
                    .execute(
                        "INSERT INTO audit_log (timestamp_ms, actor, action, target, reason, outcome)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        rusqlite::params![timestamp_ms, actor, action, target, reason, outcome],
                    )
                    .map(|_| conn.last_insert_rowid())
                    .map_err(|err| err.to_string());
                let _ = reply.send(res);
            }
            DbCommand::Shutdown { reply } => {
                let res = truncate_wal_checkpoint(&conn).map(|_| ()).map_err(|err| err.to_string());
                let _ = reply.send(res);
                break;
            }
        }
    }
}
```

## 6. Diseño Fino de Consultas, Índices, Batching y Checkpoint `busy`

### 6.1 DDL e Índices Compuestos para V1

```sql
-- Polling incremental para UI/MCP: app_poll_state(since_seq)
CREATE TABLE IF NOT EXISTS events (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_ms INTEGER NOT NULL,
    agent_id     TEXT NOT NULL,
    event_type   TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_agent_seq ON events (agent_id, seq);

-- Historial con paginación keyset (O(1), evita OFFSET degradante)
CREATE TABLE IF NOT EXISTS agent_sessions (
    id            TEXT PRIMARY KEY,
    parent_id     TEXT,
    name          TEXT NOT NULL,
    role          TEXT NOT NULL,
    provider      TEXT NOT NULL,
    status        TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    completed_at_ms INTEGER,
    snapshot_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_updated_id
    ON agent_sessions (updated_at_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_status_updated
    ON agent_sessions (status, updated_at_ms DESC, id DESC);

-- Bandeja de alertas activas / cerradas con tie-breaker estable
CREATE TABLE IF NOT EXISTS alerts (
    id                 TEXT PRIMARY KEY,
    agent_id           TEXT,
    rule_id            TEXT NOT NULL,
    severity           TEXT NOT NULL,
    title              TEXT NOT NULL,
    detail             TEXT NOT NULL,
    created_at_ms      INTEGER NOT NULL,
    acknowledged       INTEGER NOT NULL DEFAULT 0,
    acknowledged_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_alerts_ack_created_id
    ON alerts (acknowledged, created_at_ms DESC, id DESC);
```

- **Polling `app_poll_state(since_seq)`:** `SELECT seq, timestamp_ms, agent_id, event_type, payload_json FROM events WHERE seq > ?1 ORDER BY seq ASC LIMIT ?2;` realiza un *range scan* directo sobre la B-tree del `rowid` (`seq`).
- **Paginación *keyset* para `Historial`:** evitar `OFFSET` (degradación $O(N)$ y duplicados/saltos con inserciones concurrentes). Usar comparación de tupla nativa en SQLite con el último `(updated_at_ms, id)` visto:
  ```sql
  SELECT id, name, role, status, updated_at_ms, snapshot_json
  FROM agent_sessions
  WHERE (updated_at_ms, id) < (?1, ?2)
  ORDER BY updated_at_ms DESC, id DESC
  LIMIT ?3;
  ```
- **Retención segura:** podar únicamente `events` antiguos (ej. conservar los últimos N días o `M` filas) en mantenimiento periódico; **nunca** borrar filas de `audit_log` (protegida por triggers *append-only*).

### 6.2 Write Batching con `BEGIN IMMEDIATE`

En WAL, SQLite permite múltiples lectores simultáneos pero **un único escritor**. Usar siempre **`BEGIN IMMEDIATE`** en transacciones de escritura para adquirir el *reserved lock* de entrada y evitar `SQLITE_BUSY` por intento de promoción desde `DEFERRED`.

- **Patrón en el actor (sin `unbounded_channel`):** al recibir el primer comando del `mpsc::Receiver`, drenar con `try_recv()` hasta `batch_limit` (ej. `64`–`256` eventos) o ventana corta (~`50 ms`) si se acumula telemetría de ráfaga, ejecutar todo dentro de `BEGIN IMMEDIATE ... COMMIT` (con `ROLLBACK` ante error) y responder los `oneshot` correspondientes.
- Los comandos críticos (`AppendAudit`, `Shutdown`) pueden forzar *flush* inmediato del batch para minimizar latencia.

### 6.3 Manejo de `busy` en `PRAGMA wal_checkpoint(TRUNCATE)`

`execute_batch` descarta silenciosamente la fila `(busy, log_frames, checkpointed_frames)` que devuelve SQLite. Si un lector sigue activo, `TRUNCATE` devuelve `busy = 1` y **no** reduce el archivo `-wal`. Usar `query_row`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointReport {
    pub busy: i32,
    pub log_frames: i32,
    pub checkpointed_frames: i32,
}

pub fn truncate_wal_checkpoint(conn: &Connection) -> rusqlite::Result<CheckpointReport> {
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |row| {
        Ok(CheckpointReport {
            busy: row.get(0)?,
            log_frames: row.get(1)?,
            checkpointed_frames: row.get(2)?,
        })
    })
}
```

- **Si `report.busy != 0`:** registrar advertencia vía `tracing::warn!` (nunca `println!`), verificar que no queden `Statement` ni transacciones abiertas en la misma conexión, y aplicar reintento acotado (ej. 3 intentos con pausa corta en shutdown) antes de degradar a `PASSIVE` sin abortar el cierre limpio.

### 6.4 Tuning Recomendado para Daemon Local en Windows

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;
PRAGMA wal_autocheckpoint = 500;
PRAGMA temp_store = MEMORY;
PRAGMA cache_size = -16000; -- ~16 MiB (conservador para daemon ligero)
```

- **`mmap_size`:** en un daemon local pequeño con caché de ~16 MiB, priorizar estabilidad (`mmap_size = 0` por defecto o valor acotado como `67108864` / 64 MiB solo si se mide beneficio); **nunca** ubicar la base SQLite en shares SMB/red.
- **Antivirus en Windows:** los escáneres en tiempo real pueden bloquear brevemente `.db`, `-wal` o `-shm` (generando `SQLITE_BUSY` transitorios); `busy_timeout = 5000` mitiga micro-bloqueos.
- **`PRAGMA optimize;`:** ejecutar al cerrar o en mantenimiento periódico para mantener estadísticas actualizadas del query planner.

## 7. Fuentes

- [rusqlite en crates.io (v0.44.0, MIT / bundled)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHQB7F1mo_ELxzRBfYRzJMLyRCjO-fByzRL_MlTH9YwtvQI4FHfD_semHd1LZWE8uoTx8HFIRjIPZ3tJZqlu7eRvwjr70j4M9Iq8CXwoJl0-pg2s32E5bafgD3zLSuwpr4=)
- [libsqlite3-sys en crates.io (v0.41.0, MIT / Public Domain SQLite)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFM8rWwVc8ZneRrcz4ldhTbXIFz4sPVdgfV0EvxsARGq1MmUNjVLV0TEgg4OvFJPrjzI4zNvqcBbXvnp8k5EcG_IduIbZnpGrHuoaJdX7Jd1y2e65raVAFyKQw8JCj2j5pSKW0LXxQ=)
- [rusqlite + tokio actor pattern (`mpsc` + `oneshot` + WAL)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEL4LqLtaNYp9aws12Zbiyg_rLZgUqIkh2D3giy83FcJ3Ip2UY5-nGXtFsQqgEKZdEVfhqjUR4SGiPJ0IqN_8MBHvSofLQt9akERgLfEz_NUJ0mpjP9rxibBkwLMYysy7NrqclOew==)
- [SQLite Write-Ahead Logging (WAL y side-files `-wal`/`-shm`)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEq92FEs855hEdUC_I8mrgUch-rSFpq00rZghgyvP7GMeqO03CR5AXAiLluyJOI5MKfzVhsJCf4kuNsLgzumK-s_szrbTVhINqyblUq6SLnjdoOrX6)
- [SQLite `PRAGMA wal_checkpoint`](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQF9BJTYV8wRwMl2bINoPGYsZj740aIhH_OjVm7y_CSt0eM7ArZi6987yp0TJdL0kbd4_dxQMwzUartnMw2JpCvcV4RM3efVPicE80bzpiiKlGKxZRQoTP9Gzx8Hm3W_lBklRrV2KhAj_F8=)
- [Triggers `BEFORE UPDATE` / `BEFORE DELETE` con `RAISE(ABORT, ...)`](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQE1HptHDS1mt5QXujzBcZHM2u71DNW61y2byihW0sjrUblJbDxrL0Ybg0Llj_lSsKcc9Vwil_AhP5riZ6p7TGckq70yRwQFBy-DZIX50spfZlB1DjstO_XlPOSNMQSYJZBYn6tgE4K5U76AUz8BR_CyX6xZzOUxycjUUs30vP8aFVF4Cccz_z21zcw==)
- [Tokio `RwLock` y `broadcast::RecvError::Lagged`](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEtJSoZ4PzXdv0n-lauJnrKG6K4oSZfgmd34PhFwwhPAPeqnUclmafkuIZJ3w0LI_C9-aU5zaWEMz-KAZxj8pzYgWw4LNphofiqyfkzraszd5MpWiq9ezb0UC4BQOfdTXUA_cePUfOFj2YWxS8zPZsg_oL7de0vqOYHb7Afiw2-eymJXVMBQzFLSU00W4ve0QaUcu-K02UXQCRLebNh7I=)
- [SQLite WAL en Windows (permisos y side-files)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFv621UhF_c06TQoiRDhfa-QkFHlnlU_I3JDqhPqvMYuhEe1iLed6k_kMScxwy9a7e1hITwlKTVK56g-R1kokY4BjpFJGHMycyU86Y6ffLy4lA2eGp6zsgVzBm1_UmjEfm3TzqpFF7pUyPN5JSZmqss23kUxo6v7g==)
- [SQLite keyset / cursor pagination vs `OFFSET` con índices compuestos](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEH-0WnQtCObY8nvmIxPw0p7QfT8llGuwlMZJuotR67yqLUxYxVUUSKgUWVrWOOQxfdoh_Ogo-VCN0iQldozD3Q9Z0F-uB4rlCvy3CelgpkZngY2rpkfuDUVxPy7Nkh8z34SjkMv4D7jftMi1kQMtwAvVLumWjtref0fZeoy9F4rSPFAHpsbD3Zsw==)
- [SQLite `BEGIN IMMEDIATE`, batching y polling incremental en WAL](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQE-eXshDXfXXu99FSJNHJtRzSwipT8aZjdsccK3eBQf4f27OLlkaL2CdrUWWzuL-Nh9VD1mM2x-sgOHq5SyXv5ytzjyYUZDolKGnrA79-GzvuMw1LVqpsnNAjeiiDxdQqYhAfKm0OCzb9xAe6c9HSXXBAoDY8G9Y9JlY28Li3HHxKwNERFezA6H)
- [Manejo de `busy` en `PRAGMA wal_checkpoint(TRUNCATE)` con `rusqlite`](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFpN0IRfkZ_iicq3RaSkpTUdIjg5Q2nzXio6LJ1_AhYZsJ0aZEsOoXs1daGWVlz9sC7TAg0rxwV_Fdv6M-TnDVzq4Cx3AO7shSHVqJhbV1bfPgDz-CSqVUsiXyQ0HeBPFFwe39XVqd7FWUctXtbTb3yzAzWbQ==)
- [Tuning de `temp_store`, `cache_size`, `mmap_size` y `PRAGMA optimize` en daemons SQLite](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEQB6JIyJipQxRg1x_4VaBviqrl8eCNa2ABjJ3fgZmwYbaRc2CtfBt3EZsCQYOQSAP1j-DAp3rFhJ4Oa3kXAnygY_A0T0EoxcLHWffmfo5yMBmVbELHTRyh45nwXculrmM6Us-5GQuvIlcBhQJWz0QTpZuPUUc=)
