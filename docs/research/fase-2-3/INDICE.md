---
title: Investigación Fase 2.3 — Adaptadores de Fuentes (crates/adapters)
type: research
status: active
parent: "[[scout-log]]"
updated: 2026-12-26
tags:
  - investigacion
  - fase-2-3
---

# Investigación Fase 2.3 — Adaptadores de Fuentes (`crates/adapters`)

Padre: [[scout-log|Scout Log]]

**Actualizado:** 2026-12-26 · **Presupuesto solicitado:** `10%` de `gemini-5h` (máx. `30m`).

## Archivos Temáticos

- [[docs/research/fase-2-3/fs-seguro-y-streaming|fs_safe.rs — FS Seguro (CWE-59) y Lector Streaming Acotado]] — `symlink_metadata`, `FILE_ATTRIBUTE_REPARSE_POINT`, `OpenOptionsExt` (`share_mode` + `FILE_FLAG_OPEN_REPARSE_POINT`), lector `fill_buf()`/`consume()` acotado sin OOM y parser RFC 3339 puro.
- [[docs/research/fase-2-3/notify-y-adaptadores-logs|notify-debouncer-mini y Adaptadores de Logs Reales]] — `notify-debouncer-mini 0.8` (`DebouncedEventBatch::Rescan` ante `ERROR_NOTIFY_ENUM_DIR`), patrón híbrido + rescan por offset, esquemas reales de `*.ndjson` (`agy.exe`), `transcript.jsonl` y cliente loopback puro `ConversationService`.
- [[docs/research/fase-2-3/sysinfo-procesos-antitoctou|process_monitor.rs — sysinfo y Verificación Anti-TOCTOU]] — `sysinfo 0.38` (`default-features = false, features = ["system"]`), CPU diferencial Windows, `spawn_blocking` e integración con `acc_core::policy::ProcessInspector`.

## Resumen Ejecutivo — Orden de Implementación Fase 2.3

1. **Workspace y esqueleto `crates/adapters` (`acc-adapters`):** añadir `notify-debouncer-mini = "0.8"` y `sysinfo = { version = "0.38", default-features = false, features = ["system"] }`, verificar inmediatamente `cargo check --workspace` y `cargo deny check`.
2. **`lib.rs` + `fs_safe.rs`:** trait `AgentSourceAdapter`, `AdapterError`, validación CWE-59, apertura compartida no-bloqueante, reader streaming acotado por línea y `parse_rfc3339_to_ms`.
3. **`headless_ndjson.rs`:** parser real de `*.ndjson` + `agy usage --json` + `running.lock` + `BITACORA.md`, con `notify-debouncer-mini` y rescan periódico.
4. **`antigravity_transcript.rs`:** parser real de `transcript.jsonl` (decodificando `tool_calls[].args` escapados) + cliente `ConversationService` loopback puro (anti-SSRF).
5. **`process_monitor.rs`:** `SysinfoProcessSource` (`ProcessSnapshotSource` + `ProcessInspector`) y `ProcessMonitorAdapter` con árbol padre → subprocesos.

## Trampas Clave Detectadas

- **Sin `BufRead::read_line`/`read_until`:** usar `fill_buf()` + `consume()` y drenar líneas oversized en O(1) memoria sin avanzar offset en líneas parciales al EOF.
- **`ERROR_NOTIFY_ENUM_DIR` (Win32 `1022`):** tratar `DebouncedEventBatch::Rescan` y mantener rescan periódico de respaldo por offset cada `2–3s`.
- **`tool_calls[].args` en `transcript.jsonl`:** los valores pueden venir como string JSON escapado o JSON directo.
- **CPU en `sysinfo` Windows:** la primera muestra siempre retorna `0.0%` hasta transcurrir `MINIMUM_CPU_UPDATE_INTERVAL`.
- **Bloqueos en Windows:** abrir logs con `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` (`0x7`) para no bloquear a `agy.exe` ni Antigravity.

## Sesiones

| Fecha | Duración | Cuota consumida | Temas agregados |
| :--- | :--- | :--- | :--- |
| 2026-12-26 | `5m 29s` | `2.11%` (`gemini-5h`: 44.01% → 41.89%) / `0.15%` (`gemini-weekly`: 85.24% → 85.10%) | `fs-seguro-y-streaming.md`, `notify-y-adaptadores-logs.md`, `sysinfo-procesos-antitoctou.md` (cierre: tema agotado) |
