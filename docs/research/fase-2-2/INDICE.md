---
title: Investigación Fase 2.2 — Store SQLite WAL, Verifier Determinista y Policy Engine
type: research
status: active
parent: "[[scout-log]]"
updated: 2026-12-26
tags:
  - investigacion
  - fase-2-2
---

# Investigación Fase 2.2 — Mejor Enfoque de Implementación

Padre: [[scout-log|Scout Log]]

**Actualizado:** 2026-12-26 · **Presupuesto solicitado:** `10%` de `gemini-5h` (máx. `30m`).

## Archivos Temáticos

- [[docs/research/fase-2-2/store-sqlite-wal|store.rs — SQLite WAL, Actor Concurrente y Auditoría Append-Only]] — `rusqlite 0.44.0` (`bundled`), licencia `libsqlite3-sys`, actor dedicado + `mpsc` acotado + `oneshot`, `std::sync::RwLock` + `broadcast::Lagged`, triggers *append-only*, seguridad `-wal`/`-shm`, DDL/índices para `since_seq` y paginación *keyset*, *batching* `BEGIN IMMEDIATE`, lectura de `(busy, log, checkpointed)` y tuning Windows.
- [[docs/research/fase-2-2/verifier-determinista|verifier.rs — Motor Verificador Determinista (0 tokens, 24/7)]] — reglas V1 alineadas con `config/allowlist.example.json`, histéresis + cooldown anti-*flapping*, poda de estado en memoria y contrato `VerifierStatus` para el widget `VERIFICADOR: ACTIVO`.
- [[docs/research/fase-2-2/policy-engine-seguridad|policy.rs — Allowlist, Anti-TOCTOU, CWE-59, Rate-Limit y OWASP ASI01]] — `#[serde(deny_unknown_fields)]`, anti-TOCTOU `(PID + start_time + ruta canónica)` con `ProcessInspector`, prefijo `\\?\` y casos borde NTFS (ADS, `CON`/`NUL`, puntos finales, `\\.\`/`\\?\UNC\`, `$UpCase`, reparse points), *rate-limit* y *circuit breaker* con `Clock` (0 deps), y *spotlighting* con nonce aleatorio por llamada (`OverseerEnvelope`) + truncado UTF-8 compatible con MSRV `1.85`.

## Resumen Ejecutivo — Orden Recomendado para Implementar Fase 2.2

1. **Sub-rodaja 2.2a — Dependencias mínimas + `policy.rs`:**
   - Empezar por `policy.rs` (0 crates nuevos) porque tanto `store.rs` como `verifier.rs` reutilizan `Clock`, `floor_char_boundary_compat`, canonicalización segura Windows y tipos de configuración `allowlist`.
   - Aprovechar las 2 notas menores del verificador de Fase 2.1 (`scrub.rs`: comillas opcionales en `Authorization: "Basic ..."` y excluir `&` en query strings) solo si se decide en la misma rama, o dejarlas en commit aparte atómico.
2. **Sub-rodaja 2.2b — `verifier.rs` (0 crates nuevos):**
   - Implementar motor determinista puro (`evaluate_event`, `evaluate_tick`, `prune_stale`, `status`) reutilizando `VerifierRules` y `Clock` de `policy.rs`.
3. **Sub-rodaja 2.2c — `store.rs`:**
   - Añadir a `Cargo.toml` raíz: `rusqlite = { version = "0.44.0", features = ["bundled"] }` y `tokio = { version = "1", features = ["sync"] }` (verificar licencias con `cargo deny check`; si `libsqlite3-sys` exige aclaración por Public Domain, añadir `[[licenses.clarify]]` específico).
   - Implementar `Registry` (`std::sync::RwLock` sin guards cruzando `.await`), `broadcast` acotado, `DbActor` en hilo dedicado (`mpsc::channel(256)` + `oneshot`), pragmas WAL, `PRAGMA user_version = 1`, triggers *append-only* en `audit_log` y saneamiento MCP01 obligatorio previo a persistir.

## Trampas Clave Detectadas (Evitar en Fase 2.2)

- **MSRV `1.85` vs `floor_char_boundary` (`1.91`):** usar helper con `is_char_boundary` o subir `rust-version = "1.91"` antes de llamar al método nativo.
- **Prefijo `\\?\` en `std::fs::canonicalize` en Windows:** normalizar ambos lados antes de `Path::starts_with` y nunca usar `str::starts_with`.
- **SQLite `audit_log` y side-files `-wal`/`-shm`:** hacer checkpoint `TRUNCATE` en shutdown y restringir ACL del directorio padre al usuario actual en Fase 2.4.
- **Licencia de `libsqlite3-sys` en `deny.toml`:** revisar inmediatamente con `cargo deny check` al agregar `rusqlite`.
- **Casos borde NTFS (`ADS`, `CON`/`NUL`, puntos finales, `\\.\`, `\\?\UNC\`, `$UpCase`):** filtrar componentes antes de operar y no depender de `eq_ignore_ascii_case` para rutas Unicode.
- **Delimitadores estáticos ASI01:** usar nonce aleatorio por llamada (`getrandom` en prod) y neutralizar tokens de control y eco del propio nonce.
- **Checkpoint WAL y paginación:** leer `(busy, log, checkpointed)` con `query_row`, usar `BEGIN IMMEDIATE` en lotes y paginación *keyset* `(updated_at_ms DESC, id DESC)` en `Historial` en lugar de `OFFSET`.

## Sesiones

| Fecha | Duración | Cuota consumida | Temas agregados |
| :--- | :--- | :--- | :--- |
| 2026-12-26 | 4m 53s | `1.54%` (`gemini-5h`: 59.77% → 58.23%) / `0.36%` (`gemini-weekly`: 89.98% → 89.62%) | `store-sqlite-wal.md`, `verifier-determinista.md`, `policy-engine-seguridad.md` (cierre: tema agotado) |
| 2026-12-26 | 4m 45s | `1.37%` (`gemini-5h`: 55.43% → 54.05%) / `0.22%` (`gemini-weekly`: 88.42% → 88.20%) | Profundización Pass 2: casos borde NTFS, spotlighting ASI01 con nonce y DDL/batching/checkpoint `busy` SQLite (cierre: tema agotado) |
