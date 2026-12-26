---
title: Investigación Fase 2.2 — Policy Engine, Anti-TOCTOU, CWE-59 y ASI01 (policy.rs)
type: research
status: active
parent: "[[docs/research/fase-2-2/INDICE]]"
updated: 2026-12-26
tags:
  - investigacion
  - fase-2-2
  - seguridad
  - owasp
  - rust
---

# `policy.rs` — Allowlist, Anti-TOCTOU, CWE-59, Rate-Limit y OWASP ASI01

Padre: [[docs/research/fase-2-2/INDICE|Índice — Investigación Fase 2.2]]

**Actualizado:** 2026-12-26

## 1. Validación Fail-Fast de `allowlist.json` (CWE-78)

- **Esquema estricto:** aplicar `#[serde(deny_unknown_fields)]` en todos los structs de configuración (`AllowlistConfig`, `WatchedSources`, `HeadlessSource`, `AllowedTask`, `VerifierRules`, `ControlLimits`) para rechazar contrabando de claves o errores tipográficos.
- **Límite de tamaño antes de deserializar** (p. ej. `max_bytes = 256 KiB`) para mitigar DoS (CWE-400).
- **Validaciones semánticas de `AllowedTask`:**
  - `id` con allowlist ASCII estricta (`^[a-z0-9][a-z0-9_-]{0,63}$`).
  - `executable` absoluto existente, nunca shell libre invocable por argumentos externos.
  - Prohibir aceptar `args`, `executable` o `working_dir` desde MCP/HTTP: `launch_allowed_task(task_id)` **solo** busca por `id` en la configuración inmutable cargada en memoria.
  - Validar `max_concurrent >= 1`, `timeout_seconds >= 1`, `cooldown_seconds >= 0` y límites de control (`> 0`).
- **Inmutabilidad:** no exponer ningún método mutador de `AllowlistConfig` en `PolicyEngine`.

## 2. Prevención Anti-TOCTOU en Windows (`stop_agent`)

Windows recicla PIDs rápidamente; actuar solo por `PID` puede terminar un proceso ajeno si el objetivo murió entre observación y acción.

- **Invariante obligatorio antes de terminar un proceso:** re-consultar el estado real vía un trait inyectable `ProcessInspector` (desacopla `acc-core` de `sysinfo` y permite tests deterministas) y exigir coincidencia exacta en los **tres** campos de `ProcessIdentity`:
  1. `pid` idéntico.
  2. `start_time_secs` idéntico (rechazar cualquier delta).
  3. Ruta canónica del ejecutable (`executable_path`) idéntica (comparación case-insensitive en Windows con normalización de prefijo `\\?\`).
- **Si algún campo falta** (proceso terminado o acceso denegado) **o difiere**, abortar con error explícito `PolicyError::PidMismatch` y registrar el rechazo en `audit_log`.
- **Nota para Fase 2.3/2.4:** si el propio daemon lanzó la tarea (`launch_allowed_task`), retener el `HANDLE` de proceso en Windows evita por completo la reutilización de PID mientras el handle siga abierto.

## 3. Canonicalización Segura en Windows (CWE-59 Symlinks / Junctions)

Trampas reales en Windows al validar `allowed_write_dir`:

1. **Prefijo verbatim `\\?\`:** `std::fs::canonicalize()` devuelve `\\?\C:\...` (o `\\?\UNC\...`), mientras que rutas construidas desde config pueden carecer de `\\?\`, haciendo fallar `Path::starts_with`.
2. **Colisión de prefijo por string:** `str::starts_with("C:\\safe")` acepta erróneamente `"C:\\safe_evil"`. **Obligatorio** usar `Path::starts_with` (compara por componentes), **nunca** `str::starts_with`.
3. **Symlinks y Directory Junctions (CWE-59):** `canonicalize()` los resuelve hasta el destino final; comprobar siempre contención **después** de canonicalizar la ruta completa, y normalizar mayúsculas/minúsculas en Windows (`eq_ignore_ascii_case` por componente) evitando además `\`/`..` y Alternate Data Streams (`:` en nombres de archivo tras la unidad).
4. **Cero dependencias extra:** no hace falta añadir `dunce` si escribimos un helper interno `strip_verbatim_prefix(&Path)` + comparación por `Component` case-insensitive en `crates/core` (y lo reutilizamos en `crates/adapters` en Fase 2.3).

## 4. Rate-Limit y Circuit Breaker (0 Dependencias + `Clock` Inyectable)

Usar un trait `Clock { fn now_ms(&self) -> i64; }` (implementación real `SystemClock` + `MockClock` en `#[cfg(test)]`) para tests instantáneos sin `thread::sleep`:

- **Rate limiter (ventana deslizante por acción):** `VecDeque<i64>` acotada con `stop_agent_max_per_minute` (`5`) y `launch_task_max_per_minute` (`3`) leídos de `control_limits`. Descartar marcas con `now_ms - ts >= 60_000`; si `len() >= limit`, rechazar con `PolicyError::RateLimited`.
- **Circuit breaker (3 estados):** `Closed` → `Open` tras `circuit_breaker_failure_threshold` (`3`) fallos consecutivos → `HalfOpen` tras `circuit_breaker_reset_seconds` (`120 s`). Un éxito en `HalfOpen` cierra el circuito; un fallo en `HalfOpen` lo reabre inmediatamente.
- Usar exclusivamente aritmética `saturating_sub` / `saturating_add` para cumplir `overflow-checks = true` en `release`.

## 5. Defensa OWASP ASI01 (Indirect Prompt Injection) para Overseer

Las salidas de agentes, logs y resultados de herramientas son **datos no confiables**. Para proteger al Overseer/LLM contra *Goal Hijack*:

- **Envoltorio estructurado estricto (`OverseerPayload`):** separar explícitamente campos confiables generados por el daemon (`schema_version`, `trusted_metadata`: `agent_id`, `role`, `status`, `rule_id`, `severity`, `action_count`, `timestamp_ms`) de un bloque claramente etiquetado `untrusted_content` (`source`, `truncated`, `text`).
- **Saneamiento previo obligatorio:**
  1. Pasar todo texto no confiable por `SecretScrubber::scrub_text` (MCP01).
  2. Eliminar caracteres de control peligrosos (excepto `\n` si aplica; o neutralizar delimitadores tipo `---`, `</untrusted_data>`, marcadores de rol falsos) y registrar `content_kind` explícito.
  3. **Truncado UTF-8 acotado sin panics:**
     - **Alerta MSRV:** `str::floor_char_boundary` se estabilizó en **Rust 1.91.0**, mientras que `Cargo.toml` fija **`rust-version = "1.85"`**. Usar un helper propio de 6 líneas con `str::is_char_boundary` (estable desde Rust 1.9) para conservar MSRV `1.85` sin tocar `Cargo.toml`:

```rust
/// Returns the largest byte index <= `max_bytes` on a valid UTF-8 char boundary.
#[must_use]
pub fn floor_char_boundary_compat(text: &str, max_bytes: usize) -> usize {
    if max_bytes >= text.len() {
        return text.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !text.is_char_boundary(idx) {
        idx = idx.saturating_sub(1);
    }
    idx
}
```

## 6. Plan de Tests de Seguridad (`policy.rs`)

- Deserialización de `allowlist.json`: rechaza campos desconocidos (`deny_unknown_fields`), IDs con `;`/`&&`/`..`/espacios y límites en `0`.
- `launch_allowed_task`: acepta ID existente; rechaza ID desconocido y respeta `cooldown_seconds` + `max_concurrent`.
- Anti-TOCTOU: coincide `(pid, start_time, exe)` -> permite; difiere `start_time` -> `PidMismatch`; difiere `exe` -> `PidMismatch`; `exe` case-insensitive con/sin `\\?\` -> coincide correctamente.
- CWE-59: `C:\safe_evil\a.md` contra `C:\safe` -> rechazado; `\\?\C:\safe\sub\note.md` -> aceptado; traversal `..` o symlink fuera de raíz -> rechazado.
- Rate-limiter y circuit breaker con `MockClock`: bloqueo al alcanzar límite, recuperación tras ventana, apertura tras 3 fallos, transición `Open -> HalfOpen -> Closed` y reapertura por fallo en `HalfOpen`.
- `OverseerPayload`: separa metadatos confiables de texto externo, redacta secretos (MCP01), trunca texto multi-byte (`🦀`, acentos) sin panic y respeta MSRV `1.85`.

## 7. Fuentes

- [OWASP Top 10 for Agentic Applications — ASI01 (Agent Goal Hijack)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEsMrIu6HxDr_T3hnSHAhplyccHBl-i3epGHJ568mry6eLHIG6uATk-yZSZXIeY_tCfsicxF_lrMUYkQqK2F6pQBUFt_lFUNy8UpbV7sHxobGAfVrBYhtWd1gWZJEi_DeJeON_3KxWF4AjiYUOZdrE7ONZnf-gFIvlpq-o3Qpl1N7cHWaWSkxwCElrc)
- [OWASP — Mitigación de Indirect Prompt Injection y delimitadores](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFsaoPYwvi3IelTxdjTUSOmEYgCBD4CI6qVbuHdUOvsMNBrAOAj_RtyIBrFrED1XMzV-eQBgxjcof9iDDczGM0sd8cDNjKbU9pl86wUYficYfSCMOWWlAkiaYk5PzivdBctqGj0Nti_qhjuZaSym6MqIKztu4R7617b9BQO68IyZg==)
- [Prevención de PID Reuse / TOCTOU en Windows con Rust y `sysinfo`](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFUo8pXBIQdl3UpJMfcH7wAHR2sQ6hBE_a3rrWkXkw2szlC4_4uLA06WW6SxpuOb0qbUxrjWaCiMEt5T0vPyXEpiYoGS6jdwPDiFSQ-JY8IEmv7_B5XQhkL_Nt7Ln_gKiIGzqqJO02C3dy3sb6GxX7NWuiy5jJTQF0rvYY=)
- [Microsoft Docs — Process handles y reutilización de PID](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHANMhC8QYlbmcVWRvifSjt-5Q1hMnpUPLWRffJxlsq0yxuStHW_gs6EQBXP3JiQwzlKQSq05uBoNS2f1Q1FKzwh48wgw5Y7Qc4PiBPiFk9Mtrr5LpQcGXz_xoa8aBuc0CMN0lCcvCjqcn1muZ6BKSqxir7ANIS)
- [Rust en Windows — `canonicalize`, prefijo `\\?\` y `starts_with` seguro (CWE-59)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQG2h0gAkxdTlGrPE5Y3No5sl4aPpFXMSQmf7mktFf-53xITgY8T4O46reLijjPDKWEE3BfLSRkNjMzMTpUvqnFVxpbEWpdjsNeDi5s45E_027Mqi-dusk38V1faxqtnbx2Emtls)
- [Serde `deny_unknown_fields`](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEg2hRDdT9ZPraZySzpgsnIeejAo7N9PR879QmHCnNh4EXHRPtZ8c9sSe1KOl9TpaA95J2rOv0g89f4AaH5nN6xm36adEsSaAcAvsgCb51dF3HrC3ifhBOfswA)
- [Validación estricta de configs en Rust contra CWE-78](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEHBwERa0GH1TPdNKYYnsN9mlfWT9N79MR9qfZIq9eHJAIZhOGay_4IUFTDq8r7vxx8TM4b6aB5hKsksP7LtWYSJYRUUbkiNNwUaSgmbz83pO-PoVODj2aPNWuahTaSqd0WrrY_zpoo_QqB7DuTbl99b2uVUTY=)
- [Estabilización de `str::floor_char_boundary` en Rust 1.91 vs MSRV 1.85](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFnfkxBlXNNwzs6dihApPjauf-2Oy6UNWex9uGfNPBZobmiAtsYXq7cReujd7i-T0s_uRoIlyJI3G4p00j7EG4eVaJgAqVx_t5u5yh-D05orb2wUSv-tLHaIC74aHUF-5594JtGMNhTIUh_2R7tXsiKSPiS8V6E0SHA9VNMEUz5OAM=)
