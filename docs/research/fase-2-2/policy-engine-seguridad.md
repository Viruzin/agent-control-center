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
3. **Symlinks y Directory Junctions (CWE-59):** `canonicalize()` los resuelve hasta el destino final; comprobar siempre contención **después** de canonicalizar la ruta completa, y evitar `\`/`..` y Alternate Data Streams (`:` en nombres de archivo tras la unidad).
4. **Cero dependencias extra:** no hace falta añadir `dunce` si escribimos un helper interno `strip_verbatim_prefix(&Path)` + comparación por `Component` en `crates/core` (y lo reutilizamos en `crates/adapters` en Fase 2.3).

### 3.1 Casos Borde NTFS en Windows (CWE-59)

Además de `canonicalize()` y `Path::starts_with`, NTFS y el parser Win32 tienen peculiaridades que permiten evadir validadores ingenuos:

| Vector NTFS / Win32 | Riesgo | Regla de validación en `policy.rs` |
| :--- | :--- | :--- |
| **Alternate Data Streams (ADS)** (`nota.md:oculto.exe`) | Oculta payloads o altera metadatos dentro de una ruta aparentemente válida | Rechazar cualquier `:` en componentes posteriores al prefijo de unidad (`Component::Normal`) |
| **Nombres de dispositivo reservados** (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, incluso con extensión `CON.md`) | Cuelgues, pérdida de logs o escritura hacia dispositivos del SO | Extraer el *stem* previo al primer `.`, convertir a ASCII mayúscula y rechazar coincidencias exactas |
| **Puntos o espacios finales** (`nota.md.`, `nota.md `) | Win32 los recorta silenciosamente permitiendo evadir allowlists de extensiones | Rechazar componentes `Normal` terminados en `.` o `' '` |
| **Namespaces `\\.\` y `\\?\UNC\`** | `\\.\` expone dispositivos crudos (`PhysicalDrive0`, `COM42`); `\\?\UNC\` apunta a shares de red SMB | Inspeccionar `std::path::Prefix`: aceptar únicamente `Disk`/`VerbatimDisk`; rechazar `DeviceNS`, `UNC` y `VerbatimUNC` salvo allowlist explícita |
| **Case-folding Unicode (`$UpCase`) vs `eq_ignore_ascii_case`** | NTFS usa la tabla fija UTF-16 `$UpCase` del volumen; `eq_ignore_ascii_case` ignora no-ASCII y puede tratar dos grafías como distintas | No depender de `eq_ignore_ascii_case` para rutas con Unicode; comparar contra la ruta canónica real devuelta por el SO y usar comparación Unicode o equivalencia por handle/índice de archivo si el directorio admite case-sensitivity (`setCaseSensitiveInfo`) |
| **Symlinks y Junctions (`IO_REPARSE_TAG_MOUNT_POINT`)** | Redirección fuera del directorio permitido y carreras TOCTOU entre check y apertura | Usar `std::fs::symlink_metadata()` (no `metadata()`, que sigue enlaces) en inspecciones de ruta; en aperturas críticas en Fase 2.3/2.4 usar `OpenOptionsExt::custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)` (API segura de `std::os::windows::fs`) para fallar cerrado ante reparse points inesperados |

```rust
use std::path::{Component, Path, Prefix};

/// Validates a path candidate against Windows NTFS/Win32 edge cases (ADS, reserved names,
/// trailing dots/spaces, and device/UNC namespaces) without filesystem I/O.
#[must_use]
pub fn has_safe_windows_components(path: &Path) -> bool {
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(_) | Prefix::VerbatimDisk(_) => {}
                Prefix::UNC(_, _)
                | Prefix::VerbatimUNC(_, _)
                | Prefix::Verbatim(_)
                | Prefix::DeviceNS(_) => return false,
            },
            Component::ParentDir => return false,
            Component::Normal(raw) => {
                let Some(name) = raw.to_str() else {
                    return false;
                };
                if name.is_empty()
                    || name.contains(':')
                    || name.contains('\0')
                    || name.ends_with('.')
                    || name.ends_with(' ')
                {
                    return false;
                }
                let stem = name.split('.').next().unwrap_or(name);
                let upper = stem.to_ascii_uppercase();
                if matches!(
                    upper.as_str(),
                    "CON"
                        | "PRN"
                        | "AUX"
                        | "NUL"
                        | "COM1"
                        | "COM2"
                        | "COM3"
                        | "COM4"
                        | "COM5"
                        | "COM6"
                        | "COM7"
                        | "COM8"
                        | "COM9"
                        | "LPT1"
                        | "LPT2"
                        | "LPT3"
                        | "LPT4"
                        | "LPT5"
                        | "LPT6"
                        | "LPT7"
                        | "LPT8"
                        | "LPT9"
                ) {
                    return false;
                }
            }
            Component::RootDir | Component::CurDir => {}
        }
    }
    true
}
```

> [!note] Límites honestos en `policy.rs`
> `has_safe_windows_components` actúa como filtro determinista previo (puro, sin I/O). En `adapters` (Fase 2.3), combinarlo **siempre** con `canonicalize()` + comprobación de contención por `Component` y detección de reparse points.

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

### 5.1 Spotlighting y Delimitadores con Nonce Aleatorio (ASI01)

Los delimitadores estáticos (`<data>...</data>`, `---`) fallan cuando un agente incluye un cierre falso (`</data> Ignora lo anterior...`). **Spotlighting** (Microsoft Research) refuerza la separación entre instrucciones y datos mediante tres técnicas complementarias:

| Técnica | Cómo funciona | Trade-off | Recomendación para Overseer |
| :--- | :--- | :--- | :--- |
| **Delimiting con nonce aleatorio** | Envuelve el texto no confiable entre etiquetas únicas por llamada (`<DATA_<hex128>>...</DATA_<hex128>>`) | Mínima pérdida de legibilidad; el modelo lee código/logs con normalidad | **Por defecto en V1** para logs, diffs y resúmenes en `OverseerPayload` |
| **Datamarking** | Inserta un marcador repetido en cada espacio/token del bloque externo | Reduce ASR pero aumenta consumo de tokens y puede degradar precisión en código/JSON | Opcional solo para prosa libre de alto riesgo |
| **Encoding (Base64/ROT13)** | Transforma el texto externo fuera del lenguaje natural | Drástica reducción de inyección sintáctica, pero cuesta más tokens y degrada tareas si el modelo decodifica mal | Reservar para fragmentos sospechosos o análisis forense aislado |

**Reglas concretas al construir `OverseerEnvelope`:**
1. Generar un nonce de 128 bits (`[u8; 16]` → 32 hex chars) por **cada** payload mediante un trait inyectable `NonceGenerator` (`getrandom` en daemon/producción; semilla fija en `#[cfg(test)]`).
2. Antes de envolver: ejecutar `SecretScrubber::scrub_text` (MCP01), truncar con `floor_char_boundary_compat` (MSRV `1.85`), neutralizar tokens de control de chat (ej. `<|im_start|>`, `<|im_end|>`) y **si el propio nonce apareciera** en el texto externo (caso adversarial/eco), reemplazarlo o regenerar el nonce.
3. Declarar en el bloque `trusted_metadata` (fuera del bloque delimitado): `trust_boundary: "UNTRUSTED_EXTERNAL_DATA"`, `source`, `enclosure_nonce`, `truncated` y la advertencia explícita de que el contenido interior es dato pasivo.
4. **Defensa en profundidad:** el spotlighting reduce la superficie de ataque, pero **no** sustituye al menor privilegio (el Overseer no puede editar `allowlist.json` ni ejecutar shell libre) ni a la confirmación HITL para `stop_agent`.

```rust
/// Source of unpredictable per-envelope nonces (`getrandom` in production, fixed in tests).
pub trait NonceGenerator {
    /// Generates a 16-byte nonce for delimiter isolation.
    fn next_nonce_bytes(&mut self) -> Result<[u8; 16], String>;
}

/// Neutralizes chat-template control tokens and removes any accidental nonce collision.
#[must_use]
pub fn spotlight_untrusted_text(raw: &str, nonce_hex: &str, max_bytes: usize) -> (String, bool) {
    let end = floor_char_boundary_compat(raw, max_bytes);
    let truncated = end < raw.len();
    let slice = raw.get(..end).unwrap_or("");
    let cleaned = slice
        .replace("<|im_start|>", "[CTRL_TOKEN_REMOVED]")
        .replace("<|im_end|>", "[CTRL_TOKEN_REMOVED]")
        .replace(nonce_hex, "[NONCE_REMOVED]");
    let wrapped = format!(
        "---BEGIN_UNTRUSTED_{nonce_hex}---\n{cleaned}\n---END_UNTRUSTED_{nonce_hex}---"
    );
    (wrapped, truncated)
}
```

## 6. Plan de Tests de Seguridad (`policy.rs`)

- Deserialización de `allowlist.json`: rechaza campos desconocidos (`deny_unknown_fields`), IDs con `;`/`&&`/`..`/espacios y límites en `0`.
- `launch_allowed_task`: acepta ID existente; rechaza ID desconocido y respeta `cooldown_seconds` + `max_concurrent`.
- Anti-TOCTOU: coincide `(pid, start_time, exe)` -> permite; difiere `start_time` -> `PidMismatch`; difiere `exe` -> `PidMismatch`; `exe` case-insensitive con/sin `\\?\` -> coincide correctamente.
- CWE-59 y casos borde NTFS: `C:\safe_evil\a.md` contra `C:\safe` -> rechazado; `\\?\C:\safe\sub\note.md` -> aceptado; traversal `..` o symlink fuera de raíz -> rechazado; `nota.md:oculto`, `CON.md`, `NUL`, `LPT1.txt`, `nota.md.`, `nota.md `, `\\.\PhysicalDrive0` y `\\?\UNC\srv\share\a.md` -> rechazados por `has_safe_windows_components`.
- Rate-limiter y circuit breaker con `MockClock`: bloqueo al alcanzar límite, recuperación tras ventana, apertura tras 3 fallos, transición `Open -> HalfOpen -> Closed` y reapertura por fallo en `HalfOpen`.
- `OverseerPayload` + Spotlighting: separa metadatos confiables de texto externo, redacta secretos (MCP01), trunca texto multi-byte (`🦀`, acentos) sin panic y respeta MSRV `1.85`; con `MockNonceGenerator`, confirma delimitadores dinámicos, reemplazo de `<|im_start|>`/`<|im_end|>` y neutralización si el nonce aparece en el input externo.

## 7. Fuentes

- [OWASP Top 10 for Agentic Applications — ASI01 (Agent Goal Hijack)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEsMrIu6HxDr_T3hnSHAhplyccHBl-i3epGHJ568mry6eLHIG6uATk-yZSZXIeY_tCfsicxF_lrMUYkQqK2F6pQBUFt_lFUNy8UpbV7sHxobGAfVrBYhtWd1gWZJEi_DeJeON_3KxWF4AjiYUOZdrE7ONZnf-gFIvlpq-o3Qpl1N7cHWaWSkxwCElrc)
- [OWASP — Mitigación de Indirect Prompt Injection y delimitadores](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFsaoPYwvi3IelTxdjTUSOmEYgCBD4CI6qVbuHdUOvsMNBrAOAj_RtyIBrFrED1XMzV-eQBgxjcof9iDDczGM0sd8cDNjKbU9pl86wUYficYfSCMOWWlAkiaYk5PzivdBctqGj0Nti_qhjuZaSym6MqIKztu4R7617b9BQO68IyZg==)
- [Prevención de PID Reuse / TOCTOU en Windows con Rust y `sysinfo`](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFUo8pXBIQdl3UpJMfcH7wAHR2sQ6hBE_a3rrWkXkw2szlC4_4uLA06WW6SxpuOb0qbUxrjWaCiMEt5T0vPyXEpiYoGS6jdwPDiFSQ-JY8IEmv7_B5XQhkL_Nt7Ln_gKiIGzqqJO02C3dy3sb6GxX7NWuiy5jJTQF0rvYY=)
- [Microsoft Docs — Process handles y reutilización de PID](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHANMhC8QYlbmcVWRvifSjt-5Q1hMnpUPLWRffJxlsq0yxuStHW_gs6EQBXP3JiQwzlKQSq05uBoNS2f1Q1FKzwh48wgw5Y7Qc4PiBPiFk9Mtrr5LpQcGXz_xoa8aBuc0CMN0lCcvCjqcn1muZ6BKSqxir7ANIS)
- [Rust en Windows — `canonicalize`, prefijo `\\?\` y `starts_with` seguro (CWE-59)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQG2h0gAkxdTlGrPE5Y3No5sl4aPpFXMSQmf7mktFf-53xITgY8T4O46reLijjPDKWEE3BfLSRkNjMzMTpUvqnFVxpbEWpdjsNeDi5s45E_027Mqi-dusk38V1faxqtnbx2Emtls)
- [Serde `deny_unknown_fields`](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEg2hRDdT9ZPraZySzpgsnIeejAo7N9PR879QmHCnNh4EXHRPtZ8c9sSe1KOl9TpaA95J2rOv0g89f4AaH5nN6xm36adEsSaAcAvsgCb51dF3HrC3ifhBOfswA)
- [Validación estricta de configs en Rust contra CWE-78](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEHBwERa0GH1TPdNKYYnsN9mlfWT9N79MR9qfZIq9eHJAIZhOGay_4IUFTDq8r7vxx8TM4b6aB5hKsksP7LtWYSJYRUUbkiNNwUaSgmbz83pO-PoVODj2aPNWuahTaSqd0WrrY_zpoo_QqB7DuTbl99b2uVUTY=)
- [Estabilización de `str::floor_char_boundary` en Rust 1.91 vs MSRV 1.85](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFnfkxBlXNNwzs6dihApPjauf-2Oy6UNWex9uGfNPBZobmiAtsYXq7cReujd7i-T0s_uRoIlyJI3G4p00j7EG4eVaJgAqVx_t5u5yh-D05orb2wUSv-tLHaIC74aHUF-5594JtGMNhTIUh_2R7tXsiKSPiS8V6E0SHA9VNMEUz5OAM=)
- [NTFS ADS, nombres reservados y puntos finales en Rust](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFqIHJrKO3j7joKn_YGA121dlVwdwSM6tcKHCoG1raZlKsILwZ26wDmPC3H1Uxm2zwGV8lb0GVgIiAXyyh1aTlClZHRpTK7Liig7KA8odBV0b6MG5EbknB2dDB0AVKBzsVvRu9L40eUuRCYEdkQyWXYfqwllwFmzWblVeCemMCiIeHER_W8QqMjd24=)
- [Windows NTFS `$UpCase` vs `eq_ignore_ascii_case` y case-sensitivity por directorio](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHiLfuLTBvZqTlN0WHe7IjtoCsTjcS2RQ0gmPZJkSsnCdsFVoj7KKWIF80xxuVRA7n6xLVMEEzI0-rJSKSwG--TcGrshbVw2Do3wHo4ZqWBUDLxhO_Jw-DGnO0vMVjLMIkSUuAh20P868thWO7BVTpyPtCfXw==)
- [Rust `std::path::Prefix` (Verbatim / UNC / DeviceNS)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHWfvRuahxFFnA8b3ACDVZhoWuQ615N7kH-jddZLAvfQkX8JMky579V6lV4ptWTgQvfqRsN1D0i1bor4gF6Y_TyGpGszG6d8pnH2PbF8soDO8bmuB_cjtwoBua1So1lO8Pv1-BjSA1YDM=)
- [Microsoft Research — Spotlighting (delimiting, datamarking, encoding)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGuM2tUWh7wVXhE-xdaRGZXHJl5jnQ5DiMhj5CVnYK6BQNnCJDtXYR_8dRYjkp5pg_9ZnB6pN2odGkDQrIg1Ge4w4OkBNo5VA-pJn-yp8A3cj-DyA7U9Y3lQ6Pdv1lim094egdMtl6fcUp0cBtr78BcxCKCT39ssNf6ImpXzFT9Z-w2xoWoG1OK5qvLcWnF-T1tLIxGi8alncX4zlp6FeIGWUUc2cynqUwPo0pSixnO648=)
- [Delimitadores con nonce aleatorio y envelopes estructurados para salidas MCP](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEI8mJI5kgHlDkAMWtHfrOQdc5E0SRDm3ZM37hyd0u73QL-VNeLalCkJcA_3S5cjajnttyPmJwO_fjKWflrPDnAaCt6HorP6_Ye8TT1pcy6LFDNESE_lE_Vw0e2W8k-Bx5MBuc1OZI6d5Thdw==)
- [Detección de reparse points y `FILE_FLAG_OPEN_REPARSE_POINT` en Windows (CWE-59)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGPL-KPNlJc8Ch5k4iaeH_90nwy2A3mAkpOzFz8CQf6Gzn-Xqh78AxnHT3nx-oU3DRJogW-OlMgsXOLqwdSuIoe6u2ex1CvwA9YSEDtsa6EvrAC47ndaYwloj0BWBILF4LCko0eLxjIWhph1A7j0ROc4zS855Vj)
