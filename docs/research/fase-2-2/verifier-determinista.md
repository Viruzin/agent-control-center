---
title: Investigación Fase 2.2 — Motor Verificador Determinista (verifier.rs)
type: research
status: active
parent: "[[docs/research/fase-2-2/INDICE]]"
updated: 2026-12-26
tags:
  - investigacion
  - fase-2-2
  - verifier
  - rust
---

# `verifier.rs` — Motor Verificador Determinista (0 tokens, 24/7)

Padre: [[docs/research/fase-2-2/INDICE|Índice — Investigación Fase 2.2]]

**Actualizado:** 2026-12-26

## 1. Principio de Diseño: Capa A Pura y Determinista

- **`verifier.rs` no realiza I/O, no llama LLMs y no lee el reloj global directamente:** recibe snapshots/eventos ya saneados por `SecretScrubber`, la configuración `VerifierRules` y el timestamp `now_ms: i64` (vía parámetro o trait `Clock`).
- **Ventajas:** 0 tokens consumidos 24/7, evaluación en microsegundos, cero flakiness en tests y base limpia para la Capa B (pool IA de Fase 5).

## 2. Reglas V1 Alineadas con `config/allowlist.example.json`

| `rule_id` | Condición de activación | Severidad | Condición de limpieza (histéresis) |
| :--- | :--- | :--- | :--- |
| `step_timeout` | Agente `Active` con `(now_ms - updated_at_ms) >= default_step_timeout_seconds * 1000` (ej. `900 s`) | `Warning` | Nuevo evento de progreso o estado terminal (`Completed`/`Stopped`) |
| `consecutive_errors` | `>= max_consecutive_errors` (ej. `3`) eventos/herramientas con error consecutivos sin éxito intermedio | `Warning` | Al menos 1 acción/herramienta exitosa o estado terminal |
| `auth_blocked` | `AgentStatus::BlockedAuth` o señal inequívoca de `401`/`403` / auth expirada | `Critical` | Transición fuera de `BlockedAuth` o estado terminal |
| `stale_lock` | Lock de ejecución vivo con antigüedad `>= stale_lock_minutes` (ej. `45 min`) sin progreso reciente | `Warning` | Lock liberado o progreso nuevo |
| `disallowed_write` | Ruta objetivo de escritura fuera de `allowed_write_dir` (validación canónica CWE-59 reutilizando `policy.rs`) | `Critical` | Alerta persistente hasta ACK humano (`ack_alert`) |
| `disallowed_extension` | Con `enforce_allowed_extensions = true`, escritura en extensión no incluida en `allowed_extensions` (ej. solo `.md`) | `Warning` | Alerta persistente hasta ACK humano (`ack_alert`) |
| `orphan_process` | Proceso OS (`ProcessIdentity`) activo cuyo agente no tiene sesión/actividad asociada en ventana esperada | `Advisory` | Proceso terminado o asociado a sesión |

## 3. Anti-Falsos Positivos: Histéresis, Deduplicación y Acotamiento de Estado

- **Histéresis (evita *flapping*):** cada entrada `(agent_id, rule_id)` mantiene `is_active: bool`, `last_alert_ms: Option<i64>` y contadores locales.
  - Cuando una regla está activa, **no vuelve a emitir** la misma alerta hasta que ocurra la condición de limpieza *y* haya expirado el cooldown (`dedup_cooldown_ms`, p. ej. `300_000 ms` / 5 min).
- **Límite de memoria (estado acotado):** purgar entradas de `(agent_id, rule_id)` para agentes terminados cuya antigüedad supere la ventana de retención (ej. 2 h, alineado con la higiene por defecto del canvas) o aplicar tope máximo LRU para evitar crecimiento sin cota.
- **Reevaluación por tick + por evento:**
  - *Por evento:* `evaluate_event(&mut self, event: &NormalizedEvent, node: &AgentNode, now_ms: i64)`.
  - *Por tick (evaluación periódica):* `evaluate_tick(&mut self, nodes: &[AgentNode], locks: &[LockSnapshot], now_ms: i64)` para detectar `step_timeout`, `stale_lock` y `orphan_process` aunque el agente haya dejado de emitir eventos.

## 4. Contrato para el Widget `VERIFICADOR: ACTIVO`

Exponer un struct serializable ligero (`VerifierStatus`) desde `verifier.rs` para alimentar UI/MCP sin lógica duplicada:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierStatus {
    pub active: bool,
    pub mode: VerifierMode, // DeterministicOnly en V1; preparado para Pool en Fase 5
    pub last_check_ms: i64,
    pub active_rules_count: usize,
    pub active_alerts_count: usize,
    pub current_target: Option<String>, // ej. "step_timeout · worker-1"
}
```

## 5. Snippet Mínimo de Histéresis + Cooldown (Rust puro, 0 deps)

```rust
use std::collections::HashMap;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct AlertKey {
    agent_id: String,
    rule_id: &'static str,
}

#[derive(Default)]
struct RuleLatch {
    active: bool,
    last_emitted_ms: Option<i64>,
}

fn update_latch(
    latches: &mut HashMap<AlertKey, RuleLatch>,
    key: AlertKey,
    triggered: bool,
    cleared: bool,
    now_ms: i64,
    cooldown_ms: i64,
) -> Option<bool> {
    let entry = latches.entry(key).or_default();
    if !entry.active && triggered {
        let allowed = entry
            .last_emitted_ms
            .is_none_or(|prev| now_ms.saturating_sub(prev) >= cooldown_ms);
        if allowed {
            entry.active = true;
            entry.last_emitted_ms = Some(now_ms);
            return Some(true); // Emitir alerta nueva
        }
    } else if entry.active && cleared {
        entry.active = false;
        return Some(false); // Resolver alerta existente
    }
    None
}
```

## 6. Plan de Tests Deterministas

- Disparo exacto en frontera de `default_step_timeout_seconds` y `stale_lock_minutes` (`t = threshold - 1` no dispara; `t = threshold` sí dispara).
- `consecutive_errors`: `2` errores no disparan; `3` disparan; `2` errores + `1` éxito + `2` errores no disparan.
- Supresión de *flapping*: oscilación alrededor del umbral dentro de `cooldown_ms` emite 1 sola alerta.
- Limpieza de memoria (`prune_stale`) elimina estados de agentes terminados viejos sin tocar alertas activas.
- Rechazo de escrituras con extensión no permitida (`.ps1`, `.exe` cuando `allowed_extensions = [".md"]`) y fuera de `allowed_write_dir`.

## 7. Fuentes

- [Diseño de motor determinista de anomalías con histéresis y deduplicación en Rust](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQHsHybcYmGOsg559xS_NWnL9xyy3iRKUs49u4oXjGggrk1vi1M8xa8ctoJhWt3f5OdzDLBx61zC2HXtg77xk3HIXKykAP1_AsEI-f4yk2_1ClQsH5vvlGqMbCOZqyCmTsLY-SLEfMGgomxL8gc=)
- [Evitar falsos positivos con ventanas deslizantes y estado acotado](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQGH7Rs4MHzFCys85or8T5dESZwxI0-iL-4WB6VCCrN5RDXJjwJFcBU19UOxa7iusAhIH4lsAdz2Q1IJ-1P0smuq2YBzufa_lBGS7oAWb5nilEl4sm6bXXWygO9hnlasvg1_rHLkRo7v_1LsLyeyyQ==)
