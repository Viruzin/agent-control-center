---
title: Investigación Fase 2.3 — notify-debouncer-mini y Adaptadores de Logs Reales
type: research
status: active
parent: "[[docs/research/fase-2-3/INDICE]]"
updated: 2026-12-26
tags:
  - investigacion
  - fase-2-3
  - notify
  - ndjson
  - transcript
---

# `notify-debouncer-mini` y Adaptadores de Logs (`headless_ndjson.rs`, `antigravity_transcript.rs`)

Padre: [[docs/research/fase-2-3/INDICE|Índice — Investigación Fase 2.3]]

**Actualizado:** 2026-12-26

## 1. `notify-debouncer-mini` en Windows (`ReadDirectoryChangesW`)

- **Versiones y licencias:** `notify-debouncer-mini 0.8.0` (sobre `notify` v9) y `0.7.0` (sobre `notify` v8), licencia dual **MIT OR Apache-2.0**.
- **Cambio clave en `0.8` (`DebouncedEventBatch`):**
  - `Ok(DebouncedEventBatch::Events(events))`: lote normal con `path` y `kind`.
  - `Ok(DebouncedEventBatch::Rescan)`: emitido inmediatamente cuando el buffer interno de `ReadDirectoryChangesW` se desborda (`ERROR_NOTIFY_ENUM_DIR`, código Win32 `1022` / `0x41B`).
- **Patrón híbrido obligatorio:**
  - El callback de `notify` **nunca** ejecuta I/O ni bloquea: solo invoca `trigger_tx.try_send(())` sobre un `mpsc::channel(32)` acotado.
  - Rescan periódico de respaldo por offset cada `2–3s` ejecutado dentro de `tokio::task::spawn_blocking` (cubre pérdida de eventos y guardados atómicos).

## 2. Esquema Real Verificado — `agy.exe --output-format stream-json` (`*.ndjson`)

Verificado contra `2026-12-25_23-52-08.ndjson` y `run-daily-godot-research.ps1`:

- `{"event":"init","conversation_id":"...","init":{"cwd":"...","tools":[...],"permission_mode":"..."}}`
- `{"event":"step_update","step_update":{"conversation_id":"...","step_index":N,"state":"ACTIVE"|"DONE","step_type":"user_input"|"agent_response"|"tool"|"subagent","tool_name":"...","tool_info":{"name":"...","parameters":{...},"output":"..."},"subagent_info":{"subagents":[{"type_name":"...","role":"...","conversation_id":"...","log_uri":"..."}]},"duration_seconds":...,"usage":{"input_tokens":...,"output_tokens":...,"thinking_tokens":...,"cache_read_tokens":...,"total_tokens":...}}}`
- `{"event":"result","result":{"conversation_id":"...","status":"SUCCESS"|...,"response":"...","duration_seconds":...,"num_turns":...,"usage":{...}}}`
- `running.lock`: contiene el `$PID` en UTF-8; su `LastWriteTime` sirve para `LockSnapshot`.
- `agy usage --json`: expone `command.data.groups[].buckets[]` con `id`, `remaining_fraction` (`0.0..=1.0`) y `reset_time` (RFC 3339).

## 3. Esquema Real Verificado — `transcript.jsonl` y `ConversationService`

Verificado contra `<appDataDir>\brain\<uuid>\.system_generated\logs\transcript.jsonl` y `conversations/SKILL.md`:

- **Campos por línea:** `step_index`, `source`, `type` (`USER_INPUT`, `PLANNER_RESPONSE`, `GENERIC`), `status` (`DONE`, `RUNNING`), `created_at` (RFC 3339), `model`, `input_tokens`, `cache_read_tokens`, `output_tokens`, `tool_calls: [{"name":"...","args":{...}}]`, `content`, `exit_code`.
- **Quirk crítico en `tool_calls[].args`:** algunos valores vienen serializados como string JSON escapado (p. ej. `"Path": "\"C:\\\\...\""` o `"steps": "[...]"`), mientras que otros vienen como valores JSON directos. Usar helper `decode_arg_value`.
- **Enriquecimiento opcional vía `ConversationService`:**
  - Endpoint local: `POST http://$ANTIGRAVITY_LS_ADDRESS/product.v1.ConversationService/{ListConversations,GetConversation}`.
  - Headers: `Content-Type: application/json`, `Connect-Protocol-Version: 1`, `x-antigravity-csrf-token`.
  - Implementar sobre `tokio::net::TcpStream` puro (cero `reqwest`): validar estrictamente loopback (`127.0.0.1`, `[::1]`, `localhost`) anti-SSRF, timeout estricto, límite de lectura `1 MiB` y soporte de `Content-Length` y `Transfer-Encoding: chunked`.

## Fuentes

- Crates / docs: `notify-debouncer-mini` (`0.8.0` / `0.7.0`), `notify`, `ReadDirectoryChangesW` / `ERROR_NOTIFY_ENUM_DIR`.
- Inspección local de fixtures reales (`2026-12-25_23-52-08.ndjson`, `transcript.jsonl`, `conversations/SKILL.md`).
