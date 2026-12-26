---
title: Investigación Fase 2.4 — Endurecimiento HTTP/WS con axum 0.8
type: research
status: active
parent: "[[docs/research/fase-2-4/INDICE]]"
updated: 2026-12-26
tags:
  - investigacion
  - fase-2-4
  - axum
  - seguridad
---

# Endurecimiento HTTP y WebSocket (`crates/server/src/web.rs`)

Padre: [[docs/research/fase-2-4/INDICE|Índice — Investigación Fase 2.4]]

**Actualizado:** 2026-12-26

## 1. Dependencias y Licencias

- `axum = { version = "0.8", features = ["ws"] }` (MIT, MSRV compatible con `1.89`).
- `tower-http = { version = "0.6", features = ["limit", "timeout"] }` (MIT).
- `subtle = "2.6"` (BSD-3-Clause) — `ConstantTimeEq::ct_eq` para tokens/nonces.
- `zeroize = "1.9"` (MIT/Apache-2.0) — `Zeroizing<[u8; 32]>` en memoria.
- `tracing-subscriber = { version = "0.3", default-features = false, features = ["fmt", "env-filter"] }` (MIT) — salida exclusiva a `stderr`, `with_ansi(false)`.

## 2. Capas Anti-DNS Rebinding, Anti-CSWSH y DoS

- Bind estricto en `127.0.0.1:<port>` (prohibido `0.0.0.0`).
- Aplicar `RequestBodyLimitLayer::new(...)` y `TimeoutLayer::new(...)`.
- Middleware `axum::middleware::from_fn`: importar **`axum::extract::Request`** (no `axum::http::Request`, quirk de Axum 0.8).
- Validar header `Host` contra `127.0.0.1:<port>` / `localhost:<port>` y header `Origin` en toda petición mutante y en el handshake `/ws`; rechazar discrepancias con `403`.

## 3. Autenticación `--open` (Nonce → Cookie) y Cierre Ordenado

- `getrandom` genera token de sesión y nonces de un solo uso (TTL `30s`) envueltos en `Zeroizing`.
- `GET /auth?nonce=...`: valida y consume en tiempo constante (`ct_eq`), emite cookie `HttpOnly; SameSite=Strict` y responde `303 See Other` → `/`. Sin cookie válida, `/` sirve pantalla local de desbloqueo.
- `/ws`: comprobar cookie y `Origin` **antes** de llamar `ws.on_upgrade(...)`.
- Cierre limpio con `axum::serve(listener, app).with_graceful_shutdown(cancel.cancelled_owned())`.

## Fuentes

- Crates.io / Docs.rs: `axum 0.8`, `tower-http 0.6`, `subtle 2.6`, `zeroize 1.9`, `tracing-subscriber 0.3`.
