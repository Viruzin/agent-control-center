---
title: rmcp 3.17 — Proxy MCP stdio con transport-io
type: research
status: active
parent: "[[scout-log]]"
updated: 2026-12-26
tags: [investigacion, scout]
---

# rmcp 3.17 — Proxy MCP stdio con transport-io

Padre: [[scout-log|Scout Log]]

**Versión verificada:** `rmcp = "3.17.0"` (features `server`, `transport-io`, `macros`, `schemars`; spec MCP `2026-07-28`), `schemars = "1.0"`, `tokio-util = "0.7"`.

**Regla / Patrón (Usar X / Evitar Y):**
- Usar `ServerConfig::new(...)` en `ServerHandler::get_info`; evitar `ServerInfo` (deprecado en 3.4.0+, falla con `-D warnings`).
- Usar `rmcp::handler::server::wrapper::Parameters` con `schemars = "1.0"` (JSON Schema 2020-12); evitar `schemars 0.8` y `tool::Parameters`.
- Usar `#[tool_router]` + `#[tool_handler]` para poder añadir recursos `ui://` en Fase 3; evitar `#[tool_router(server_handler)]` si habrá recursos.
- Usar `ServiceExt::serve_with_ct(stdio(), ct)` y `tracing` en `std::io::stderr` sin ANSI; evitar `serve()` sin cancelación y cualquier escritura a `stdout`.

**Snippet mínimo:**
```rust
use rmcp::{
    ErrorData, ServerHandler, ServiceExt,
    handler::server::wrapper::Parameters,
    model::{ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router, transport::io::stdio,
};
use schemars::JsonSchema;
use serde::Deserialize;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Deserialize, JsonSchema)]
struct StatusArgs { agent_id: String }

#[derive(Clone)]
struct McpProxy;

#[tool_router]
impl McpProxy {
    #[tool(description = "Consulta estado de un agente")]
    async fn agent_status(&self, Parameters(a): Parameters<StatusArgs>) -> Result<String, ErrorData> {
        Ok(format!("ok:{}", a.agent_id))
    }
}

#[tool_handler]
impl ServerHandler for McpProxy {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
}

pub async fn run_mcp(ct: CancellationToken) -> Result<(), Box<dyn std::error::Error>> {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
    let running = McpProxy.serve_with_ct(stdio(), ct).await?;
    let _ = running.waiting().await?;
    Ok(())
}
```

**Trampas conocidas:**
- **Cierre en Windows con `stdin`:** `tokio::io::stdin()` usa `spawn_blocking`; cancelar `ct` cierra la sesión MCP, pero la lectura bloqueante puede retener el drop del runtime si el host no cierra el pipe `stdin`.
- **Desajuste de `schemars`:** mezclar `schemars 0.8` con `rmcp 3.x` rompe el trait `JsonSchema` de `#[tool]`.
- **Corrupción JSON-RPC 2.0:** cualquier `println!` o escape ANSI en `stdout` invalida el framing `stdio`.
