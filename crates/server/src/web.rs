#![forbid(unsafe_code)]

//! Hardened local HTTP and WebSocket server (`axum 0.8` + `tower-http 0.6`).
//!
//! Binds strictly to `127.0.0.1`, validates `Host` (DNS Rebinding) and `Origin` (CSWSH)
//! returning `403`, exchanges single-use 30s nonces at `/auth` for `HttpOnly; SameSite=Strict`
//! cookies, and checks session cookie + `Origin` before upgrading `/ws`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use acc_core::model::CanvasNodeState;
use acc_core::store::HistoryCursor;
use axum::Json;
use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, COOKIE, HOST, LOCATION, ORIGIN, SET_COOKIE,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::broadcast::error::RecvError;
use tokio_util::sync::CancellationToken;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tracing::{debug, info};

use crate::config::ServerError;
use crate::service::DaemonService;

/// Cookie name holding the CSPRNG session token.
pub const SESSION_COOKIE_NAME: &str = "acc_session";
/// Hard HTTP request body limit (256 KiB).
pub const MAX_HTTP_BODY_BYTES: usize = 256 * 1024;
/// Per-request HTTP timeout.
pub const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Shared state passed to `axum` handlers and security middleware.
#[derive(Clone)]
pub struct WebState {
    /// Core daemon service.
    pub service: Arc<DaemonService>,
    /// Actual bound loopback TCP port (used for exact `Host` and `Origin` checks).
    pub port: u16,
    /// Graceful shutdown signal shared with active WebSocket tasks.
    pub cancel: CancellationToken,
}

#[derive(Debug, Deserialize)]
struct AuthQuery {
    nonce: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct StateQuery {
    since_seq: Option<u64>,
    limit: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HistoryQuery {
    cursor_updated_at_ms: Option<i64>,
    cursor_id: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct LimitQuery {
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct TimelineQuery {
    agent_id: String,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct SubagentsQuery {
    parent_id: String,
}

#[derive(Debug, Deserialize)]
struct StopRequest {
    agent_id: String,
    reason: String,
}

#[derive(Debug, Deserialize)]
struct LaunchRequest {
    task_id: String,
}

#[derive(Debug, Deserialize)]
struct AckRequest {
    alert_id: String,
}

#[derive(Debug, Deserialize)]
struct CanvasRequest {
    nodes: Vec<CanvasNodeState>,
}

/// Binds strictly to `127.0.0.1:<port>` (never `0.0.0.0`).
pub async fn bind_loopback_listener(port: u16) -> Result<TcpListener, ServerError> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpListener::bind(addr)
        .await
        .map_err(|err| ServerError::Io(format!("bind {addr}: {err}")))
}

/// Builds the hardened `axum` router with body limit, timeout, and `Host`/`Origin` middleware.
pub fn build_web_router(state: WebState) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/favicon.ico", get(favicon_handler))
        .route("/auth", get(auth_handler))
        .route("/api/health", get(health_handler))
        .route("/api/state", get(state_handler))
        .route("/api/history", get(history_handler))
        .route("/api/audit", get(audit_handler))
        .route("/api/timeline", get(timeline_handler))
        .route("/api/subagents", get(subagents_handler))
        .route("/api/actions/stop", post(stop_handler))
        .route("/api/actions/launch", post(launch_handler))
        .route("/api/actions/ack", post(ack_handler))
        .route("/api/canvas", post(canvas_handler))
        .route("/ws", get(ws_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers_middleware,
        ))
        .layer(RequestBodyLimitLayer::new(MAX_HTTP_BODY_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            HTTP_REQUEST_TIMEOUT,
        ))
        .with_state(state)
}

/// Serves HTTP/WebSocket traffic until `state.cancel` is cancelled.
pub async fn serve_web(listener: TcpListener, state: WebState) -> Result<(), ServerError> {
    let cancel = state.cancel.clone();
    let port = state.port;
    let app = build_web_router(state);
    info!(bind = %format!("127.0.0.1:{port}"), "web server listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(cancel.cancelled_owned())
        .await
        .map_err(|err| ServerError::Io(format!("axum serve error: {err}")))
}

fn is_allowed_host(host: &str, port: u16) -> bool {
    let expected_ip = format!("127.0.0.1:{port}");
    let expected_local = format!("localhost:{port}");
    host.eq_ignore_ascii_case(&expected_ip) || host.eq_ignore_ascii_case(&expected_local)
}

fn is_allowed_origin(origin: &str, port: u16) -> bool {
    let expected_ip = format!("http://127.0.0.1:{port}");
    let expected_local = format!("http://localhost:{port}");
    origin.eq_ignore_ascii_case(&expected_ip) || origin.eq_ignore_ascii_case(&expected_local)
}

fn is_mutating_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

async fn security_headers_middleware(
    State(state): State<WebState>,
    req: Request,
    next: Next,
) -> Response {
    let headers = req.headers();
    let host = match headers.get(HOST).and_then(|v| v.to_str().ok()) {
        Some(h) if is_allowed_host(h, state.port) => h,
        _ => {
            return (
                StatusCode::FORBIDDEN,
                "Forbidden: invalid or missing Host header",
            )
                .into_response();
        }
    };
    let _ = host;

    let is_ws_path = req.uri().path() == "/ws";
    let requires_origin = is_mutating_method(req.method()) || is_ws_path;

    match headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {
        Some(origin) if is_allowed_origin(origin, state.port) => {}
        Some(_) => {
            return (
                StatusCode::FORBIDDEN,
                "Forbidden: unauthorized Origin header",
            )
                .into_response();
        }
        None if requires_origin => {
            return (StatusCode::FORBIDDEN, "Forbidden: missing Origin header").into_response();
        }
        None => {}
    }

    let mut response = next.run(req).await;
    let res_headers = response.headers_mut();
    res_headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    res_headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    res_headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    res_headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));

    let is_html = res_headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("text/html"));
    if is_html && !res_headers.contains_key(CONTENT_SECURITY_POLICY) {
        let csp = format!(
            "default-src 'none'; style-src 'unsafe-inline'; connect-src 'self' ws://127.0.0.1:{} ws://localhost:{}; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
            state.port, state.port
        );
        if let Ok(val) = HeaderValue::from_str(&csp) {
            res_headers.insert(CONTENT_SECURITY_POLICY, val);
        }
    }

    response
}

/// Extracts the named cookie value from a raw `Cookie` header.
#[must_use]
pub fn extract_cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for value in headers.get_all(COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == name
            {
                return Some(v.trim());
            }
        }
    }
    None
}

fn has_valid_session(state: &WebState, headers: &HeaderMap) -> bool {
    extract_cookie_value(headers, SESSION_COOKIE_NAME)
        .is_some_and(|token| state.service.auth().verify_session_token(token))
}

async fn auth_handler(State(state): State<WebState>, Query(query): Query<AuthQuery>) -> Response {
    let Some(nonce) = query.nonce else {
        return (StatusCode::UNAUTHORIZED, "Missing authentication nonce").into_response();
    };
    let now_ms = state.service.now_ms();
    let Some(session_token) = state.service.auth().consume_nonce(&nonce, now_ms) else {
        return (
            StatusCode::UNAUTHORIZED,
            "Invalid, expired, or already-used authentication nonce",
        )
            .into_response();
    };

    let cookie = format!(
        "{SESSION_COOKIE_NAME}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800",
        session_token.as_str()
    );
    let Ok(cookie_val) = HeaderValue::from_str(&cookie) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Cookie encoding error").into_response();
    };

    let mut headers = HeaderMap::new();
    headers.insert(SET_COOKIE, cookie_val);
    headers.insert(LOCATION, HeaderValue::from_static("/"));
    (StatusCode::SEE_OTHER, headers, "Authenticated").into_response()
}

async fn index_handler(State(state): State<WebState>, headers: HeaderMap) -> Response {
    if !has_valid_session(&state, &headers) {
        return Html(UNLOCK_SCREEN_HTML).into_response();
    }

    let Ok(nonce_bytes) = crate::config::random_token_32() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to generate CSP nonce",
        )
            .into_response();
    };
    let nonce = crate::config::encode_hex_secret(nonce_bytes.as_ref());
    let html = crate::EMBEDDED_UI_HTML.replacen(
        "<script type=\"module\">",
        &format!("<script type=\"module\" nonce=\"{}\">", nonce.as_str()),
        1,
    );
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{}'; style-src 'unsafe-inline'; connect-src 'self' ws://127.0.0.1:{} ws://localhost:{}; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        nonce.as_str(),
        state.port,
        state.port
    );
    let mut response = Html(html).into_response();
    if let Ok(val) = HeaderValue::from_str(&csp) {
        response.headers_mut().insert(CONTENT_SECURITY_POLICY, val);
    }
    response
}

async fn health_handler() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

async fn favicon_handler() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn state_handler(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(query): Query<StateQuery>,
) -> Response {
    if !has_valid_session(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    match state
        .service
        .app_poll_state(query.since_seq.unwrap_or(0), query.limit.unwrap_or(100))
        .await
    {
        Ok(snapshot) => Json(snapshot).into_response(),
        Err(err) => error_response(err),
    }
}

async fn history_handler(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(query): Query<HistoryQuery>,
) -> Response {
    if !has_valid_session(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    let cursor = match (query.cursor_updated_at_ms, query.cursor_id) {
        (Some(updated_at_ms), Some(id)) => Some(HistoryCursor { updated_at_ms, id }),
        _ => None,
    };
    match state
        .service
        .get_history(cursor, query.limit.unwrap_or(100))
        .await
    {
        Ok(items) => Json(items).into_response(),
        Err(err) => error_response(err),
    }
}

async fn audit_handler(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(query): Query<LimitQuery>,
) -> Response {
    if !has_valid_session(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    match state
        .service
        .app_get_audit_log(query.limit.unwrap_or(100))
        .await
    {
        Ok(entries) => Json(entries).into_response(),
        Err(err) => error_response(err),
    }
}

async fn timeline_handler(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(query): Query<TimelineQuery>,
) -> Response {
    if !has_valid_session(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    match state
        .service
        .get_timeline(&query.agent_id, query.limit.unwrap_or(50))
        .await
    {
        Ok(events) => Json(events).into_response(),
        Err(err) => error_response(err),
    }
}

async fn subagents_handler(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(query): Query<SubagentsQuery>,
) -> Response {
    if !has_valid_session(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    match state.service.get_subagents(&query.parent_id).await {
        Ok(items) => Json(items).into_response(),
        Err(err) => error_response(err),
    }
}

async fn stop_handler(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(payload): Json<StopRequest>,
) -> Response {
    if !has_valid_session(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    match state
        .service
        .stop_agent("human-ui", &payload.agent_id, &payload.reason)
        .await
    {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn launch_handler(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(payload): Json<LaunchRequest>,
) -> Response {
    if !has_valid_session(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    match state
        .service
        .launch_allowed_task("human-ui", &payload.task_id)
        .await
    {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn ack_handler(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(payload): Json<AckRequest>,
) -> Response {
    if !has_valid_session(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    match state.service.ack_alert("human-ui", &payload.alert_id).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn canvas_handler(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(payload): Json<CanvasRequest>,
) -> Response {
    if !has_valid_session(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    match state
        .service
        .app_update_canvas_layout("human-ui", payload.nodes)
        .await
    {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn ws_handler(
    State(state): State<WebState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    // Double-check Origin and session cookie strictly BEFORE calling `on_upgrade`.
    match headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {
        Some(origin) if is_allowed_origin(origin, state.port) => {}
        _ => {
            return (StatusCode::FORBIDDEN, "Forbidden: invalid WebSocket Origin").into_response();
        }
    }
    if !has_valid_session(&state, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            "Unauthorized WebSocket connection",
        )
            .into_response();
    }

    ws.max_message_size(16 * 1024)
        .on_upgrade(move |socket| handle_ws_client(socket, state))
}

async fn handle_ws_client(mut socket: WebSocket, state: WebState) {
    let mut rx = state.service.store().subscribe();

    if let Ok(snapshot) = state.service.app_poll_state(0, 100).await
        && let Ok(text) = serde_json::to_string(&json!({ "type": "snapshot", "data": snapshot }))
        && socket.send(Message::Text(text.into())).await.is_err()
    {
        return;
    }

    loop {
        tokio::select! {
            () = state.cancel.cancelled() => {
                let _ = socket.send(Message::Close(None)).await;
                break;
            }
            ev = rx.recv() => match ev {
                Ok(event) => {
                    if let Ok(text) = serde_json::to_string(&json!({ "type": "event", "data": event }))
                        && socket.send(Message::Text(text.into())).await.is_err()
                    {
                        break;
                    }
                }
                Err(RecvError::Lagged(skipped)) => {
                    let msg = json!({ "type": "resync", "skipped": skipped });
                    if let Ok(text) = serde_json::to_string(&msg)
                        && socket.send(Message::Text(text.into())).await.is_err()
                    {
                        break;
                    }
                }
                Err(RecvError::Closed) => break,
            },
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Ping(payload))) => {
                    if socket.send(Message::Pong(payload)).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                    debug!("WebSocket client disconnected");
                    break;
                }
                Some(Ok(_)) => {}
            }
        }
    }
}

fn error_response(err: ServerError) -> Response {
    let status = match err {
        ServerError::Policy(_) | ServerError::Security(_) => StatusCode::FORBIDDEN,
        ServerError::NotFound(_) => StatusCode::NOT_FOUND,
        ServerError::Config(_) | ServerError::Cli(_) => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": err.to_string() }))).into_response()
}

const UNLOCK_SCREEN_HTML: &str = r#"<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>Agent Control Center — Bloqueado</title>
<style>
  body { margin:0; font-family:system-ui,sans-serif; background:#0b1017; color:#e5ecf5; display:grid; place-items:center; min-height:100vh; }
  main { max-width:460px; padding:24px; border:1px solid #263244; border-radius:12px; background:#121a26; }
  code { display:block; margin-top:12px; padding:10px; background:#0a0f16; border-radius:8px; color:#7dd3fc; }
</style>
</head>
<body>
<main>
  <h1>Sesion local requerida</h1>
  <p>Este panel requiere una cookie de sesion emitida mediante nonce efimero de un solo uso.</p>
  <code>agent-control-center.exe --open</code>
</main>
</body>
</html>"#;
