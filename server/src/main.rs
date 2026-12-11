//! Vuln Watch HTTP server (Step 8): a thin Axum JSON API over
//! `vulnwatch-core`. All logic lives in core; this crate only
//! translates HTTP <-> core calls, plus the browser-attack defenses
//! an unauthenticated localhost API needs.
//!
//! Concepts used here, briefly:
//! - **Extractors**: Axum pulls typed pieces out of a request as
//!   handler arguments — `State` (shared app state), `Path` (URL
//!   parameters like `/{id}`), `Query` (`?status=...`), `Json`
//!   (deserialized body), `Extension` (middleware-provided values).
//!   If an extractor fails (bad JSON, unparseable id), Axum answers
//!   400/415/422 itself before the handler runs.
//! - **Shared state**: handlers get `State<AppState>`; Axum clones
//!   the (cheap, Arc-backed) state per request. The sync mutex is an
//!   `Arc<Mutex<()>>` so every clone guards the SAME lock.
//! - **Layers/middleware**: Tower layers wrap the router. Here, from
//!   outermost in: the Host allow-list, the 16 KiB body limit, then
//!   per-route JSON Content-Type checks and a 30 s timeout on every
//!   route except sync. There is deliberately NO CORS layer.
//!
//! Browser-attack defenses (this API has no auth):
//! - **Host allow-list** defeats DNS rebinding: an attacker's domain
//!   may resolve to 127.0.0.1 in the victim's browser, but the
//!   browser then sends that domain as the Host header, which we
//!   reject — only `127.0.0.1:<port>` / `localhost:<port>` pass.
//! - **JSON Content-Type required** on body-carrying requests
//!   defeats cross-site "simple requests": a malicious page can
//!   only send simple requests (form/text types) without a CORS
//!   preflight, and with no CORS layer the preflight for
//!   `application/json` can never succeed — so cross-origin pages
//!   cannot make our mutating endpoints accept a body at all.
//! - **No CORS layer** means no cross-origin page can read any
//!   response (and, combined with the above, cannot even send a
//!   well-formed write request).

use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Extension, Path as PathParam, Query, Request, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tower_http::timeout::TimeoutLayer;
use vulnwatch_core::db::{self, MatchStatusFilter};
use vulnwatch_core::error::AppError;
use vulnwatch_core::models::{Asset, Match, MatchDetail, MatchStatus, NewAsset};
// F-11: pool/client types come from core's re-exports (no direct
// sqlx/reqwest deps here).
use vulnwatch_core::{kev, matcher, Client, SqlitePool};

/// Request body cap for every route (assets/patches are tiny JSON).
const MAX_BODY_BYTES: usize = 16 * 1024;

/// Timeout for every route except sync (a sync legitimately takes
/// minutes; everything else should answer in well under 30 s).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------

struct Config {
    database_url: String,
    /// Human-readable absolute path (or "in-memory database") for logs.
    resolved_db_path: String,
    bind_addr: SocketAddr,
}

impl Config {
    /// Read `.env` values (already loaded by dotenvy in `main`) with
    /// local defaults: `DATABASE_URL=sqlite://vulnwatch.db`,
    /// `BIND_ADDR=127.0.0.1:3000`.
    fn from_env() -> Result<Self, String> {
        let database_url =
            std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://vulnwatch.db".to_string());
        let bind_raw = std::env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:3000".to_string());
        let bind_addr: SocketAddr = bind_raw
            .parse()
            .map_err(|e| format!("invalid BIND_ADDR '{bind_raw}': {e}"))?;
        Ok(Config {
            resolved_db_path: resolved_db_path(&database_url),
            database_url,
            bind_addr,
        })
    }
}

/// The database path a `sqlite:` URL points at, made absolute for
/// the startup log (so "which file did it open?" is never a guessing
/// game). Handles `sqlite://rel.db`, `sqlite:///abs.db`, `sqlite:rel.db`,
/// and drops any `?mode=...` query part.
fn resolved_db_path(database_url: &str) -> String {
    if database_url == "sqlite::memory:" {
        return "in-memory database".to_string();
    }
    let after_scheme = database_url
        .strip_prefix("sqlite://")
        .or_else(|| database_url.strip_prefix("sqlite:"))
        .unwrap_or(database_url);
    let file_part = after_scheme.split('?').next().unwrap_or(after_scheme);
    let path = Path::new(file_part);
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| Path::new(".").to_path_buf())
            .join(path)
    };
    absolute.display().to_string()
}

// ---------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------

/// Everything handlers share. `Clone` is cheap: the pool, the HTTP
/// client, and the `Arc` are all internally reference-counted
/// handles to shared objects. The sync lock MUST be shared this way
/// — cloning a bare Mutex would create a separate lock per clone
/// and the "one sync at a time" guarantee would evaporate. This is
/// also a `tokio::sync::Mutex` (async-aware): a `std` mutex held
/// across `.await` would block the executor thread.
#[derive(Clone)]
struct AppState {
    pool: SqlitePool,
    client: Client,
    sync_lock: Arc<tokio::sync::Mutex<()>>,
}

// ---------------------------------------------------------------------
// Error translation (core AppError -> HTTP)
// ---------------------------------------------------------------------

/// JSON error body used for every error this server originates:
/// `{"error": "..."}`. Nothing else is ever added to it.
#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

/// Newtype wrapper around core's `AppError`.
///
/// Why the wrapper exists — Rust's **orphan rule**: you may only
/// implement a trait for a type when the trait OR the type is local
/// to your crate. `IntoResponse` (axum) and `AppError`
/// (vulnwatch-core) are both foreign to this server crate, so
/// `impl IntoResponse for AppError` here would be illegal (and
/// putting the impl in core would drag axum into the HTTP-agnostic
/// library). Wrapping `AppError` in a server-local newtype makes
/// the impl legal — the wrapper's whole job is this translation.
struct ApiError(AppError);

impl From<AppError> for ApiError {
    /// This one-liner is what lets handlers use `?` on core calls
    /// (`db::create_asset(...).await?`) and return
    /// `Result<_, ApiError>` without manual mapping at every site.
    fn from(err: AppError) -> Self {
        ApiError(err)
    }
}

impl IntoResponse for ApiError {
    /// Mapping: Validation -> 400 (the duplicate-asset Validation,
    /// distinguished via core's named constant -> 409), NotFound ->
    /// 404, everything else -> 500 with a GENERIC message. The real
    /// cause of a 500 is logged with tracing for the operator and
    /// NEVER sent to the client — database/SQL/network details
    /// (driver messages, paths) stay on the server side.
    fn into_response(self) -> Response {
        match &self.0 {
            AppError::Validation(msg) if msg == db::DUPLICATE_ASSET_MESSAGE => {
                error_response(StatusCode::CONFLICT, msg)
            }
            AppError::Validation(msg) => error_response(StatusCode::BAD_REQUEST, msg),
            AppError::NotFound(msg) => error_response(StatusCode::NOT_FOUND, msg),
            other => {
                tracing::error!(error = %other, "request failed with internal error");
                error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
            }
        }
    }
}

/// Short generic client-facing message per status (VW-04): used for
/// extractor rejections and other non-JSON error responses so clients
/// see `{"error": "..."}` with no serde/driver internals, at the same
/// status code Axum would have produced.
fn generic_error_message(status: StatusCode) -> &'static str {
    match status {
        StatusCode::BAD_REQUEST => "invalid request",
        StatusCode::NOT_FOUND => "not found",
        StatusCode::METHOD_NOT_ALLOWED => "method not allowed",
        StatusCode::REQUEST_TIMEOUT => "request timeout",
        StatusCode::PAYLOAD_TOO_LARGE => "request body too large",
        StatusCode::UNSUPPORTED_MEDIA_TYPE => "Content-Type must be application/json",
        StatusCode::UNPROCESSABLE_ENTITY => "invalid request body",
        _ => "request failed",
    }
}

fn error_response(status: StatusCode, message: &str) -> Response {
    (
        status,
        Json(ErrorBody {
            error: message.to_string(),
        }),
    )
        .into_response()
}

// ---------------------------------------------------------------------
// Middleware: Host allow-list + JSON Content-Type
// ---------------------------------------------------------------------

/// Host values we accept, carried through the app as an `Extension`.
/// Built from the configured bind port at startup.
#[derive(Debug, Clone)]
struct AllowedHosts(Vec<String>);

/// Reject any request whose Host header is not loopback-with-our-port
/// (see the module docs on DNS rebinding). Missing/garbled Host ->
/// 400; present-but-wrong Host -> 403.
async fn require_local_host(
    Extension(allowed): Extension<AllowedHosts>,
    request: Request,
    next: Next,
) -> Response {
    let host = request
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    match host {
        None => error_response(StatusCode::BAD_REQUEST, "missing Host header"),
        Some(host) if allowed.0.iter().any(|a| a.eq_ignore_ascii_case(host)) => {
            next.run(request).await
        }
        Some(_) => error_response(StatusCode::FORBIDDEN, "Host header not allowed"),
    }
}

/// Require `Content-Type: application/json` on body-carrying methods
/// (POST/PUT/PATCH). Parameters like `; charset=utf-8` are fine.
/// Applied to every route that takes a body — including sync, whose
/// frontend sends a `{}` body solely to carry this header (VW-01:
/// a cross-site simple request cannot send `application/json`
/// without a CORS preflight, and there is no CORS layer).
/// GET/DELETE pass through untouched.
/// True when Content-Type is application/json (parameters allowed).
/// Shared by the request guard and the error normalizer (F-12).
fn is_json_content_type(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        })
}

async fn require_json_content_type(request: Request, next: Next) -> Response {
    if matches!(
        *request.method(),
        Method::POST | Method::PUT | Method::PATCH
    ) && !is_json_content_type(request.headers())
    {
        return error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/json",
        );
    }
    next.run(request).await
}

/// VW-04 error-contract normalization: Axum's own extractor rejections
/// (malformed JSON 400, missing/invalid fields 422, bad query/path params
/// 400, oversized body 413), the timeout layer's empty 408, and the
/// router's empty 404/405 are plain-text or empty responses whose bodies
/// can embed serde internals ("missing field `ecosystem` at line 1…").
/// Replace any non-JSON error response's body with a generic
/// `{"error": "..."}` at the SAME status, preserving headers such as
/// `Allow` (405). Successful and already-JSON responses pass through
/// untouched (body never consumed). Sits inside the Host middleware and
/// outside the body-limit/router layers, so nothing client-reachable
/// produces a non-JSON error.
async fn jsonify_error_responses(request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    let status = response.status();
    if status.is_success() || status.is_redirection() {
        return response;
    }
    if is_json_content_type(response.headers()) {
        return response;
    }

    let (mut parts, _body) = response.into_parts();
    // The original body is dropped unread with `_body` at scope end —
    // that is the point: no serde text, field names, or line/column
    // internals reach the client (F-12: no need to buffer-discard it).
    parts
        .headers
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    parts.headers.remove(CONTENT_LENGTH);
    let bytes = serde_json::to_vec(&ErrorBody {
        error: generic_error_message(status).to_string(),
    })
    .unwrap_or_default();
    Response::from_parts(parts, axum::body::Body::from(bytes))
}

// ---------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------

/// Build the full application router for a state + bind address
/// (the port feeds the Host allow-list). `main` and the tests both
/// use this, so tests exercise the exact production stack.
fn build_router(state: AppState, bind_addr: SocketAddr) -> Router {
    build_router_with_timeout(state, bind_addr, REQUEST_TIMEOUT)
}

/// R-06d: `build_router` with an injectable per-route timeout, so the
/// 408 integration test can use milliseconds instead of waiting 30 s.
fn build_router_with_timeout(state: AppState, bind_addr: SocketAddr, timeout: Duration) -> Router {
    let allowed_hosts = AllowedHosts(vec![
        format!("127.0.0.1:{}", bind_addr.port()),
        format!("localhost:{}", bind_addr.port()),
        // F-07: IPv6 loopback browsers send Host: [::1]:<port>.
        format!("[::1]:{}", bind_addr.port()),
    ]);

    // Every route EXCEPT sync: 30 s timeout via a tower-http layer
    // (it answers 408 itself, so no error-handling layer is needed).
    // Body-carrying routes additionally get the Content-Type guard
    // as a method-router layer inside the route.
    let guarded = Router::new()
        .route(
            "/api/assets",
            get(list_assets)
                .post(create_asset)
                .layer(middleware::from_fn(require_json_content_type)),
        )
        .route(
            "/api/assets/{id}",
            put(update_asset)
                .delete(delete_asset)
                .layer(middleware::from_fn(require_json_content_type)),
        )
        .route("/api/assets/{id}/matches", get(list_asset_matches))
        .route("/api/matches", get(list_matches_handler))
        .route(
            "/api/matches/{id}",
            patch(patch_match).layer(middleware::from_fn(require_json_content_type)),
        )
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            timeout,
        ));

    // Sync sits OUTSIDE the guarded router only so the 30 s timeout layer
    // does not apply to it — it DOES get the JSON Content-Type guard
    // (VW-01): the frontend sends a `{}` body, and a cross-origin simple
    // request cannot set `application/json` without a preflight that
    // this server (no CORS layer) will never approve.
    Router::new()
        .merge(guarded)
        .route(
            "/api/sync",
            post(sync).layer(middleware::from_fn(require_json_content_type)),
        )
        // Extractor-level body cap (Json payloads larger than this
        // are rejected with 413 before a handler runs).
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        // VW-04: normalize any non-JSON error response from inside
        // (extractor rejections, timeout 408, router 404/405) into a
        // generic {"error": ...} body at the same status.
        .layer(middleware::from_fn(jsonify_error_responses))
        // Host check is the outermost middleware: a rebound/foreign
        // Host is rejected before anything else looks at the request.
        // The Extension layer is applied after it so it wraps it —
        // requests pass Extension first (which stamps the allow-list
        // onto the request), then the Host middleware reads it.
        .layer(middleware::from_fn(require_local_host))
        .layer(Extension(allowed_hosts))
        .with_state(state)
}

// ---------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------

async fn list_assets(State(state): State<AppState>) -> Result<Json<Vec<Asset>>, ApiError> {
    Ok(Json(db::list_assets(&state.pool).await?))
}

async fn create_asset(
    State(state): State<AppState>,
    Json(payload): Json<NewAsset>,
) -> Result<(StatusCode, Json<Asset>), ApiError> {
    let created = db::create_asset(&state.pool, &payload).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn update_asset(
    State(state): State<AppState>,
    PathParam(id): PathParam<i64>,
    Json(payload): Json<NewAsset>,
) -> Result<Json<Asset>, ApiError> {
    Ok(Json(db::update_asset(&state.pool, id, &payload).await?))
}

async fn delete_asset(
    State(state): State<AppState>,
    PathParam(id): PathParam<i64>,
) -> Result<StatusCode, ApiError> {
    db::delete_asset(&state.pool, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Query parameters for `GET /api/matches`. Both optional:
/// no `status` -> Active only (hides fixed/ignored), no `asset_id`
/// -> all assets.
#[derive(Debug, Deserialize)]
struct MatchListQuery {
    status: Option<String>,
    asset_id: Option<i64>,
}

/// Parse the optional `?status=` value into a core filter. An
/// unrecognized value is a 400 with a generic message (the supplied
/// value is deliberately not echoed back).
fn status_filter(raw: Option<&str>) -> Result<MatchStatusFilter, ApiError> {
    match raw {
        None => Ok(MatchStatusFilter::Active),
        // VW-10: `all` is every status (core's MatchStatusFilter::All),
        // so the frontend's All view is one request, not four merged.
        Some(s) if s.trim() == "all" => Ok(MatchStatusFilter::All),
        Some(s) => MatchStatus::from_str(s.trim())
            .map(MatchStatusFilter::Only)
            .map_err(|_| {
                ApiError(AppError::Validation(
                    "unknown status (expected one of: all, new, acknowledged, ignored, fixed)"
                        .to_string(),
                ))
            }),
    }
}

async fn list_matches_handler(
    State(state): State<AppState>,
    Query(query): Query<MatchListQuery>,
) -> Result<Json<Vec<MatchDetail>>, ApiError> {
    let filter = status_filter(query.status.as_deref())?;
    let matches = db::list_matches(&state.pool, query.asset_id, filter).await?;
    Ok(Json(matches))
}

async fn list_asset_matches(
    State(state): State<AppState>,
    PathParam(id): PathParam<i64>,
) -> Result<Json<Vec<MatchDetail>>, ApiError> {
    // 404 for a nonexistent asset (rather than a misleading empty
    // list), then the same Active-only view as /api/matches.
    db::get_asset(&state.pool, id).await?;
    let matches = db::list_matches(&state.pool, Some(id), MatchStatusFilter::Active).await?;
    Ok(Json(matches))
}

/// PATCH body: `{"status": "acknowledged"}`.
#[derive(Debug, Deserialize)]
struct PatchMatchStatus {
    status: String,
}

async fn patch_match(
    State(state): State<AppState>,
    PathParam(id): PathParam<i64>,
    Json(payload): Json<PatchMatchStatus>,
) -> Result<Json<Match>, ApiError> {
    let status = MatchStatus::from_str(payload.status.trim()).map_err(|_| {
        ApiError(AppError::Validation(
            "unknown status (expected one of: new, acknowledged, ignored)".to_string(),
        ))
    })?;
    // `fixed` is sync-owned state (set when a vuln vanishes from
    // OSV), never a client choice — reject it here even though it
    // parses fine as a MatchStatus.
    if status == MatchStatus::Fixed {
        return Err(ApiError(AppError::Validation(
            "status 'fixed' cannot be set via the API; it is set by sync".to_string(),
        )));
    }
    // VW-05: `fixed` is sync-owned in the other direction too. The refusal
    // lives in the UPDATE itself (db::update_match_status guards on status),
    // so a sync fixing the match between any earlier read and this write
    // cannot be raced. Unknown id -> 404; fixed -> 400, both from db.
    let updated = db::update_match_status(&state.pool, id, status).await?;
    Ok(Json(updated))
}

/// POST /api/sync — run a full sync and return its report.
///
/// `try_lock` (not `lock`) so a second call while one is running
/// gets an immediate 409 instead of queueing. The sync itself runs
/// in a spawned task and we await its JoinHandle: if the client
/// disconnects, the handler future is dropped but the spawned task
/// is owned by the runtime and runs to completion — a half-applied
/// sync is impossible (apply is transactional per asset anyway).
/// The lock guard is MOVED into the task so the lock stays held
/// until the sync finishes, even if this handler goes away. No
/// timeout layer wraps this route (see build_router).
///
/// The `{}` JSON body the frontend sends is extracted as a `Value`
/// (contents ignored) purely so malformed/oversized bodies are
/// rejected here with a generic JSON error (VW-04) instead of being
/// silently ignored — extraction runs before the handler body, so a
/// malformed body is 400 even while another sync holds the lock.
async fn sync(
    State(state): State<AppState>,
    payload: Result<Json<serde_json::Value>, JsonRejection>,
) -> Response {
    if let Err(rej) = payload {
        let status = rej.status();
        return error_response(status, generic_error_message(status));
    }
    let guard = match state.sync_lock.clone().try_lock_owned() {
        Ok(guard) => guard,
        Err(_) => return error_response(StatusCode::CONFLICT, "a sync is already running"),
    };
    let pool = state.pool.clone();
    let client = state.client.clone();
    let join = tokio::spawn(async move {
        let _guard = guard; // held for the whole sync, inside the task
        matcher::sync_all(&pool, &client).await
    });
    match join.await {
        Ok(report) => Json(report).into_response(),
        Err(e) => {
            // A panicked sync task: log the real cause, generic 500.
            tracing::error!(error = %e, "sync task failed");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
        }
    }
}

// ---------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------

/// F-12: resolve when the process gets SIGINT (Ctrl+C) or SIGTERM
/// (e.g. `stop.sh`, systemd), so `axum::serve` stops accepting new
/// connections and lets in-flight handlers finish instead of the
/// process dying mid-request.
async fn shutdown_signal() {
    // R-01: no expect() in production code (README contract). A failed
    // handler registration must neither panic nor resolve the select!
    // early — that branch just never fires (pending forever).
    let ctrl_c = async {
        match tokio::signal::ctrl_c().await {
            Ok(()) => tracing::info!("shutdown signal (Ctrl+C) received"),
            Err(e) => {
                tracing::warn!(error = %e, "failed to install Ctrl+C handler; ignoring SIGINT");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                if stream.recv().await.is_some() {
                    tracing::info!("shutdown signal (SIGTERM) received");
                } else {
                    std::future::pending::<()>().await;
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to install SIGTERM handler; ignoring SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    // Load .env if present (missing file is normal — env vars or
    // defaults take over), THEN start logging so RUST_LOG applies.
    let _ = dotenvy::dotenv();
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let config = match Config::from_env() {
        Ok(config) => config,
        Err(e) => {
            tracing::error!(error = %e, "invalid configuration");
            return ExitCode::FAILURE;
        }
    };

    let pool = match db::connect(&config.database_url, 8).await {
        Ok(pool) => pool,
        Err(e) => {
            tracing::error!(database = %config.resolved_db_path, error = %e, "database connect failed");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = db::migrate(&pool).await {
        tracing::error!(error = %e, "database migration failed");
        return ExitCode::FAILURE;
    }
    let client = match kev::http_client() {
        Ok(client) => client,
        Err(e) => {
            tracing::error!(error = %e, "HTTP client build failed");
            return ExitCode::FAILURE;
        }
    };

    let listener = match tokio::net::TcpListener::bind(config.bind_addr).await {
        Ok(listener) => listener,
        Err(e) => {
            tracing::error!(bind = %config.bind_addr, error = %e, "bind failed");
            return ExitCode::FAILURE;
        }
    };

    // F-07: the EFFECTIVE bind address (listener.local_addr resolves
    // an ephemeral :0 port to the port actually chosen) feeds both
    // the Host allow-list and the logs — config.bind_addr would
    // allowlist port 0 and reject every real request.
    let bind_addr = listener.local_addr().unwrap_or(config.bind_addr);

    // A non-loopback bind on an unauthenticated API is a loud
    // warning, not an error — someone may know what they're doing —
    // but it must never be silent.
    if !bind_addr.ip().is_loopback() {
        tracing::warn!(
            bind = %bind_addr,
            "WARNING: binding a non-loopback address; this API has NO authentication, and its Host allow-list still accepts only 127.0.0.1/localhost/[::1], so other machines' browsers get 403"
        );
    }
    tracing::info!(
        database = %config.resolved_db_path,
        bind = %bind_addr,
        "starting Vuln Watch server"
    );

    let app = build_router(
        AppState {
            pool,
            client,
            sync_lock: Arc::new(tokio::sync::Mutex::new(())),
        },
        bind_addr,
    );
    match axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "server exited with error");
            ExitCode::FAILURE
        }
    }
}

// ---------------------------------------------------------------------
// Tests: in-process, oneshot, in-memory DB, no network
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use tower::ServiceExt;
    use vulnwatch_core::models::Vulnerability;

    const JSON_CT: Option<&str> = Some("application/json");
    const HOST_OK: &str = "127.0.0.1:3000";

    async fn test_app() -> (Router, AppState) {
        // 1 connection: in-memory DBs live per connection.
        let pool = db::connect("sqlite::memory:", 1)
            .await
            .expect("connect test db");
        db::migrate(&pool).await.expect("run migrations");
        let state = AppState {
            pool,
            client: kev::http_client().expect("http client"),
            sync_lock: Arc::new(tokio::sync::Mutex::new(())),
        };
        let router = build_router(state.clone(), "127.0.0.1:3000".parse().expect("bind addr"));
        (router, state)
    }

    async fn test_app_with_timeout(timeout: Duration) -> (Router, AppState) {
        let pool = db::connect("sqlite::memory:", 1)
            .await
            .expect("connect test db");
        db::migrate(&pool).await.expect("run migrations");
        let state = AppState {
            pool,
            client: kev::http_client().expect("http client"),
            sync_lock: Arc::new(tokio::sync::Mutex::new(())),
        };
        let router = build_router_with_timeout(
            state.clone(),
            "127.0.0.1:3000".parse().expect("bind addr"),
            timeout,
        );
        (router, state)
    }

    fn request(
        method: &str,
        uri: &str,
        body: &str,
        host: Option<&str>,
        content_type: Option<&str>,
    ) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(host) = host {
            builder = builder.header(HOST, host);
        }
        if let Some(ct) = content_type {
            builder = builder.header(CONTENT_TYPE, ct);
        }
        builder
            .body(Body::from(body.to_string()))
            .expect("build request")
    }

    /// A normal browser/curl-shaped request: valid Host, JSON body
    /// content type when a body is present.
    fn json_request(method: &str, uri: &str, body: &str) -> Request<Body> {
        let ct = if body.is_empty() { None } else { JSON_CT };
        request(method, uri, body, Some(HOST_OK), ct)
    }

    async fn send(app: &Router, request: Request<Body>) -> (StatusCode, String) {
        let response = app.clone().oneshot(request).await.expect("oneshot");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read body");
        (
            status,
            String::from_utf8(bytes.to_vec()).expect("utf8 body"),
        )
    }

    /// VW-04: every client-facing error body is JSON `{"error": "..."}`
    /// with a short generic message — never serde/driver internals.
    fn assert_generic_json_error(body: &str, forbidden: &[&str]) {
        let value: serde_json::Value = serde_json::from_str(body)
            .unwrap_or_else(|_| panic!("expected JSON error body, got: {body}"));
        let msg = value["error"]
            .as_str()
            .unwrap_or_else(|| panic!("error key must be a string, got: {body}"));
        assert!(!msg.is_empty(), "error message must not be empty: {body}");
        for f in forbidden {
            assert!(!body.contains(f), "body leaked {f:?}: {body}");
        }
    }

    /// Error bodies must never leak driver details or local paths.
    fn assert_no_leak(body: &str) {
        assert!(!body.contains("sqlx"), "leaked driver detail: {body}");
        assert!(!body.contains("/home/"), "leaked a local path: {body}");
        assert!(!body.contains("sqlite"), "leaked db detail: {body}");
    }

    const ASSET_JSON: &str =
        r#"{"name":"lodash","ecosystem":"npm","version":"4.17.20","notes":""}"#;

    async fn create_asset_via_api(app: &Router) -> serde_json::Value {
        let (status, body) = send(app, json_request("POST", "/api/assets", ASSET_JSON)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        serde_json::from_str(&body).expect("asset json")
    }

    /// Seed one asset + one match through core directly (the API
    /// has no endpoint that creates matches — sync does that).
    async fn seed_match(state: &AppState) -> (Asset, Match) {
        let asset = db::create_asset(
            &state.pool,
            &NewAsset {
                name: "lodash".to_string(),
                ecosystem: vulnwatch_core::models::Ecosystem::Npm,
                version: "4.17.20".to_string(),
                notes: String::new(),
            },
        )
        .await
        .expect("create asset");
        let vuln = Vulnerability {
            id: "GHSA-seed".to_string(),
            summary: "seeded vuln".to_string(),
            published: None,
            modified: None,
            severity: Some("CRITICAL".to_string()),
            cvss_vector: None,
            in_kev: false,
            fixed_versions: vec![],
            source: "osv".to_string(),
            aliases: vec![],
        };
        matcher::apply_scan_results(&state.pool, &asset, &[vuln])
            .await
            .expect("apply seed");
        let detail = db::list_matches(&state.pool, Some(asset.id), MatchStatusFilter::All)
            .await
            .expect("list")
            .into_iter()
            .next()
            .expect("seeded match");
        let m = Match {
            id: detail.id,
            asset_id: detail.asset_id,
            vuln_id: detail.vuln_id,
            status: detail.status,
            priority: detail.priority,
            first_seen: detail.first_seen,
        };
        (asset, m)
    }

    #[tokio::test]
    async fn asset_crud_round_trip() {
        let (app, _state) = test_app().await;

        let created = create_asset_via_api(&app).await;
        assert_eq!(created["name"], "lodash");
        assert_eq!(created["ecosystem"], "npm"); // enum serializes to OSV name
        let id = created["id"].as_i64().expect("id");

        let (status, body) = send(&app, json_request("GET", "/api/assets", "")).await;
        assert_eq!(status, StatusCode::OK);
        let list: serde_json::Value = serde_json::from_str(&body).expect("list json");
        assert_eq!(list.as_array().expect("array").len(), 1);

        let updated_body =
            r#"{"name":"lodash","ecosystem":"npm","version":"4.17.21","notes":"bumped"}"#;
        let (status, body) = send(
            &app,
            json_request("PUT", &format!("/api/assets/{id}"), updated_body),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let updated: serde_json::Value = serde_json::from_str(&body).expect("updated json");
        assert_eq!(updated["version"], "4.17.21");
        assert_eq!(updated["notes"], "bumped");

        let (status, body) = send(
            &app,
            json_request("DELETE", &format!("/api/assets/{id}"), ""),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        assert!(body.is_empty());

        let (status, body) = send(&app, json_request("GET", "/api/assets", "")).await;
        assert_eq!(status, StatusCode::OK);
        let list: serde_json::Value = serde_json::from_str(&body).expect("list json");
        assert!(list.as_array().expect("array").is_empty());
    }

    #[tokio::test]
    async fn validation_error_is_400_with_json_error_body() {
        let (app, _state) = test_app().await;
        let bad = r#"{"name":"","ecosystem":"npm","version":"1.0.0","notes":""}"#;
        let (status, body) = send(&app, json_request("POST", "/api/assets", bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_no_leak(&body);
        let value: serde_json::Value = serde_json::from_str(&body).expect("error json");
        assert!(
            value["error"]
                .as_str()
                .expect("error message")
                .contains("name"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn duplicate_asset_is_409() {
        let (app, _state) = test_app().await;
        create_asset_via_api(&app).await;
        let (status, body) = send(&app, json_request("POST", "/api/assets", ASSET_JSON)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_no_leak(&body);
        let value: serde_json::Value = serde_json::from_str(&body).expect("error json");
        assert!(value["error"]
            .as_str()
            .expect("error message")
            .contains("already exists"));
    }

    #[tokio::test]
    async fn missing_asset_is_404() {
        let (app, _state) = test_app().await;
        let (status, body) = send(&app, json_request("PUT", "/api/assets/9999", ASSET_JSON)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_no_leak(&body);

        let (status, body) = send(&app, json_request("DELETE", "/api/assets/9999", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_no_leak(&body);
    }

    #[tokio::test]
    async fn patch_match_acknowledges_and_rejects_fixed_and_garbage() {
        let (app, state) = test_app().await;
        let (_asset, m) = seed_match(&state).await;

        // acknowledged: fine, and the response is the updated Match.
        let (status, body) = send(
            &app,
            json_request(
                "PATCH",
                &format!("/api/matches/{}", m.id),
                r#"{"status":"acknowledged"}"#,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let patched: serde_json::Value = serde_json::from_str(&body).expect("match json");
        assert_eq!(patched["status"], "acknowledged"); // lowercase wire value
        assert_eq!(patched["priority"], "High"); // CRITICAL label + no fix (Step 8 rule)

        // fixed: sync-owned, the API refuses it.
        let (status, body) = send(
            &app,
            json_request(
                "PATCH",
                &format!("/api/matches/{}", m.id),
                r#"{"status":"fixed"}"#,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_no_leak(&body);

        // garbage status: 400 too.
        let (status, body) = send(
            &app,
            json_request(
                "PATCH",
                &format!("/api/matches/{}", m.id),
                r#"{"status":"whatever"}"#,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_no_leak(&body);

        // unknown match id: 404.
        let (status, body) = send(
            &app,
            json_request("PATCH", "/api/matches/9999", r#"{"status":"ignored"}"#),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_no_leak(&body);
    }

    #[tokio::test]
    async fn patch_match_rejects_transitions_from_fixed() {
        // VW-05: `fixed` is sync-owned in both directions — the API rejects
        // setting it (covered above) and must also refuse to move a match
        // *out* of fixed (the frontend hides actions on fixed rows, but the
        // API is the enforcement point).
        let (app, state) = test_app().await;
        let (asset, m) = seed_match(&state).await;

        // Sync fixes it: an empty successful scan marks New -> Fixed.
        matcher::apply_scan_results(&state.pool, &asset, &[])
            .await
            .expect("apply empty");

        for target in ["new", "acknowledged", "ignored"] {
            let body = format!(r#"{{"status":"{target}"}}"#);
            let (status, resp) = send(
                &app,
                json_request("PATCH", &format!("/api/matches/{}", m.id), &body),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "PATCH fixed->{target} must be 400, got {resp}"
            );
            assert_no_leak(&resp);
        }

        // Still Fixed afterwards (nothing was resurrected).
        let fixed = db::list_matches(
            &state.pool,
            Some(asset.id),
            MatchStatusFilter::Only(MatchStatus::Fixed),
        )
        .await
        .expect("list fixed");
        assert_eq!(fixed.len(), 1);
        assert_eq!(fixed[0].id, m.id);

        // Unknown id is still 404 (not masked by the fixed check).
        let (status, body) = send(
            &app,
            json_request("PATCH", "/api/matches/9999", r#"{"status":"new"}"#),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    }

    #[tokio::test]
    async fn matches_endpoints_filtering_and_shape() {
        let (app, state) = test_app().await;
        let (asset, m) = seed_match(&state).await;

        // Default view: the new match shows, joined with asset+vuln.
        let (status, body) = send(&app, json_request("GET", "/api/matches", "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let list: serde_json::Value = serde_json::from_str(&body).expect("matches json");
        let arr = list.as_array().expect("array");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["status"], "new");
        assert_eq!(arr[0]["asset"]["name"], "lodash");
        assert_eq!(arr[0]["vulnerability"]["id"], "GHSA-seed");

        // Per-asset route works; unknown asset 404s.
        let (status, _) = send(
            &app,
            json_request("GET", &format!("/api/assets/{}/matches", asset.id), ""),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, body) = send(&app, json_request("GET", "/api/assets/9999/matches", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_no_leak(&body);

        // ?status= picks exactly one status; bogus value is a 400.
        let (status, body) = send(&app, json_request("GET", "/api/matches?status=new", "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body)
                .expect("json")
                .as_array()
                .expect("array")
                .len(),
            1
        );
        let (status, body) = send(&app, json_request("GET", "/api/matches?status=bogus", "")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        // F-10: the message must mention every accepted value, incl. `all`.
        assert!(
            body.contains("all, new, acknowledged, ignored, fixed"),
            "status error should list `all`: {body}"
        );
        assert_no_leak(&body);

        // Simulate sync fixing it (empty successful scan), then the
        // default view hides it but ?status=fixed finds it.
        matcher::apply_scan_results(&state.pool, &asset, &[])
            .await
            .expect("apply empty");
        let _ = m;
        let (status, body) = send(&app, json_request("GET", "/api/matches", "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(serde_json::from_str::<serde_json::Value>(&body)
            .expect("json")
            .as_array()
            .expect("array")
            .is_empty());
        let (status, body) = send(&app, json_request("GET", "/api/matches?status=fixed", "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body)
                .expect("json")
                .as_array()
                .expect("array")
                .len(),
            1
        );
        // asset_id filter composes with status.
        let uri = format!("/api/matches?asset_id={}&status=fixed", asset.id);
        let (status, body) = send(&app, json_request("GET", &uri, "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body)
                .expect("json")
                .as_array()
                .expect("array")
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn wrong_content_type_is_415() {
        let (app, _state) = test_app().await;
        let req = request(
            "POST",
            "/api/assets",
            ASSET_JSON,
            Some(HOST_OK),
            Some("text/plain"),
        );
        let (status, body) = send(&app, req).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{body}");
        assert_no_leak(&body);
    }

    #[tokio::test]
    async fn bad_or_missing_host_is_rejected() {
        let (app, _state) = test_app().await;

        // DNS-rebinding shape: a foreign domain (even at our port).
        let req = request("GET", "/api/assets", "", Some("evil.example:3000"), None);
        let (status, body) = send(&app, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_no_leak(&body);

        // Right hostname, wrong port.
        let req = request("GET", "/api/assets", "", Some("localhost:9999"), None);
        let (status, body) = send(&app, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_no_leak(&body);

        // No Host header at all.
        let req = request("GET", "/api/assets", "", None, None);
        let (status, body) = send(&app, req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_no_leak(&body);

        // F-07: IPv6 loopback Host is allowed at the right port.
        let req = request("GET", "/api/assets", "", Some("[::1]:3000"), None);
        let (status, body) = send(&app, req).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    #[tokio::test]
    async fn request_timeout_is_408_json() {
        // R-06d: hold the pool's only connection so the handler stalls
        // past the (test-shrunk) timeout; the TimeoutLayer's empty 408
        // must come back JSON-wrapped by jsonify_error_responses.
        let (app, state) = test_app_with_timeout(Duration::from_millis(50)).await;
        let _held_conn = state.pool.acquire().await.expect("hold only connection");

        let (status, body) = send(&app, json_request("GET", "/api/assets", "")).await;
        assert_eq!(status, StatusCode::REQUEST_TIMEOUT, "{body}");
        let value: serde_json::Value = serde_json::from_str(&body).expect("error json");
        assert_eq!(value["error"], "request timeout", "{body}");
        assert_no_leak(&body);
    }

    #[tokio::test]
    async fn concurrent_sync_is_409() {
        let (app, state) = test_app().await;
        // Hold the sync lock the way a running sync would.
        let _guard = state.sync_lock.lock().await;
        // `{}` body = JSON Content-Type per the VW-01 sync contract.
        let (status, body) = send(&app, json_request("POST", "/api/sync", "{}")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_no_leak(&body);
        let value: serde_json::Value = serde_json::from_str(&body).expect("error json");
        assert!(value["error"]
            .as_str()
            .expect("error message")
            .contains("already running"));
    }

    #[tokio::test]
    async fn status_all_returns_matches_of_every_status() {
        // VW-10: ?status=all is a first-class filter (core
        // MatchStatusFilter::All), not a 400 — the frontend's "All" view
        // is a single request instead of four merged ones.
        let (app, state) = test_app().await;
        let (asset, _m) = seed_match(&state).await;

        let (status, body) = send(&app, json_request("GET", "/api/matches?status=all", "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let all: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(all.as_array().expect("array").len(), 1, "{body}");
        assert_eq!(all[0]["status"], "new");

        // After sync fixes it, All still returns it (Active would not).
        matcher::apply_scan_results(&state.pool, &asset, &[])
            .await
            .expect("apply empty");
        let (status, body) = send(&app, json_request("GET", "/api/matches?status=all", "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let all: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(all.as_array().expect("array").len(), 1, "{body}");
        assert_eq!(all[0]["status"], "fixed");
    }

    #[tokio::test]
    async fn sync_requires_json_content_type() {
        // VW-01: sync is a mutating endpoint like the others, so a
        // cross-site "simple request" (text/plain or no Content-Type, no
        // preflight) must be rejected 415 before the handler runs. The
        // lock is held so the JSON case reaches the handler (409 already
        // running) without touching the network.
        let (app, state) = test_app().await;
        let _guard = state.sync_lock.lock().await;

        for (label, ct) in [
            ("text/plain", Some("text/plain")),
            ("missing", None),
            ("form-encoded", Some("application/x-www-form-urlencoded")),
        ] {
            let req = request("POST", "/api/sync", "{}", Some(HOST_OK), ct);
            let (status, body) = send(&app, req).await;
            assert_eq!(
                status,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "{label} sync must be 415, got {body}"
            );
            assert_no_leak(&body);
        }

        // JSON Content-Type with the frontend's `{}` body gets through the
        // guard to the handler (409 here only because the lock is held).
        let req = request(
            "POST",
            "/api/sync",
            "{}",
            Some(HOST_OK),
            Some("application/json"),
        );
        let (status, body) = send(&app, req).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("already running"), "{body}");
    }

    #[tokio::test]
    async fn extractor_rejections_are_generic_json_errors() {
        // VW-04: malformed JSON / missing fields / bad enums / bad query
        // params / malformed sync body all return {"error": "..."} with
        // the status Axum would have used, and no serde internals.
        let (app, state) = test_app().await;
        // Held so a malformed sync body is rejected by its extractor
        // before the handler (and never reaches the network).
        let _lock = state.sync_lock.lock().await;

        let cases: Vec<(&str, Request<Body>, StatusCode, Vec<&str>)> = vec![
            (
                "malformed JSON (POST assets)",
                json_request("POST", "/api/assets", "{bad json"),
                StatusCode::BAD_REQUEST,
                vec!["Failed to parse", "key must be a string", "at line"],
            ),
            (
                "malformed JSON (PUT asset)",
                json_request("PUT", "/api/assets/1", "{bad json"),
                StatusCode::BAD_REQUEST,
                vec!["Failed to parse", "at line"],
            ),
            (
                "malformed JSON (PATCH match)",
                json_request("PATCH", "/api/matches/1", "{bad json"),
                StatusCode::BAD_REQUEST,
                vec!["Failed to parse", "at line"],
            ),
            (
                "missing field (POST assets)",
                json_request("POST", "/api/assets", r#"{"name":"x"}"#),
                StatusCode::UNPROCESSABLE_ENTITY,
                vec!["missing field", "Failed to deserialize"],
            ),
            (
                "invalid ecosystem (POST assets)",
                json_request(
                    "POST",
                    "/api/assets",
                    r#"{"name":"x","ecosystem":"maven","version":"1","notes":""}"#,
                ),
                StatusCode::UNPROCESSABLE_ENTITY,
                vec!["unknown variant", "Failed to deserialize"],
            ),
            (
                "bad query param (GET matches)",
                json_request("GET", "/api/matches?asset_id=abc", ""),
                StatusCode::BAD_REQUEST,
                vec!["invalid digit", "Failed to deserialize"],
            ),
            (
                "malformed JSON (POST sync)",
                json_request("POST", "/api/sync", "{bad json"),
                StatusCode::BAD_REQUEST,
                vec!["Failed to parse", "at line"],
            ),
        ];
        for (label, req, expected, forbidden) in cases {
            let (status, body) = send(&app, req).await;
            assert_eq!(status, expected, "{label}: {body}");
            assert_generic_json_error(&body, &forbidden);
            assert_no_leak(&body);
        }
    }

    #[tokio::test]
    async fn unmatched_route_and_wrong_method_are_json_errors() {
        // VW-04: unmatched routes get a JSON 404 body (not empty), and
        // wrong-method on a known path gets a JSON error too.
        let (app, _state) = test_app().await;

        let (status, body) = send(&app, json_request("GET", "/api/nope", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_generic_json_error(&body, &[]);

        let (status, body) = send(&app, json_request("GET", "/api/assets/9999", "")).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{body}");
        assert_generic_json_error(&body, &[]);
    }

    #[tokio::test]
    async fn oversized_body_is_413() {
        let (app, _state) = test_app().await;
        let big_notes = "x".repeat(20 * 1024);
        let body = format!(
            r#"{{"name":"lodash","ecosystem":"npm","version":"4.17.20","notes":"{big_notes}"}}"#
        );
        let (status, resp_body) = send(&app, json_request("POST", "/api/assets", &body)).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{resp_body}");
        assert_no_leak(&resp_body);
        // VW-04: 413 is JSON too, with no extractor internals.
        assert_generic_json_error(&resp_body, &["Failed to buffer"]);
    }

    #[test]
    fn resolved_db_path_is_absolute_for_relative_urls() {
        assert!(resolved_db_path("sqlite://vulnwatch.db").starts_with('/'));
        assert_eq!(resolved_db_path("sqlite:///tmp/x.db"), "/tmp/x.db");
        assert!(resolved_db_path("sqlite:relative.db").starts_with('/'));
        assert_eq!(resolved_db_path("sqlite::memory:"), "in-memory database");
        assert_eq!(resolved_db_path("sqlite:///tmp/y.db?mode=rwc"), "/tmp/y.db");
    }
}
