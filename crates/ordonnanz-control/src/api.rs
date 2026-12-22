//! The HTTP control API, and the OpenAPI document generated from its handlers.
//!
//! One error envelope for every endpoint, bearer tokens with read/write scopes, and a
//! fixed-window rate limit per token plus a stricter one for failed authentication. The
//! handlers are the source of truth for the committed `spec/openapi/openapi.json`.
//!
//! Invariants: no endpoint returns a client secret; an unauthenticated request is `401`; a
//! token without the needed scope is `403`; an exhausted window is `429` with `Retry-After`.

use std::sync::{Arc, Mutex};

use axum::Json;
use axum::Router;
use axum::extract::{FromRequestParts, MatchedPath, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use ordonnanz_core::Secret;
use ordonnanz_observe::{MetricsRegistry, PROMETHEUS_CONTENT_TYPE};
use ordonnanz_route::HotServerRouter;
use ordonnanz_route::balancer::{Observation as BalancerObservation, Strategy as BalancerStrategy};
use serde::{Deserialize, Serialize};
use utoipa::{OpenApi, ToSchema};

use crate::audit;
use crate::auth::{self, Scope, TokenRecord};
use crate::clients::{self, ClientError};
use crate::generations::{self, GenerationError};
use crate::inbounds::{self, InboundError, InboundSettings};
use crate::rate::RateLimiter;
use crate::server_policy::{
    self, RoutingAction, RoutingBalancer, RoutingBurstProbe, RoutingEgress, RoutingLeastLoad,
    RoutingNetwork, RoutingObservatory, RoutingOutbound, RoutingOutboundCost, RoutingOutboundKind,
    RoutingPolicy, RoutingRule, RoutingStrategy, SavedRoutingPolicy, ServerPolicyError,
};
use crate::sessions::{self, Session};
use crate::store::Database;
use crate::subscription::{self, LinkFormat, SubscriptionError};

/// One inbound's counters, as the API reports them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct InboundStatsView {
    /// Inbound tag.
    pub tag: String,
    /// Bytes from clients to targets.
    pub bytes_up: u64,
    /// Bytes from targets to clients.
    pub bytes_down: u64,
    /// Authenticated connections.
    pub connections: u64,
    /// Rejected connections.
    pub rejected: u64,
}

/// One client's counters, as the API reports them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ClientStatsView {
    /// Inbound tag the client belongs to.
    pub inbound_tag: String,
    /// Client email.
    pub email: String,
    /// Bytes from the client to targets.
    pub bytes_up: u64,
    /// Bytes from targets to the client.
    pub bytes_down: u64,
    /// Authenticated connections.
    pub connections: u64,
}

/// One client with active authenticated connections, as the API reports them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct OnlineClientView {
    /// Inbound tag the client belongs to.
    pub inbound_tag: String,
    /// Client email.
    pub email: String,
    /// Active authenticated connections right now.
    pub active_connections: u64,
}

/// One accounting export point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct AccountingPointView {
    /// Client email.
    pub email: String,
    /// Sample timestamp or window key.
    pub sampled_at: String,
    /// Bytes from the client to targets.
    pub up_bytes: u64,
    /// Bytes from targets to the client.
    pub down_bytes: u64,
}

/// Accounting series export response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct AccountingExportView {
    /// Aggregation window (`raw`, `hour` or `day`).
    pub window: String,
    /// Inclusive lower bound applied, when given.
    pub from: Option<String>,
    /// Inclusive upper bound applied, when given.
    pub to: Option<String>,
    /// Per-user series in deterministic `(email, sampled_at)` order.
    pub series: Vec<AccountingPointView>,
}

/// Query parameters for the accounting export.
#[derive(Debug, Default, Deserialize)]
pub struct AccountingQuery {
    /// `raw` (default), `hour` or `day`.
    pub window: Option<String>,
    /// Inclusive lower bound on sampled_at.
    pub from: Option<String>,
    /// Inclusive upper bound on sampled_at.
    pub to: Option<String>,
}

/// Something that can report engine counters without the control plane depending on it.
pub trait Stats: Send + Sync {
    /// Counters per inbound.
    fn snapshot(&self) -> Vec<InboundStatsView>;
    /// Counters per attributed client.
    fn client_snapshot(&self) -> Vec<ClientStatsView> {
        Vec::new()
    }
    /// Clients with active authenticated connections.
    fn online_snapshot(&self) -> Vec<OnlineClientView> {
        Vec::new()
    }
}

const REQUESTS_PER_MINUTE: u32 = 120;
const FAILURES_PER_MINUTE: u32 = 5;

type RoutingHook = Arc<dyn Fn(&RoutingPolicy) + Send + Sync>;

/// Shared state for every handler.
#[derive(Clone)]
pub struct AppState {
    /// The migrated database, guarded because a connection is not `Sync`.
    pub database: Arc<Mutex<Database>>,
    requests: Arc<RateLimiter>,
    failures: Arc<RateLimiter>,
    stats: Option<Arc<dyn Stats>>,
    routing: Option<Arc<HotServerRouter>>,
    routing_hook: Option<RoutingHook>,
    metrics: Arc<MetricsRegistry>,
}

fn new_metrics() -> Arc<MetricsRegistry> {
    let registry = MetricsRegistry::new();
    let _ = registry.register_counter(
        "ordonnanz_http_requests_total",
        "HTTP requests served, by method, matched path and status.",
    );
    Arc::new(registry)
}

impl AppState {
    /// Build state from a migrated database with the default limits.
    pub fn new(database: Database) -> Self {
        Self::with_limits(database, REQUESTS_PER_MINUTE, FAILURES_PER_MINUTE)
    }

    /// Build state over a shared database handle, so the engine's accounting writes to the
    /// same connection the API reads from.
    pub fn shared(database: Arc<Mutex<Database>>) -> Self {
        Self {
            database,
            requests: Arc::new(RateLimiter::new(REQUESTS_PER_MINUTE, 60)),
            failures: Arc::new(RateLimiter::new(FAILURES_PER_MINUTE, 60)),
            stats: None,
            routing: None,
            routing_hook: None,
            metrics: new_metrics(),
        }
    }

    /// Build state with explicit limits, which tests use to prove the `429` path.
    pub fn with_limits(
        database: Database,
        requests_per_minute: u32,
        failures_per_minute: u32,
    ) -> Self {
        Self {
            database: Arc::new(Mutex::new(database)),
            requests: Arc::new(RateLimiter::new(requests_per_minute, 60)),
            failures: Arc::new(RateLimiter::new(failures_per_minute, 60)),
            stats: None,
            routing: None,
            routing_hook: None,
            metrics: new_metrics(),
        }
    }

    /// Attach a stats source, which the server does once its engine is running.
    pub fn with_stats(mut self, stats: Arc<dyn Stats>) -> Self {
        self.stats = Some(stats);
        self
    }

    /// Attach a metrics registry (the state already owns an empty one by default).
    pub fn with_metrics(mut self, metrics: Arc<MetricsRegistry>) -> Self {
        self.metrics = metrics;
        self
    }

    /// Attach the live server routing handle so policy updates swap atomically.
    pub fn with_routing(mut self, routing: Arc<HotServerRouter>) -> Self {
        self.routing = Some(routing);
        self
    }

    /// Attach a callback that rebuilds runtime outbound dialers after a routing save.
    pub fn with_routing_hook(mut self, hook: RoutingHook) -> Self {
        self.routing_hook = Some(hook);
        self
    }

    /// The registry backing `/metrics`.
    pub fn registry(&self) -> &Arc<MetricsRegistry> {
        &self.metrics
    }
}

/// Liveness answer.
#[derive(Debug, Serialize, ToSchema)]
pub struct Health {
    /// Always `ok` when the process is serving.
    pub status: String,
}

/// A client as the API exposes it. The secret is deliberately absent.
#[derive(Debug, Serialize, ToSchema)]
pub struct ClientView {
    /// Unique email.
    pub email: String,
    /// Inbound the client belongs to.
    pub inbound_id: i64,
    /// Subscription identifier used by `/sub/{sub_id}`.
    pub subscription_id: String,
    /// Whether the client may connect.
    pub enabled: bool,
    /// Traffic recorded so far, in bytes.
    pub used_bytes: u64,
    /// Traffic allowance in bytes; `0` means unlimited.
    pub total_bytes: u64,
    /// Expiry time, Unix seconds; absent means never.
    pub expires_at: Option<i64>,
    /// Maximum distinct source addresses active at once; absent means unlimited.
    pub ip_limit: Option<u32>,
    /// Creation time, Unix seconds.
    pub created_at: i64,
}

impl From<&clients::Client> for ClientView {
    fn from(client: &clients::Client) -> Self {
        Self {
            email: client.email.clone(),
            inbound_id: client.inbound_id,
            subscription_id: client.sub_id.clone(),
            enabled: client.enabled,
            used_bytes: client.used_bytes,
            total_bytes: client.total_bytes,
            expires_at: client.expires_at,
            ip_limit: client.ip_limit,
            created_at: client.created_at,
        }
    }
}

/// A request to create a client.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateClientRequest {
    /// Unique email.
    pub email: String,
    /// Inbound the client belongs to.
    pub inbound_id: i64,
    /// Credential; omitted means a generated 128-bit hex secret.
    pub secret: Option<String>,
    /// Traffic allowance in bytes; `0` or absent means unlimited.
    pub total_bytes: Option<u64>,
    /// Expiry time, Unix seconds; absent means never.
    pub expires_at: Option<i64>,
    /// Maximum distinct source addresses active at once; absent means unlimited.
    pub ip_limit: Option<u32>,
}

/// A request to replace a client's limits and enabled state.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateClientRequest {
    /// Traffic allowance in bytes; `0` means unlimited.
    pub total_bytes: u64,
    /// Expiry time, Unix seconds; absent means never.
    pub expires_at: Option<i64>,
    /// Maximum distinct source addresses active at once; absent means unlimited.
    pub ip_limit: Option<u32>,
    /// Whether the client may connect.
    pub enabled: bool,
}

/// Query values for the public subscription endpoint.
#[derive(Debug, Default, Deserialize)]
pub struct SubscriptionQuery {
    /// `plain`, `base64` (default) or `clash`.
    pub format: Option<String>,
    /// Host to advertise when the inbound listens on a wildcard address.
    pub host: Option<String>,
}

/// An inbound as the API exposes it.
#[derive(Debug, Serialize, ToSchema)]
pub struct InboundView {
    /// Row identifier, which clients reference.
    pub id: i64,
    /// Unique tag.
    pub tag: String,
    /// Protocol, for example `vless`.
    pub protocol: String,
    /// Bound address, when one is set.
    pub listen: Option<String>,
    /// Bound port, when one is set.
    pub port: Option<u16>,
    /// Creation time, Unix seconds.
    pub created_at: i64,
}

impl From<&inbounds::Inbound> for InboundView {
    fn from(inbound: &inbounds::Inbound) -> Self {
        Self {
            id: inbound.id,
            tag: inbound.tag.clone(),
            protocol: inbound.protocol.clone(),
            listen: inbound.listen.clone(),
            port: inbound.port,
            created_at: inbound.created_at,
        }
    }
}

/// A request to create an inbound.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateInboundRequest {
    /// Unique tag.
    pub tag: String,
    /// Protocol, for example `vless`.
    pub protocol: String,
    /// Address to bind.
    pub listen: Option<String>,
    /// Port to bind.
    pub port: Option<u16>,
    /// Shared credential for the inbound; stored but never returned.
    pub secret: Option<String>,
    /// Protocol-specific settings, for example the Shadowsocks method.
    pub settings: Option<InboundSettings>,
}

/// A configuration generation.
#[derive(Debug, Serialize, ToSchema)]
pub struct GenerationView {
    /// Generation identifier.
    pub id: i64,
    /// Creation time, Unix seconds.
    pub created_at: i64,
    /// Whether the server is running this generation.
    pub current: bool,
}

impl From<&generations::Generation> for GenerationView {
    fn from(generation: &generations::Generation) -> Self {
        Self {
            id: generation.id,
            created_at: generation.created_at,
            current: generation.current,
        }
    }
}

/// The uniform error envelope.
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorBody {
    /// The failure.
    pub error: ErrorDetail,
}

/// The failure itself.
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorDetail {
    /// Stable machine code, for example `client_exists`.
    pub code: String,
    /// One line a human can act on.
    pub message: String,
}

fn failure(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
) -> (StatusCode, Json<ErrorBody>) {
    (
        status,
        Json(ErrorBody {
            error: ErrorDetail {
                code: code.to_string(),
                message: message.into(),
            },
        }),
    )
}

fn internal(error: impl std::fmt::Display) -> (StatusCode, Json<ErrorBody>) {
    failure(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        error.to_string(),
    )
}

fn client_failure(error: ClientError) -> (StatusCode, Json<ErrorBody>) {
    match error {
        ClientError::DuplicateEmail(email) => failure(
            StatusCode::CONFLICT,
            "client_exists",
            format!("client `{email}` already exists"),
        ),
        ClientError::UnknownInbound(id) => failure(
            StatusCode::BAD_REQUEST,
            "unknown_inbound",
            format!("inbound {id} does not exist"),
        ),
        ClientError::EmptyEmail => failure(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "email must not be empty",
        ),
        ClientError::InvalidSecret => failure(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "secret must be UTF-8 text",
        ),
        ClientError::NotFound(email) => failure(
            StatusCode::NOT_FOUND,
            "client_missing",
            format!("client `{email}` does not exist"),
        ),
        ClientError::NoRandom | ClientError::Sqlite(_) => internal(error),
    }
}

fn inbound_failure(error: InboundError) -> (StatusCode, Json<ErrorBody>) {
    match error {
        InboundError::DuplicateTag(tag) => failure(
            StatusCode::CONFLICT,
            "inbound_exists",
            format!("inbound `{tag}` already exists"),
        ),
        InboundError::EmptyTag => failure(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "inbound tag must not be empty",
        ),
        InboundError::InvalidSecret => failure(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "credential must be UTF-8 text",
        ),
        InboundError::InvalidSettings(message) => failure(
            StatusCode::BAD_REQUEST,
            "invalid_settings",
            format!("invalid inbound settings: {message}"),
        ),
        InboundError::NotFound(tag) => failure(
            StatusCode::NOT_FOUND,
            "inbound_missing",
            format!("inbound `{tag}` does not exist"),
        ),
        InboundError::Sqlite(_) => internal(error),
    }
}

/// Why authentication failed, as a response.
#[derive(Debug)]
pub enum AuthRejection {
    /// No token, or no token matches.
    Unauthorized,
    /// The token lacks the scope.
    Forbidden(&'static str),
    /// A cookie-authenticated mutation was missing or carried the wrong CSRF header.
    Csrf,
    /// The window is exhausted; the value is the `Retry-After` delay in seconds.
    TooManyRequests(i64),
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        match self {
            Self::Unauthorized => failure(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "send a bearer token in the Authorization header",
            )
            .into_response(),
            Self::Forbidden(scope) => failure(
                StatusCode::FORBIDDEN,
                "forbidden",
                format!("this token does not hold the `{scope}` scope"),
            )
            .into_response(),
            Self::Csrf => failure(
                StatusCode::FORBIDDEN,
                "csrf_invalid",
                "cookie-authenticated mutations require the X-CSRF-Token header returned at login",
            )
            .into_response(),
            Self::TooManyRequests(seconds) => {
                let mut response = failure(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    format!("retry in {seconds} seconds"),
                )
                .into_response();
                if let Ok(value) = header::HeaderValue::from_str(&seconds.to_string()) {
                    response.headers_mut().insert(header::RETRY_AFTER, value);
                }
                response
            }
        }
    }
}

/// An authenticated request.
#[derive(Debug, Clone)]
pub struct Auth {
    /// The token that made the request (directly or through its session).
    pub token: TokenRecord,
    /// Login session when authentication used a cookie; bearer requests carry `None`.
    pub session: Option<Session>,
}

impl Auth {
    /// Ensure the token holds a scope.
    ///
    /// # Errors
    ///
    /// Returns [`AuthRejection::Forbidden`] when the scope is missing.
    pub fn require(&self, scope: Scope) -> Result<(), AuthRejection> {
        if self.token.allows(scope) {
            Ok(())
        } else {
            Err(AuthRejection::Forbidden(scope.name()))
        }
    }
}

/// An authenticated request that carries the read scope.
#[derive(Debug, Clone)]
pub struct ReadAuth(pub Auth);

/// An authenticated request that carries the write scope.
#[derive(Debug, Clone)]
pub struct WriteAuth(pub Auth);

fn client_key(parts: &Parts) -> String {
    parts
        .extensions
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0.ip().to_string())
        .unwrap_or_else(|| "local".to_string())
}

fn verify_csrf(auth: &Auth, headers: &HeaderMap) -> Result<(), AuthRejection> {
    let Some(session) = &auth.session else {
        return Ok(());
    };
    let supplied = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    if supplied != Some(session.csrf_token.as_str()) {
        return Err(AuthRejection::Csrf);
    }
    Ok(())
}

async fn authenticate(parts: &Parts, state: &AppState) -> Result<Auth, AuthRejection> {
    let now = now_seconds();
    let header = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));

    if let Some(plaintext) = header {
        let database = state
            .database
            .lock()
            .map_err(|_| AuthRejection::Unauthorized)?;
        let token = auth::authenticate(database.connection(), plaintext)
            .map_err(|_| AuthRejection::Unauthorized)?;
        let Some(token) = token else {
            if let Err(retry) = state.failures.check(&client_key(parts), now) {
                return Err(AuthRejection::TooManyRequests(retry));
            }
            return Err(AuthRejection::Unauthorized);
        };
        if let Err(retry) = state.requests.check(&format!("token:{}", token.id), now) {
            return Err(AuthRejection::TooManyRequests(retry));
        }
        let _ = auth::touch(database.connection(), token.id, now);
        return Ok(Auth {
            token,
            session: None,
        });
    }

    let cookie_secret = parts
        .headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|header| sessions::cookie_value(header, "ordonnanz_session"));
    if let Some(secret) = cookie_secret {
        let database = state
            .database
            .lock()
            .map_err(|_| AuthRejection::Unauthorized)?;
        let session = sessions::authenticate(database.connection(), &secret, now)
            .map_err(|_| AuthRejection::Unauthorized)?;
        if let Some((session, token)) = session {
            if let Err(retry) = state.requests.check(&format!("token:{}", token.id), now) {
                return Err(AuthRejection::TooManyRequests(retry));
            }
            return Ok(Auth {
                token,
                session: Some(session),
            });
        }
    }

    if let Err(retry) = state.failures.check(&client_key(parts), now) {
        return Err(AuthRejection::TooManyRequests(retry));
    }
    Err(AuthRejection::Unauthorized)
}

impl FromRequestParts<AppState> for Auth {
    type Rejection = AuthRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        authenticate(parts, state).await
    }
}

impl FromRequestParts<AppState> for ReadAuth {
    type Rejection = AuthRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let auth = authenticate(parts, state).await?;
        auth.require(Scope::Read)?;
        Ok(Self(auth))
    }
}

impl FromRequestParts<AppState> for WriteAuth {
    type Rejection = AuthRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let auth = authenticate(parts, state).await?;
        verify_csrf(&auth, &parts.headers)?;
        auth.require(Scope::Write)?;
        Ok(Self(auth))
    }
}

/// Prometheus scrape endpoint. It exposes counters only, never client secrets.
#[utoipa::path(
    get,
    path = "/metrics",
    security(()),
    responses((status = 200, body = String, content_type = "text/plain; version=0.0.4"))
)]
pub async fn metrics(State(state): State<AppState>) -> Response {
    let mut body = state.metrics.render();
    if let Some(routing) = &state.routing {
        use std::fmt::Write as _;
        let snapshot = routing.snapshot();
        let counts = snapshot.balancer_decision_counts();
        body.push_str("# TYPE ordonnanz_server_balancer_decisions_total counter\n");
        for (outcome, count) in ["member", "fallback", "unavailable"]
            .into_iter()
            .zip(counts)
        {
            let _ = writeln!(
                body,
                "ordonnanz_server_balancer_decisions_total{{outcome=\"{outcome}\"}} {count}"
            );
        }
        if let Some(settings) = snapshot.observatory() {
            let (max_age, readings) = snapshot.balancer_observations();
            let now = std::time::Instant::now();
            let mut health = [0; 4];
            for tag in &settings.subjects {
                let index = match probe_health(true, readings.get(tag), now, max_age) {
                    ServerProbeHealth::Pending => 0,
                    ServerProbeHealth::Healthy => 1,
                    ServerProbeHealth::Unreachable => 2,
                    ServerProbeHealth::Stale => 3,
                    ServerProbeHealth::Unmonitored => continue,
                };
                health[index] += 1;
            }
            body.push_str("# TYPE ordonnanz_server_balancer_probe_outbounds gauge\n");
            for (status, count) in ["pending", "healthy", "unreachable", "stale"]
                .into_iter()
                .zip(health)
            {
                let _ = writeln!(
                    body,
                    "ordonnanz_server_balancer_probe_outbounds{{status=\"{status}\"}} {count}"
                );
            }
        }
    }
    let mut response = Response::new(axum::body::Body::from(body));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(PROMETHEUS_CONTENT_TYPE),
    );
    response
}

async fn track_http_metrics(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method().as_str().to_string();
    let path = request.extensions().get::<MatchedPath>().map_or_else(
        || "unknown".to_string(),
        |matched| matched.as_str().to_string(),
    );
    let response = next.run(request).await;
    let status = response.status().as_u16().to_string();
    let _ = state.metrics.increment(
        "ordonnanz_http_requests_total",
        &[("method", &method), ("path", &path), ("status", &status)],
    );
    response
}

/// Liveness probe. This endpoint needs no token.
#[utoipa::path(
    get,
    path = "/healthz",
    security(()),
    responses((status = 200, body = Health))
)]
pub async fn health() -> Json<Health> {
    Json(Health {
        status: "ok".to_string(),
    })
}

const SWAGGER_UI_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ordonnanz control API</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css" />
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
  <script>
    window.ui = SwaggerUIBundle({
      url: "/docs/openapi.json",
      dom_id: "#swagger-ui",
      deepLinking: true
    });
  </script>
</body>
</html>
"##;

/// Swagger UI for the generated OpenAPI document.
pub async fn swagger_ui() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        SWAGGER_UI_HTML,
    )
}

/// The committed OpenAPI document served for Swagger UI.
pub async fn openapi_document() -> Result<Response, (StatusCode, Json<ErrorBody>)> {
    let document = crate::openapi_json().map_err(internal)?;
    let mut response = Response::new(axum::body::Body::from(document));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    Ok(response)
}

/// Request to exchange an API token for a cookie-backed login session.
#[derive(Debug, Deserialize, ToSchema)]
pub struct LoginRequest {
    /// API token secret created with `ordonnanz-server token create`.
    pub token: String,
    /// Extend the session lifetime to 30 days instead of 12 hours.
    #[serde(default)]
    pub remember: bool,
}

/// Login response: the cookie is set via Set-Cookie and the CSRF token is returned here.
#[derive(Debug, Serialize, ToSchema)]
pub struct LoginResponse {
    /// Token name the session was created from.
    pub token_name: String,
    /// Scopes the session carries.
    pub scopes: Vec<String>,
    /// Session expiry time, Unix seconds.
    pub expires_at: i64,
    /// CSRF token required in `X-CSRF-Token` for cookie-authenticated mutations.
    pub csrf_token: String,
}

/// Current authentication identity for `/api/me`.
#[derive(Debug, Serialize, ToSchema)]
pub struct MeView {
    /// Token name.
    pub token_name: String,
    /// Scopes carried by the token.
    pub scopes: Vec<String>,
    /// Whether authentication used a cookie session rather than a bearer token.
    pub session: bool,
    /// Session expiry when authenticated by cookie.
    pub expires_at: Option<i64>,
}

/// Logout response.
#[derive(Debug, Serialize, ToSchema)]
pub struct LogoutResponse {
    /// Always `logged_out`.
    pub status: String,
}

fn session_cookie(secret: &str, ttl_seconds: i64) -> String {
    format!(
        "ordonnanz_session={secret}; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age={ttl_seconds}"
    )
}

fn clear_session_cookie() -> String {
    "ordonnanz_session=; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=0".to_string()
}

fn attach_cookie(mut response: Response, cookie: String) -> Response {
    if let Ok(value) = header::HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

/// Exchange an API token for an HttpOnly session cookie and CSRF token.
#[utoipa::path(
    post,
    path = "/api/login",
    security(()),
    request_body = LoginRequest,
    responses(
        (status = 200, body = LoginResponse),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 429, body = ErrorBody)
    )
)]
pub async fn login(State(state): State<AppState>, Json(request): Json<LoginRequest>) -> Response {
    let now = now_seconds();
    if let Err(retry) = state.requests.check("login", now) {
        return AuthRejection::TooManyRequests(retry).into_response();
    }
    let database = match state.database.lock() {
        Ok(database) => database,
        Err(_) => return internal("database lock failed").into_response(),
    };
    let token = match auth::authenticate(database.connection(), &request.token) {
        Ok(Some(token)) => token,
        Ok(None) => {
            if let Err(retry) = state.failures.check("login-failure", now) {
                return AuthRejection::TooManyRequests(retry).into_response();
            }
            return failure(
                StatusCode::UNAUTHORIZED,
                "invalid_credentials",
                "token is invalid",
            )
            .into_response();
        }
        Err(error) => return internal(error).into_response(),
    };
    let ttl = if request.remember {
        sessions::REMEMBER_TTL_SECONDS
    } else {
        sessions::SESSION_TTL_SECONDS
    };
    let (session, secret) = match sessions::create(database.connection(), &token, ttl, now) {
        Ok(session) => session,
        Err(error) => return internal(error).into_response(),
    };
    drop(database);
    let response = Json(LoginResponse {
        token_name: token.name.clone(),
        scopes: token
            .scopes
            .iter()
            .map(|scope| scope.name().to_string())
            .collect(),
        expires_at: session.expires_at,
        csrf_token: session.csrf_token.clone(),
    })
    .into_response();
    attach_cookie(response, session_cookie(&secret, ttl))
}

/// Revoke the current cookie session and clear the cookie.
#[utoipa::path(
    post,
    path = "/api/logout",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = LogoutResponse),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)
    )
)]
pub async fn logout(State(state): State<AppState>, headers: HeaderMap, auth: Auth) -> Response {
    if let Err(rejection) = verify_csrf(&auth, &headers) {
        return rejection.into_response();
    }
    if let Some(session) = &auth.session {
        let Ok(database) = state.database.lock() else {
            return internal("database lock failed").into_response();
        };
        if let Err(error) = sessions::revoke(database.connection(), session.id) {
            return internal(error).into_response();
        }
    }
    let response = Json(LogoutResponse {
        status: "logged_out".to_string(),
    })
    .into_response();
    attach_cookie(response, clear_session_cookie())
}

/// Current authentication identity and session expiry.
#[utoipa::path(
    get,
    path = "/api/me",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = MeView),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)
    )
)]
pub async fn me(auth: ReadAuth) -> Json<MeView> {
    let auth = auth.0;
    Json(MeView {
        token_name: auth.token.name,
        scopes: auth
            .token
            .scopes
            .iter()
            .map(|scope| scope.name().to_string())
            .collect(),
        session: auth.session.is_some(),
        expires_at: auth.session.as_ref().map(|session| session.expires_at),
    })
}
/// Inbound counters. An empty list means the engine is not running in this process.
#[utoipa::path(
    get,
    path = "/api/v1/stats",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = Vec<InboundStatsView>),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)
    )
)]
pub async fn stats(State(state): State<AppState>, _auth: ReadAuth) -> Json<Vec<InboundStatsView>> {
    Json(
        state
            .stats
            .as_ref()
            .map(|stats| stats.snapshot())
            .unwrap_or_default(),
    )
}

/// Per-client counters. Clients appear once they have authenticated at least one connection.
#[utoipa::path(
    get,
    path = "/api/v1/stats/clients",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = Vec<ClientStatsView>),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)
    )
)]
pub async fn client_stats(
    State(state): State<AppState>,
    _auth: ReadAuth,
) -> Json<Vec<ClientStatsView>> {
    Json(
        state
            .stats
            .as_ref()
            .map(|stats| stats.client_snapshot())
            .unwrap_or_default(),
    )
}

/// Export per-user accounting samples as raw, hourly or daily series.
#[utoipa::path(
    get,
    path = "/api/v1/accounting/export",
    security(("bearer_auth" = [])),
    params(
        ("window" = Option<String>, Query, description = "raw (default), hour or day"),
        ("from" = Option<String>, Query, description = "inclusive lower bound on sampled_at"),
        ("to" = Option<String>, Query, description = "inclusive upper bound on sampled_at")
    ),
    responses(
        (status = 200, body = AccountingExportView),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)
    )
)]
pub async fn accounting_export(
    State(state): State<AppState>,
    _auth: ReadAuth,
    Query(query): Query<AccountingQuery>,
) -> Result<Json<AccountingExportView>, (StatusCode, Json<ErrorBody>)> {
    let window = query.window.unwrap_or_else(|| "raw".to_string());
    let database = state.database.lock().map_err(internal)?;
    let series = crate::accounting::export(
        database.connection(),
        &window,
        query.from.as_deref(),
        query.to.as_deref(),
    )
    .map_err(|error| match error {
        crate::accounting::AccountingError::InvalidWindow(_) => {
            failure(StatusCode::BAD_REQUEST, "invalid_window", error.to_string())
        }
        other => internal(other),
    })?;
    Ok(Json(AccountingExportView {
        window,
        from: query.from,
        to: query.to,
        series: series
            .into_iter()
            .map(|point| AccountingPointView {
                email: point.email,
                sampled_at: point.sampled_at,
                up_bytes: point.up_bytes,
                down_bytes: point.down_bytes,
            })
            .collect(),
    }))
}

/// Clients with at least one active authenticated connection right now.
#[utoipa::path(
    get,
    path = "/api/v1/stats/online",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = Vec<OnlineClientView>),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)
    )
)]
pub async fn online_clients(
    State(state): State<AppState>,
    _auth: ReadAuth,
) -> Json<Vec<OnlineClientView>> {
    Json(
        state
            .stats
            .as_ref()
            .map(|stats| stats.online_snapshot())
            .unwrap_or_default(),
    )
}

/// Public subscription feed. The subscription id in the path is the capability; no bearer
/// token is needed because client applications cannot hold one.
#[utoipa::path(
    get,
    path = "/sub/{sub_id}",
    security(()),
    params(
        ("sub_id" = String, Path, description = "subscription identifier"),
        ("format" = Option<String>, Query, description = "plain, base64 (default) or clash"),
        ("host" = Option<String>, Query, description = "host to advertise for wildcard inbounds")
    ),
    responses(
        (status = 200, body = String, content_type = "text/plain"),
        (status = 400, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 429, body = ErrorBody)
    )
)]
pub async fn subscription_feed(
    State(state): State<AppState>,
    Path(sub_id): Path<String>,
    Query(query): Query<SubscriptionQuery>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let now = now_seconds();
    if let Err(retry) = state.requests.check(&format!("sub:{sub_id}"), now) {
        return Err(AuthRejection::TooManyRequests(retry).into_response());
    }
    let format = match query.format.as_deref() {
        Some(value) => LinkFormat::parse(value).map_err(|error| {
            failure(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                error.to_string(),
            )
            .into_response()
        })?,
        None => LinkFormat::Base64,
    };
    let header_host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let host = query
        .host
        .clone()
        .unwrap_or_else(|| host_from_header(header_host));

    let found = {
        let database = state
            .database
            .lock()
            .map_err(|error| internal(error).into_response())?;
        subscription::for_subscription(database.connection(), &sub_id, &host)
            .map_err(subscription_failure)?
    };
    let Some(subscription) = found else {
        return Err(failure(
            StatusCode::NOT_FOUND,
            "subscription_missing",
            "no subscription with that id",
        )
        .into_response());
    };

    let mut response = Response::new(axum::body::Body::from(subscription.render(format)));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(format.content_type()),
    );
    Ok(response)
}

/// List inbounds.
#[utoipa::path(
    get,
    path = "/api/v1/inbounds",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = Vec<InboundView>),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)
    )
)]
pub async fn list_inbounds(
    State(state): State<AppState>,
    _auth: ReadAuth,
) -> Result<Json<Vec<InboundView>>, (StatusCode, Json<ErrorBody>)> {
    let database = state.database.lock().map_err(internal)?;
    let inbounds = inbounds::list(database.connection()).map_err(inbound_failure)?;
    Ok(Json(inbounds.iter().map(InboundView::from).collect()))
}

/// Create an inbound.
#[utoipa::path(
    post,
    path = "/api/v1/inbounds",
    security(("bearer_auth" = [])),
    request_body = CreateInboundRequest,
    responses(
        (status = 201, body = InboundView),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody)
    )
)]
pub async fn create_inbound(
    State(state): State<AppState>,
    auth: WriteAuth,
    Json(request): Json<CreateInboundRequest>,
) -> Result<(StatusCode, Json<InboundView>), (StatusCode, Json<ErrorBody>)> {
    let database = state.database.lock().map_err(internal)?;
    let inbound = inbounds::create(
        database.connection(),
        &request.tag,
        &request.protocol,
        request.listen.as_deref(),
        request.port,
        request.settings.as_ref(),
        now_seconds(),
    )
    .map_err(inbound_failure)?;
    if let Some(secret) = &request.secret {
        inbounds::set_credential(
            database.connection(),
            &inbound.tag,
            &Secret::new(secret.clone().into_bytes()),
        )
        .map_err(inbound_failure)?;
    }
    audit::record(
        database.connection(),
        &auth.0.token.name,
        "inbound.create",
        &format!("tag={} protocol={}", inbound.tag, inbound.protocol),
        now_seconds(),
    )
    .map_err(internal)?;
    Ok((StatusCode::CREATED, Json(InboundView::from(&inbound))))
}

/// Delete an inbound and its clients.
#[utoipa::path(
    delete,
    path = "/api/v1/inbounds/{tag}",
    security(("bearer_auth" = [])),
    params(("tag" = String, Path, description = "inbound tag")),
    responses(
        (status = 204),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)
    )
)]
pub async fn delete_inbound(
    State(state): State<AppState>,
    auth: WriteAuth,
    Path(tag): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorBody>)> {
    let database = state.database.lock().map_err(internal)?;
    inbounds::delete(database.connection(), &tag).map_err(inbound_failure)?;
    audit::record(
        database.connection(),
        &auth.0.token.name,
        "inbound.delete",
        &format!("tag={tag}"),
        now_seconds(),
    )
    .map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

/// List clients.
#[utoipa::path(
    get,
    path = "/api/v1/clients",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = Vec<ClientView>),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 429, body = ErrorBody)
    )
)]
pub async fn list_clients(
    State(state): State<AppState>,
    _auth: ReadAuth,
) -> Result<Json<Vec<ClientView>>, (StatusCode, Json<ErrorBody>)> {
    let database = state.database.lock().map_err(internal)?;
    let clients = clients::list(database.connection(), None).map_err(client_failure)?;
    Ok(Json(clients.iter().map(ClientView::from).collect()))
}

/// Create a client.
#[utoipa::path(
    post,
    path = "/api/v1/clients",
    security(("bearer_auth" = [])),
    request_body = CreateClientRequest,
    responses(
        (status = 201, body = ClientView),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody),
        (status = 429, body = ErrorBody)
    )
)]
pub async fn create_client(
    State(state): State<AppState>,
    auth: WriteAuth,
    Json(request): Json<CreateClientRequest>,
) -> Result<(StatusCode, Json<ClientView>), (StatusCode, Json<ErrorBody>)> {
    let secret = match request.secret {
        Some(text) => Secret::new(text.into_bytes()),
        None => clients::generate_secret().map_err(client_failure)?,
    };

    let database = state.database.lock().map_err(internal)?;
    let client = clients::create(
        database.connection(),
        &request.email,
        request.inbound_id,
        &secret,
        now_seconds(),
    )
    .map_err(client_failure)?;
    let client = if request.total_bytes.is_some()
        || request.expires_at.is_some()
        || request.ip_limit.is_some()
    {
        clients::set_limits(
            database.connection(),
            &client.email,
            request.total_bytes.unwrap_or(0),
            request.expires_at,
            request.ip_limit,
        )
        .map_err(client_failure)?;
        clients::get(database.connection(), &client.email)
            .map_err(client_failure)?
            .ok_or_else(|| client_failure(ClientError::NotFound(client.email.clone())))?
    } else {
        client
    };
    audit::record(
        database.connection(),
        &auth.0.token.name,
        "client.create",
        &format!("email={} inbound_id={}", client.email, client.inbound_id),
        now_seconds(),
    )
    .map_err(internal)?;
    Ok((StatusCode::CREATED, Json(ClientView::from(&client))))
}

/// Replace a client's limits and enabled state.
#[utoipa::path(
    put,
    path = "/api/v1/clients/{email}",
    security(("bearer_auth" = [])),
    params(("email" = String, Path, description = "client email")),
    request_body = UpdateClientRequest,
    responses(
        (status = 200, body = ClientView),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)
    )
)]
pub async fn update_client(
    State(state): State<AppState>,
    auth: WriteAuth,
    Path(email): Path<String>,
    Json(request): Json<UpdateClientRequest>,
) -> Result<Json<ClientView>, (StatusCode, Json<ErrorBody>)> {
    let database = state.database.lock().map_err(internal)?;
    clients::set_limits(
        database.connection(),
        &email,
        request.total_bytes,
        request.expires_at,
        request.ip_limit,
    )
    .map_err(client_failure)?;
    clients::set_enabled(database.connection(), &email, request.enabled).map_err(client_failure)?;
    let client = clients::get(database.connection(), &email)
        .map_err(client_failure)?
        .ok_or_else(|| client_failure(ClientError::NotFound(email.clone())))?;
    audit::record(
        database.connection(),
        &auth.0.token.name,
        "client.update",
        &format!(
            "email={} enabled={} total_bytes={} expires_at={:?} ip_limit={:?}",
            client.email, client.enabled, client.total_bytes, client.expires_at, client.ip_limit
        ),
        now_seconds(),
    )
    .map_err(internal)?;
    Ok(Json(ClientView::from(&client)))
}

/// Rotate a client's credential. The new secret is never returned; the subscription link
/// reflects it on the next fetch.
#[utoipa::path(
    post,
    path = "/api/v1/clients/{email}/rotate",
    security(("bearer_auth" = [])),
    params(("email" = String, Path, description = "client email")),
    responses(
        (status = 200, body = ClientView),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)
    )
)]
pub async fn rotate_client(
    State(state): State<AppState>,
    auth: WriteAuth,
    Path(email): Path<String>,
) -> Result<Json<ClientView>, (StatusCode, Json<ErrorBody>)> {
    let database = state.database.lock().map_err(internal)?;
    let client = clients::rotate_secret(database.connection(), &email).map_err(client_failure)?;
    audit::record(
        database.connection(),
        &auth.0.token.name,
        "client.rotate",
        &format!("email={}", client.email),
        now_seconds(),
    )
    .map_err(internal)?;
    Ok(Json(ClientView::from(&client)))
}

/// Delete a client.
#[utoipa::path(
    delete,
    path = "/api/v1/clients/{email}",
    security(("bearer_auth" = [])),
    params(("email" = String, Path, description = "client email")),
    responses(
        (status = 204),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)
    )
)]
pub async fn delete_client(
    State(state): State<AppState>,
    auth: WriteAuth,
    Path(email): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorBody>)> {
    let database = state.database.lock().map_err(internal)?;
    clients::delete(database.connection(), &email).map_err(client_failure)?;
    audit::record(
        database.connection(),
        &auth.0.token.name,
        "client.delete",
        &format!("email={email}"),
        now_seconds(),
    )
    .map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

/// The generation the server is running.
#[utoipa::path(
    get,
    path = "/api/v1/generations/current",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = GenerationView),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)
    )
)]
pub async fn current_generation(
    State(state): State<AppState>,
    _auth: ReadAuth,
) -> Result<Json<GenerationView>, (StatusCode, Json<ErrorBody>)> {
    let database = state.database.lock().map_err(internal)?;
    let generation = generations::current(database.connection()).map_err(internal)?;
    let generation = generation.ok_or_else(|| {
        failure(
            StatusCode::NOT_FOUND,
            "generation_missing",
            "no generation has been applied yet",
        )
    })?;
    Ok(Json(GenerationView::from(&generation)))
}

/// Make an existing generation current.
#[utoipa::path(
    post,
    path = "/api/v1/generations/{id}/activate",
    security(("bearer_auth" = [])),
    params(("id" = i64, Path, description = "generation id")),
    responses(
        (status = 200, body = GenerationView),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)
    )
)]
pub async fn activate_generation(
    State(state): State<AppState>,
    auth: WriteAuth,
    Path(id): Path<i64>,
) -> Result<Json<GenerationView>, (StatusCode, Json<ErrorBody>)> {
    let database = state.database.lock().map_err(internal)?;
    let generation = match generations::activate(database.connection(), id) {
        Ok(generation) => generation,
        Err(GenerationError::NotFound(id)) => {
            return Err(failure(
                StatusCode::NOT_FOUND,
                "generation_missing",
                format!("generation {id} does not exist"),
            ));
        }
        Err(error) => return Err(internal(error)),
    };
    audit::record(
        database.connection(),
        &auth.0.token.name,
        "generation.activate",
        &format!("id={}", generation.id),
        now_seconds(),
    )
    .map_err(internal)?;
    Ok(Json(GenerationView::from(&generation)))
}

fn host_from_header(header: &str) -> String {
    let header = header.trim();
    if let Some(rest) = header.strip_prefix('[') {
        return rest.split(']').next().unwrap_or_default().to_string();
    }
    match header.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => host.to_string(),
        _ => header.to_string(),
    }
}

fn subscription_failure(error: SubscriptionError) -> Response {
    match error {
        SubscriptionError::UnknownFormat(message) => {
            failure(StatusCode::BAD_REQUEST, "invalid_request", message).into_response()
        }
        other => internal(other).into_response(),
    }
}

/// The active server routing policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct RoutingView {
    /// Active generation; 0 before the first stored update.
    pub generation: u64,
    /// Last save time, Unix seconds; absent when no policy has been stored.
    pub updated_at: Option<i64>,
    /// Active policy document.
    pub policy: RoutingPolicy,
}

/// Health of a concrete outbound in the active routing generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServerProbeHealth {
    /// This outbound has no probe configured.
    Unmonitored,
    /// No probe has completed.
    Pending,
    /// A fresh probe observation found the outbound reachable.
    Healthy,
    /// A fresh probe observation found the outbound unreachable.
    Unreachable,
    /// The latest observation is too old for selection.
    Stale,
}

/// Read-only health for one member of a server balancer group.
#[derive(Debug, Serialize, ToSchema)]
pub struct ServerBalancerMemberView {
    /// Concrete outbound tag.
    pub tag: String,
    /// Latest probe health.
    pub health: ServerProbeHealth,
    /// Age of the last probe report.
    pub age_ms: Option<u64>,
    /// Latest successful latency when the report is fresh.
    pub latency_ms: Option<u64>,
    /// Number of attempts in the fresh rolling sample.
    pub samples: Option<usize>,
    /// Number of failed attempts in the fresh rolling sample.
    pub failures: Option<usize>,
}

/// Resolved configuration and active probes for a server balancer.
#[derive(Debug, Serialize, ToSchema)]
pub struct ServerBalancerGroupView {
    /// Group tag.
    pub tag: String,
    /// Selection strategy.
    pub strategy: RoutingStrategy,
    /// Member health in selection order.
    pub members: Vec<ServerBalancerMemberView>,
    /// Configured backup outbound, when present.
    pub fallback: Option<String>,
}

/// Active server balancer state.
#[derive(Debug, Serialize, ToSchema)]
pub struct ServerBalancerStatusView {
    /// Live routing generation, zero before any update.
    pub generation: u64,
    /// Active balancer groups in tag order.
    pub groups: Vec<ServerBalancerGroupView>,
}

fn probe_health(
    monitored: bool,
    observation: Option<&BalancerObservation>,
    now: std::time::Instant,
    max_age: std::time::Duration,
) -> ServerProbeHealth {
    match observation {
        Some(reading) if now.saturating_duration_since(reading.observed_at) > max_age => {
            ServerProbeHealth::Stale
        }
        Some(reading) if reading.healthy => ServerProbeHealth::Healthy,
        Some(_) => ServerProbeHealth::Unreachable,
        None if monitored => ServerProbeHealth::Pending,
        None => ServerProbeHealth::Unmonitored,
    }
}

/// Read active server balancers without advancing their selection state.
#[utoipa::path(
    get,
    path = "/api/v1/routing/balancers",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = ServerBalancerStatusView),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 429, body = ErrorBody)
    )
)]
pub async fn get_server_balancers(
    State(state): State<AppState>,
    _auth: ReadAuth,
) -> Json<ServerBalancerStatusView> {
    let Some(routing) = state.routing else {
        return Json(ServerBalancerStatusView {
            generation: 0,
            groups: Vec::new(),
        });
    };
    let snapshot = routing.snapshot();
    let (max_age, readings) = snapshot.balancer_observations();
    let now = std::time::Instant::now();
    let milliseconds =
        |duration: std::time::Duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
    let mut groups: Vec<_> = snapshot
        .balancers()
        .map(|(tag, group)| {
            let strategy = match group.strategy() {
                BalancerStrategy::Random => RoutingStrategy::Random,
                BalancerStrategy::RoundRobin => RoutingStrategy::RoundRobin,
                BalancerStrategy::Failover => RoutingStrategy::Failover,
                BalancerStrategy::LeastPing => RoutingStrategy::LeastPing,
                BalancerStrategy::LeastLoad(_) => RoutingStrategy::LeastLoad,
            };
            let members = group
                .members()
                .map(|tag| {
                    let monitored = snapshot.observatory().is_some_and(|settings| {
                        settings.subjects.iter().any(|subject| subject == tag)
                    });
                    let reading = readings.get(tag);
                    let health = probe_health(monitored, reading, now, max_age);
                    let fresh = reading.filter(|_| health != ServerProbeHealth::Stale);
                    ServerBalancerMemberView {
                        tag: tag.to_string(),
                        health,
                        age_ms: reading.map(|value| {
                            milliseconds(now.saturating_duration_since(value.observed_at))
                        }),
                        latency_ms: fresh.and_then(|value| value.rtt).map(milliseconds),
                        samples: fresh
                            .and_then(|value| value.samples)
                            .map(|samples| samples.total),
                        failures: fresh
                            .and_then(|value| value.samples)
                            .map(|samples| samples.failed),
                    }
                })
                .collect();
            ServerBalancerGroupView {
                tag: tag.to_string(),
                strategy,
                members,
                fallback: group.fallback().map(str::to_string),
            }
        })
        .collect();
    groups.sort_by(|left, right| left.tag.cmp(&right.tag));
    Json(ServerBalancerStatusView {
        generation: snapshot.generation(),
        groups,
    })
}

fn routing_failure(error: ServerPolicyError) -> (StatusCode, Json<ErrorBody>) {
    match error {
        ServerPolicyError::Invalid(message) => {
            failure(StatusCode::BAD_REQUEST, "invalid_routing", message)
        }
        other @ (ServerPolicyError::Decode(_) | ServerPolicyError::Sqlite(_)) => internal(other),
    }
}

/// Read the active server routing policy.
#[utoipa::path(
    get,
    path = "/api/v1/routing",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = RoutingView),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 429, body = ErrorBody)
    )
)]
pub async fn get_routing(
    State(state): State<AppState>,
    _auth: ReadAuth,
) -> Result<Json<RoutingView>, (StatusCode, Json<ErrorBody>)> {
    let database = state.database.lock().map_err(internal)?;
    let stored = server_policy::load(database.connection()).map_err(routing_failure)?;
    let view = match stored {
        Some(stored) => RoutingView {
            generation: stored.generation,
            updated_at: Some(stored.updated_at),
            policy: stored.policy,
        },
        None => RoutingView {
            generation: 0,
            updated_at: None,
            policy: RoutingPolicy::default(),
        },
    };
    Ok(Json(view))
}

/// Validate, store and atomically apply a server routing policy.
#[utoipa::path(
    put,
    path = "/api/v1/routing",
    security(("bearer_auth" = [])),
    request_body = RoutingPolicy,
    responses(
        (status = 200, body = RoutingView),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 429, body = ErrorBody)
    )
)]
pub async fn update_routing(
    State(state): State<AppState>,
    auth: WriteAuth,
    Json(policy): Json<RoutingPolicy>,
) -> Result<Json<RoutingView>, (StatusCode, Json<ErrorBody>)> {
    let now = now_seconds();
    let view = {
        let database = state.database.lock().map_err(internal)?;
        let saved: SavedRoutingPolicy =
            server_policy::save(database.connection(), &policy, now).map_err(routing_failure)?;
        audit::record(
            database.connection(),
            &auth.0.token.name,
            "routing.update",
            &format!(
                "generation={} rules={}",
                saved.generation,
                policy.rules.len()
            ),
            now,
        )
        .map_err(internal)?;
        let view = RoutingView {
            generation: saved.generation,
            updated_at: Some(saved.updated_at),
            policy: policy.clone(),
        };
        if let Some(routing) = &state.routing {
            let _ = routing.replace(saved.router);
        }
        view
    };
    if let Some(hook) = &state.routing_hook {
        hook(&policy);
    }
    Ok(Json(view))
}

/// Build the router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/api/v1/routing/balancers", get(get_server_balancers))
        .route("/docs", get(swagger_ui))
        .route("/docs/openapi.json", get(openapi_document))
        .route("/metrics", get(metrics))
        .route("/sub/{sub_id}", get(subscription_feed))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/v1/stats", get(stats))
        .route("/api/v1/stats/clients", get(client_stats))
        .route("/api/v1/accounting/export", get(accounting_export))
        .route("/api/v1/stats/online", get(online_clients))
        .route("/api/v1/inbounds", get(list_inbounds).post(create_inbound))
        .route(
            "/api/v1/inbounds/{tag}",
            axum::routing::delete(delete_inbound),
        )
        .route("/api/v1/clients", get(list_clients).post(create_client))
        .route(
            "/api/v1/clients/{email}",
            put(update_client).delete(delete_client),
        )
        .route("/api/v1/clients/{email}/rotate", post(rotate_client))
        .route("/api/v1/generations/current", get(current_generation))
        .route(
            "/api/v1/generations/{id}/activate",
            post(activate_generation),
        )
        .route("/api/v1/routing", get(get_routing).put(update_routing))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            track_http_metrics,
        ))
        .with_state(state)
}

/// The OpenAPI document, derived from the handlers above.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "ordonnanz control API",
        description = "Clients, generations, stats and health for the ordonnanz server. Every endpoint except /healthz, /metrics and /sub/{sub_id} needs a bearer token with the read or write scope.",
        version = "0.1.0"
    ),
    paths(
        health,
        metrics,
        subscription_feed,
        login,
        logout,
        me,
        list_inbounds,
        create_inbound,
        stats,
        client_stats,
        online_clients,
        accounting_export,
        delete_inbound,
        list_clients,
        create_client,
        update_client,
        delete_client,
        rotate_client,
        current_generation,
        activate_generation,
        get_routing,
        get_server_balancers,
        update_routing
    ),
    components(schemas(
        crate::daemon::PostQuantumPolicy,
        crate::daemon::PostQuantumKeyExchange,
        crate::daemon::PostQuantumAuthentication,
        crate::daemon::PostQuantumStatus,
        crate::daemon::StatusResponse,
        crate::daemon::OutboundTlsStatus,
        crate::daemon::TlsKeyExchangeStatus,
        crate::daemon::SecuritySettings,
        crate::daemon::SecurityTipUpdate,
        Health,
        ClientView,
        CreateClientRequest,
        UpdateClientRequest,
        GenerationView,
        OnlineClientView,
        AccountingPointView,
        AccountingExportView,
        LoginRequest,
        LoginResponse,
        MeView,
        LogoutResponse,
        RoutingView,
        RoutingPolicy,
        RoutingRule,
        RoutingAction,
        RoutingEgress,
        RoutingOutbound,
        RoutingOutboundKind,
        RoutingBalancer,
        RoutingLeastLoad,
        RoutingOutboundCost,
        RoutingNetwork,
        RoutingStrategy,
        RoutingObservatory,
        RoutingBurstProbe,
        ServerBalancerStatusView,
        ServerBalancerGroupView,
        ServerBalancerMemberView,
        ServerProbeHealth,
        ErrorBody,
        ErrorDetail
    ))
)]
pub struct ControlApi;

fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt;

    fn state() -> AppState {
        let database = Database::open_in_memory().expect("migrates");
        database
            .connection()
            .execute(
                "INSERT INTO inbounds (tag, protocol, created_at) VALUES ('in', 'vless', 0)",
                [],
            )
            .expect("inbound");
        AppState::new(database)
    }

    fn token(state: &AppState, scopes: &[Scope]) -> String {
        let database = state.database.lock().expect("lock");
        auth::create_token(database.connection(), "test", scopes, 1)
            .expect("creates")
            .1
    }

    async fn body_json(response: axum::response::Response) -> serde_json::Value {
        let bytes = to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body");
        serde_json::from_slice(&bytes).expect("json")
    }

    fn request(method: &str, uri: &str, token: Option<&str>, body: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if body.is_some() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        builder
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
            .expect("request")
    }

    fn request_with_headers(
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        if body.is_some() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        builder
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
            .expect("request")
    }

    #[tokio::test]
    async fn metrics_are_scrapable_without_a_token_and_count_requests() {
        let app = router(state());
        for _ in 0..2 {
            let response = app
                .clone()
                .oneshot(request("GET", "/healthz", None, None))
                .await
                .expect("response");
            assert_eq!(response.status(), StatusCode::OK);
        }
        let unauthorized = app
            .clone()
            .oneshot(request("GET", "/api/v1/clients", None, None))
            .await
            .expect("response");
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

        let response = app
            .oneshot(request("GET", "/metrics", None, None))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert_eq!(content_type, PROMETHEUS_CONTENT_TYPE);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body");
        let text = String::from_utf8(body.to_vec()).expect("utf-8");
        assert!(
            text.contains("# TYPE ordonnanz_http_requests_total counter"),
            "{text}"
        );
        assert!(
            text.contains(
                "ordonnanz_http_requests_total{method=\"GET\",path=\"/healthz\",status=\"200\"} 2"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "ordonnanz_http_requests_total{method=\"GET\",path=\"/api/v1/clients\",status=\"401\"} 1"
            ),
            "{text}"
        );
    }

    #[tokio::test]
    async fn server_balancer_status_requires_read_scope_and_reports_generation_health() {
        let base = state();
        let read = token(&base, &[Scope::Read]);
        let policy: RoutingPolicy = serde_json::from_value(serde_json::json!({
            "balancers": [{"tag": "group", "strategy": "least_ping", "members": ["direct"]}],
            "observatory": {"mode": "background", "subject_selector": ["direct"],
                "probe_url": "https://probe.example/health"}
        }))
        .expect("policy");
        let compiled = server_policy::compile(&policy, 4).expect("compiles");
        compiled.record_observation(
            "direct".into(),
            BalancerObservation {
                observed_at: std::time::Instant::now(),
                healthy: true,
                rtt: Some(std::time::Duration::from_millis(12)),
                samples: None,
            },
        );
        let app = router(base.with_routing(Arc::new(HotServerRouter::new(compiled))));
        let path = "/api/v1/routing/balancers";
        let response = app
            .clone()
            .oneshot(request("GET", path, None, None))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let response = app
            .clone()
            .oneshot(request("GET", path, Some(&read), None))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["generation"], 4);
        assert_eq!(body["groups"][0]["strategy"], "least_ping");
        assert_eq!(body["groups"][0]["members"][0]["health"], "healthy");
        assert_eq!(body["groups"][0]["members"][0]["latency_ms"], 12);
        let response = app
            .oneshot(request("GET", "/metrics", None, None))
            .await
            .expect("metrics");
        let body = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .expect("body");
        let metrics = std::str::from_utf8(&body).expect("metrics text");
        assert!(
            metrics.contains("ordonnanz_server_balancer_probe_outbounds{status=\"healthy\"} 1")
        );
    }

    #[tokio::test]
    async fn routing_update_swaps_the_router_and_invokes_the_outbound_hook() {
        let base = state();
        let write = token(&base, &[Scope::Read, Scope::Write]);
        let seen = Arc::new(std::sync::Mutex::new(Vec::<RoutingPolicy>::new()));
        let seen_hook = Arc::clone(&seen);
        let compiled = ordonnanz_route::ServerRouter::compile(
            &[],
            ordonnanz_route::ServerAction::Route {
                outbound: "direct".to_string(),
            },
            &[],
            &[],
        )
        .expect("compiles");
        let hot = Arc::new(HotServerRouter::new(compiled));
        let before = hot.generation();
        let app = router(
            base.with_routing(Arc::clone(&hot))
                .with_routing_hook(Arc::new(move |policy: &RoutingPolicy| {
                    seen_hook.lock().expect("seen lock").push(policy.clone());
                })),
        );
        let valid = r#"{
            "rules":[{"action":{"kind":"route","outbound":"via-if"}}],
            "final_action":{"kind":"route","outbound":"direct"},
            "egresses":[],
            "balancers":[],
            "outbounds":[{"tag":"via-if","kind":"direct","interface":"eth0","mark":7}]
        }"#;
        let response = app
            .clone()
            .oneshot(request("PUT", "/api/v1/routing", Some(&write), Some(valid)))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["generation"], 1);
        assert_eq!(body["policy"]["outbounds"][0]["tag"], "via-if");
        assert_eq!(hot.generation(), before.saturating_add(1));
        let snapshot = hot.snapshot();
        let named = snapshot.named_outbounds().expect("pinned outbounds");
        assert_eq!(named["via-if"].mark, Some(7));
        assert_eq!(seen.lock().expect("seen").len(), 1);
        assert_eq!(seen.lock().expect("seen")[0].outbounds[0].mark, Some(7));

        let invalid = r#"{
            "rules":[{"action":{"kind":"route","outbound":"missing"}}],
            "final_action":{"kind":"route","outbound":"direct"},
            "egresses":[],
            "balancers":[],
            "outbounds":[]
        }"#;
        let response = app
            .oneshot(request(
                "PUT",
                "/api/v1/routing",
                Some(&write),
                Some(invalid),
            ))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            body_json(response).await["error"]["code"],
            "invalid_routing"
        );
        assert_eq!(seen.lock().expect("seen").len(), 1);
        assert_eq!(hot.generation(), before.saturating_add(1));
    }

    #[tokio::test]
    async fn health_needs_no_token() {
        let app = router(state());
        let response = app
            .oneshot(request("GET", "/healthz", None, None))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_request_without_a_token_is_unauthorized() {
        let app = router(state());
        let response = app
            .oneshot(request("GET", "/api/v1/clients", None, None))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(body_json(response).await["error"]["code"], "unauthorized");
    }

    #[tokio::test]
    async fn an_unknown_token_is_unauthorized() {
        let app = router(state());
        let response = app
            .oneshot(request("GET", "/api/v1/clients", Some("nope"), None))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_read_token_cannot_write() {
        let state = state();
        let token = token(&state, &[Scope::Read]);
        let app = router(state);
        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/v1/clients",
                Some(&token),
                Some(r#"{"email":"a@example","inbound_id":1}"#),
            ))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(body_json(response).await["error"]["code"], "forbidden");

        let read = app
            .oneshot(request("GET", "/api/v1/clients", Some(&token), None))
            .await
            .expect("response");
        assert_eq!(read.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_write_token_creates_without_exposing_the_secret() {
        let state = state();
        let token = token(&state, &[Scope::Read, Scope::Write]);
        let app = router(state);
        let response = app
            .oneshot(request(
                "POST",
                "/api/v1/clients",
                Some(&token),
                Some(r#"{"email":"alice@example","inbound_id":1}"#),
            ))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = body_json(response).await;
        assert_eq!(body["email"], "alice@example");
        assert!(body.get("secret").is_none());
    }

    #[tokio::test]
    async fn repeated_auth_failures_are_rate_limited_with_retry_after() {
        let database = Database::open_in_memory().expect("migrates");
        let app = router(AppState::with_limits(database, 100, 2));

        for _ in 0..2 {
            let response = app
                .clone()
                .oneshot(request("GET", "/api/v1/clients", Some("wrong"), None))
                .await
                .expect("response");
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }

        let limited = app
            .oneshot(request("GET", "/api/v1/clients", Some("wrong"), None))
            .await
            .expect("response");
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(limited.headers().contains_key(header::RETRY_AFTER));
        assert_eq!(body_json(limited).await["error"]["code"], "rate_limited");
    }

    #[tokio::test]
    async fn the_request_window_is_enforced_per_token() {
        let database = Database::open_in_memory().expect("migrates");
        let state = AppState::with_limits(database, 1, 100);
        let token = token(&state, &[Scope::Read]);
        let app = router(state);

        let first = app
            .clone()
            .oneshot(request("GET", "/api/v1/clients", Some(&token), None))
            .await
            .expect("response");
        assert_eq!(first.status(), StatusCode::OK);

        let second = app
            .oneshot(request("GET", "/api/v1/clients", Some(&token), None))
            .await
            .expect("response");
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn the_generation_endpoints_report_and_activate() {
        let state = state();
        let token = token(&state, &[Scope::Read, Scope::Write]);
        {
            let database = state.database.lock().expect("lock");
            generations::save(database.connection(), "{\"v\":1}", 1).expect("first");
            generations::save(database.connection(), "{\"v\":2}", 2).expect("second");
        }
        let app = router(state);

        let current = app
            .clone()
            .oneshot(request(
                "GET",
                "/api/v1/generations/current",
                Some(&token),
                None,
            ))
            .await
            .expect("response");
        assert_eq!(current.status(), StatusCode::OK);
        assert_eq!(body_json(current).await["id"], 2);

        let activated = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/v1/generations/1/activate",
                Some(&token),
                None,
            ))
            .await
            .expect("response");
        assert_eq!(activated.status(), StatusCode::OK);
        assert_eq!(body_json(activated).await["id"], 1);

        let missing = app
            .oneshot(request(
                "POST",
                "/api/v1/generations/99/activate",
                Some(&token),
                None,
            ))
            .await
            .expect("response");
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    struct StubStats;

    impl Stats for StubStats {
        fn snapshot(&self) -> Vec<InboundStatsView> {
            vec![InboundStatsView {
                tag: "trojan-in".to_string(),
                bytes_up: 10,
                bytes_down: 20,
                connections: 1,
                rejected: 0,
            }]
        }

        fn client_snapshot(&self) -> Vec<ClientStatsView> {
            vec![ClientStatsView {
                inbound_tag: "trojan-in".to_string(),
                email: "alice@example".to_string(),
                bytes_up: 7,
                bytes_down: 9,
                connections: 1,
            }]
        }

        fn online_snapshot(&self) -> Vec<OnlineClientView> {
            vec![OnlineClientView {
                inbound_tag: "trojan-in".to_string(),
                email: "alice@example".to_string(),
                active_connections: 2,
            }]
        }
    }

    #[tokio::test]
    async fn stats_need_the_read_scope_and_report_counts() {
        let state = state().with_stats(Arc::new(StubStats));
        let token = token(&state, &[Scope::Read]);
        let app = router(state);

        let response = app
            .clone()
            .oneshot(request("GET", "/api/v1/stats", Some(&token), None))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body[0]["tag"], "trojan-in");
        assert_eq!(body[0]["bytes_up"], 10);

        let anonymous = app
            .clone()
            .oneshot(request("GET", "/api/v1/stats", None, None))
            .await
            .expect("response");
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

        let clients = app
            .clone()
            .oneshot(request("GET", "/api/v1/stats/clients", Some(&token), None))
            .await
            .expect("response");
        assert_eq!(clients.status(), StatusCode::OK);
        let body = body_json(clients).await;
        assert_eq!(body[0]["email"], "alice@example");
        assert_eq!(body[0]["bytes_up"], 7);
        assert_eq!(body[0]["inbound_tag"], "trojan-in");

        let anonymous_clients = app
            .clone()
            .oneshot(request("GET", "/api/v1/stats/clients", None, None))
            .await
            .expect("response");
        assert_eq!(anonymous_clients.status(), StatusCode::UNAUTHORIZED);

        let online = app
            .clone()
            .oneshot(request("GET", "/api/v1/stats/online", Some(&token), None))
            .await
            .expect("response");
        assert_eq!(online.status(), StatusCode::OK);
        let body = body_json(online).await;
        assert_eq!(body[0]["email"], "alice@example");
        assert_eq!(body[0]["active_connections"], 2);
        assert_eq!(body[0]["inbound_tag"], "trojan-in");

        let anonymous_online = app
            .oneshot(request("GET", "/api/v1/stats/online", None, None))
            .await
            .expect("response");
        assert_eq!(anonymous_online.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn an_inbound_is_created_listed_and_deleted() {
        let state = state();
        let token = token(&state, &[Scope::Read, Scope::Write]);
        let app = router(state);

        let created = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/v1/inbounds",
                Some(&token),
                Some(r#"{"tag":"vless-in","protocol":"vless","port":443}"#),
            ))
            .await
            .expect("response");
        assert_eq!(created.status(), StatusCode::CREATED);

        let listed = app
            .clone()
            .oneshot(request("GET", "/api/v1/inbounds", Some(&token), None))
            .await
            .expect("response");
        assert_eq!(listed.status(), StatusCode::OK);
        let body = body_json(listed).await;
        assert!(
            body.as_array()
                .expect("array")
                .iter()
                .any(|entry| entry["tag"] == "vless-in"),
            "the created inbound is listed: {body}"
        );

        let deleted = app
            .clone()
            .oneshot(request(
                "DELETE",
                "/api/v1/inbounds/vless-in",
                Some(&token),
                None,
            ))
            .await
            .expect("response");
        assert_eq!(deleted.status(), StatusCode::NO_CONTENT);

        let duplicate = app
            .oneshot(request(
                "POST",
                "/api/v1/inbounds",
                Some(&token),
                Some(r#"{"tag":"vless-in","protocol":"vless"}"#),
            ))
            .await
            .expect("response");
        assert_eq!(duplicate.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn client_limits_are_set_on_create_and_replaced_with_put() {
        let state = state();
        let write_token = token(&state, &[Scope::Read, Scope::Write]);
        let read_token = {
            let database = state.database.lock().expect("lock");
            auth::create_token(database.connection(), "reader", &[Scope::Read], 1)
                .expect("creates")
                .1
        };
        let app = router(state);

        let inbound = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/v1/inbounds",
                Some(&write_token),
                Some(r#"{"tag":"trojan-in","protocol":"trojan","port":443}"#),
            ))
            .await
            .expect("response");
        let inbound_id = body_json(inbound).await["id"].as_i64().expect("inbound id");

        let created = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/v1/clients",
                Some(&write_token),
                Some(&format!(
                    r#"{{"email":"alice@example","inbound_id":{inbound_id},"total_bytes":1000,"expires_at":2500000000,"ip_limit":3}}"#
                )),
            ))
            .await
            .expect("response");
        assert_eq!(created.status(), StatusCode::CREATED);
        let body = body_json(created).await;
        assert_eq!(body["total_bytes"], 1000);
        assert_eq!(body["used_bytes"], 0);
        assert_eq!(body["expires_at"], 2_500_000_000_i64);
        assert_eq!(body["ip_limit"], 3);
        assert_eq!(body["enabled"], true);

        let replaced = app
            .clone()
            .oneshot(request(
                "PUT",
                "/api/v1/clients/alice@example",
                Some(&write_token),
                Some(r#"{"total_bytes":0,"expires_at":null,"ip_limit":null,"enabled":false}"#),
            ))
            .await
            .expect("response");
        assert_eq!(replaced.status(), StatusCode::OK);
        let body = body_json(replaced).await;
        assert_eq!(body["total_bytes"], 0);
        assert!(body["expires_at"].is_null());
        assert!(body["ip_limit"].is_null());
        assert_eq!(body["enabled"], false);

        let forbidden = app
            .clone()
            .oneshot(request(
                "PUT",
                "/api/v1/clients/alice@example",
                Some(&read_token),
                Some(r#"{"total_bytes":1,"expires_at":null,"enabled":true}"#),
            ))
            .await
            .expect("response");
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

        let missing = app
            .oneshot(request(
                "PUT",
                "/api/v1/clients/missing@example",
                Some(&write_token),
                Some(r#"{"total_bytes":1,"expires_at":null,"enabled":true}"#),
            ))
            .await
            .expect("response");
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_subscription_feed_serves_the_clients_link_in_each_format() {
        let state = state();
        let token = token(&state, &[Scope::Read, Scope::Write]);
        let app = router(state.clone());

        let created = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/v1/inbounds",
                Some(&token),
                Some(
                    r#"{"tag":"trojan-in","protocol":"trojan","port":443,"secret":"inbound-secret"}"#,
                ),
            ))
            .await
            .expect("response");
        assert_eq!(created.status(), StatusCode::CREATED);
        let inbound_id = body_json(created).await["id"].as_i64().expect("inbound id");
        let created = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/v1/clients",
                Some(&token),
                Some(&format!(
                    r#"{{"email":"alice@example","inbound_id":{inbound_id},"secret":"client-password"}}"#
                )),
            ))
            .await
            .expect("response");
        assert_eq!(created.status(), StatusCode::CREATED);

        let sub_id = {
            let database = state.database.lock().expect("lock");
            clients::get(database.connection(), "alice@example")
                .expect("query")
                .expect("exists")
                .sub_id
        };

        let plain = app
            .clone()
            .oneshot(request(
                "GET",
                &format!("/sub/{sub_id}?format=plain&host=proxy.example"),
                None,
                None,
            ))
            .await
            .expect("response");
        assert_eq!(plain.status(), StatusCode::OK);
        assert!(
            plain
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("text/plain")),
            "plain content type"
        );
        let body = axum::body::to_bytes(plain.into_body(), 4096)
            .await
            .expect("body");
        assert_eq!(
            String::from_utf8(body.to_vec()).expect("utf-8"),
            "trojan://client-password@proxy.example:443#alice%40example\n"
        );

        let encoded = app
            .clone()
            .oneshot(request(
                "GET",
                &format!("/sub/{sub_id}?host=proxy.example"),
                None,
                None,
            ))
            .await
            .expect("response");
        assert_eq!(encoded.status(), StatusCode::OK);
        let body = axum::body::to_bytes(encoded.into_body(), 4096)
            .await
            .expect("body");
        let decoded = String::from_utf8(body.to_vec()).expect("utf-8");
        let entries = subscription::parse_feed(LinkFormat::Base64, &decoded)
            .expect("decodes the base64 feed");
        assert_eq!(entries.len(), 1);
        let parsed = &entries[0];
        assert_eq!(parsed.host, "proxy.example");
        assert_eq!(parsed.port, 443);
        assert_eq!(
            parsed.protocol,
            subscription::LinkProtocol::Trojan {
                password: "client-password".to_string()
            }
        );
        let plain_entries =
            subscription::parse_feed(LinkFormat::Plain, &format!("{}\n", parsed.link()))
                .expect("plain feed");
        assert_eq!(plain_entries, entries);

        let clash = app
            .clone()
            .oneshot(request(
                "GET",
                &format!("/sub/{sub_id}?format=clash&host=proxy.example"),
                None,
                None,
            ))
            .await
            .expect("response");
        assert_eq!(clash.status(), StatusCode::OK);
        let body = axum::body::to_bytes(clash.into_body(), 4096)
            .await
            .expect("body");
        let yaml = String::from_utf8(body.to_vec()).expect("utf-8");
        assert!(yaml.contains("type: trojan"), "{yaml}");
        assert!(yaml.contains("server: \"proxy.example\""), "{yaml}");

        // The Host header is the fallback host when no query override is given.
        let hosted = app
            .clone()
            .oneshot(request(
                "GET",
                &format!("/sub/{sub_id}?format=plain"),
                None,
                None,
            ))
            .await
            .expect("response");
        assert_eq!(hosted.status(), StatusCode::OK);

        let unknown_format = app
            .clone()
            .oneshot(request(
                "GET",
                &format!("/sub/{sub_id}?format=xml"),
                None,
                None,
            ))
            .await
            .expect("response");
        assert_eq!(unknown_format.status(), StatusCode::BAD_REQUEST);

        let missing = app
            .clone()
            .oneshot(request("GET", "/sub/does-not-exist", None, None))
            .await
            .expect("response");
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);

        // A disabled client's subscription is gone.
        {
            let database = state.database.lock().expect("lock");
            clients::set_enabled(database.connection(), "alice@example", false).expect("disable");
        }
        let disabled = app
            .oneshot(request("GET", &format!("/sub/{sub_id}"), None, None))
            .await
            .expect("response");
        assert_eq!(disabled.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn subscription_requests_are_rate_limited() {
        let database = Database::open_in_memory().expect("migrates");
        let state = AppState::with_limits(database, 2, 5);
        let app = router(state);
        let mut last = None;
        for _ in 0..3 {
            last = Some(
                app.clone()
                    .oneshot(request("GET", "/sub/anything", None, None))
                    .await
                    .expect("response"),
            );
        }
        let response = last.expect("third response");
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(response.headers().contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    async fn the_openapi_document_lists_the_handlers() {
        let document = crate::openapi_json().expect("renders");
        let json: serde_json::Value = serde_json::from_str(&document).expect("parses");
        let paths = json["paths"].as_object().expect("paths object");
        for path in [
            "/healthz",
            "/metrics",
            "/sub/{sub_id}",
            "/api/login",
            "/api/logout",
            "/api/me",
            "/api/v1/inbounds",
            "/api/v1/inbounds/{tag}",
            "/api/v1/clients",
            "/api/v1/clients/{email}",
            "/api/v1/stats",
            "/api/v1/stats/clients",
            "/api/v1/stats/online",
            "/api/v1/accounting/export",
            "/api/v1/generations/current",
            "/api/v1/generations/{id}/activate",
        ] {
            assert!(paths.contains_key(path), "missing OpenAPI path {path}");
        }
        assert!(
            paths["/api/v1/clients/{email}"]["put"].is_object(),
            "the limits PUT is documented"
        );
        assert!(
            json["components"]["securitySchemes"]
                .get("bearer_auth")
                .is_some(),
            "the bearer scheme is declared"
        );
    }
    #[tokio::test]
    async fn mutating_endpoints_append_audit_entries_without_secrets() {
        let state = state();
        let token = token(&state, &[Scope::Read, Scope::Write]);
        let app = router(state.clone());
        let secret = "super-secret-client-credential";

        let created_inbound = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/v1/inbounds",
                Some(&token),
                Some(
                    r#"{"tag":"second","protocol":"trojan","port":443,"secret":"inbound-secret"}"#,
                ),
            ))
            .await
            .expect("response");
        assert_eq!(created_inbound.status(), StatusCode::CREATED);

        let created_client = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/v1/clients",
                Some(&token),
                Some(&format!(
                    r#"{{"email":"audited@example","inbound_id":1,"secret":"{secret}","total_bytes":1000}}"#
                )),
            ))
            .await
            .expect("response");
        assert_eq!(created_client.status(), StatusCode::CREATED);

        let updated = app
            .clone()
            .oneshot(request(
                "PUT",
                "/api/v1/clients/audited@example",
                Some(&token),
                Some(r#"{"total_bytes":2000,"expires_at":100,"enabled":false}"#),
            ))
            .await
            .expect("response");
        assert_eq!(updated.status(), StatusCode::OK);

        let deleted_client = app
            .clone()
            .oneshot(request(
                "DELETE",
                "/api/v1/clients/audited@example",
                Some(&token),
                None,
            ))
            .await
            .expect("response");
        assert_eq!(deleted_client.status(), StatusCode::NO_CONTENT);

        let deleted_inbound = app
            .clone()
            .oneshot(request(
                "DELETE",
                "/api/v1/inbounds/second",
                Some(&token),
                None,
            ))
            .await
            .expect("response");
        assert_eq!(deleted_inbound.status(), StatusCode::NO_CONTENT);

        {
            let database = state.database.lock().expect("lock");
            generations::save(database.connection(), "{\"v\":1}", 1).expect("generation");
        }
        let activated = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/v1/generations/1/activate",
                Some(&token),
                None,
            ))
            .await
            .expect("response");
        assert_eq!(activated.status(), StatusCode::OK);

        // A read request never adds an audit row.
        let listed = app
            .oneshot(request("GET", "/api/v1/clients", Some(&token), None))
            .await
            .expect("response");
        assert_eq!(listed.status(), StatusCode::OK);

        let entries = {
            let database = state.database.lock().expect("lock");
            audit::list(database.connection(), 50).expect("audit list")
        };
        let actions: Vec<&str> = entries.iter().map(|entry| entry.action.as_str()).collect();
        assert_eq!(
            actions,
            vec![
                "generation.activate",
                "inbound.delete",
                "client.delete",
                "client.update",
                "client.create",
                "inbound.create",
            ]
        );
        for entry in &entries {
            assert_eq!(entry.actor, "test");
            assert!(!entry.detail.contains(secret), "client secret leaked");
            assert!(
                !entry.detail.contains("inbound-secret"),
                "inbound secret leaked"
            );
        }
        assert!(entries[0].detail.contains("id=1"));
    }
    #[tokio::test]
    async fn docs_serves_swagger_ui_and_the_openapi_document_without_a_token() {
        let app = router(state());

        let page = app
            .clone()
            .oneshot(request("GET", "/docs", None, None))
            .await
            .expect("response");
        assert_eq!(page.status(), StatusCode::OK);
        assert!(
            page.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("text/html")),
            "swagger UI is HTML"
        );
        let body = to_bytes(page.into_body(), 64 * 1024).await.expect("body");
        let html = String::from_utf8(body.to_vec()).expect("utf-8");
        assert!(html.contains("SwaggerUIBundle"));
        assert!(html.contains("/docs/openapi.json"));

        let document = app
            .oneshot(request("GET", "/docs/openapi.json", None, None))
            .await
            .expect("response");
        assert_eq!(document.status(), StatusCode::OK);
        assert_eq!(
            document
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/json")
        );
        let body = to_bytes(document.into_body(), 512 * 1024)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert!(json["paths"]["/api/v1/clients"].is_object());
        assert!(json["paths"]["/api/v1/inbounds"].is_object());
        assert!(json["components"]["securitySchemes"]["bearer_auth"].is_object());
    }
    #[tokio::test]
    async fn rotating_a_client_credential_hides_the_secret_and_updates_subscription() {
        let state = state();
        let bearer = token(&state, &[Scope::Read, Scope::Write]);
        let app = router(state.clone());
        let inbound = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/v1/inbounds",
                Some(&bearer),
                Some(r#"{"tag":"trojan-in","protocol":"trojan","port":443}"#),
            ))
            .await
            .expect("response");
        assert_eq!(inbound.status(), StatusCode::CREATED);
        let created = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/v1/clients",
                Some(&bearer),
                Some(r#"{"email":"rotate@example","inbound_id":2,"secret":"old-secret"}"#),
            ))
            .await
            .expect("response");
        assert_eq!(created.status(), StatusCode::CREATED);
        let body = body_json(created).await;
        let sub_id = body["subscription_id"]
            .as_str()
            .expect("sub id")
            .to_string();

        let rotated = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/v1/clients/rotate@example/rotate",
                Some(&bearer),
                None,
            ))
            .await
            .expect("response");
        assert_eq!(rotated.status(), StatusCode::OK);
        let body = body_json(rotated).await;
        assert_eq!(body["email"], "rotate@example");
        assert!(
            body.get("secret").is_none(),
            "rotation never returns the secret"
        );
        assert_eq!(body["subscription_id"], sub_id);

        let new_password = {
            let database = state.database.lock().expect("lock");
            let stored = clients::get(database.connection(), "rotate@example")
                .expect("query")
                .expect("exists");
            assert_ne!(stored.secret.expose(), b"old-secret");
            String::from_utf8(stored.secret.expose().to_vec()).expect("utf-8")
        };
        let feed = app
            .clone()
            .oneshot(request(
                "GET",
                &format!("/sub/{sub_id}?format=plain&host=proxy.example"),
                None,
                None,
            ))
            .await
            .expect("response");
        assert_eq!(feed.status(), StatusCode::OK);
        let bytes = to_bytes(feed.into_body(), 4096).await.expect("body");
        let plain = String::from_utf8(bytes.to_vec()).expect("utf-8");
        assert!(plain.contains(&new_password), "{plain}");
        assert!(!plain.contains("old-secret"), "{plain}");

        let missing = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/v1/clients/missing/rotate",
                Some(&bearer),
                None,
            ))
            .await
            .expect("response");
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let read_only = {
            let database = state.database.lock().expect("lock");
            auth::create_token(database.connection(), "reader", &[Scope::Read], 1)
                .expect("creates")
                .1
        };
        let forbidden = app
            .oneshot(request(
                "POST",
                "/api/v1/clients/rotate@example/rotate",
                Some(&read_only),
                None,
            ))
            .await
            .expect("response");
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    }
    #[tokio::test]
    async fn session_cookie_login_enforces_csrf_and_logout_revokes() {
        let state = state();
        let token_secret = token(&state, &[Scope::Read, Scope::Write]);
        let app = router(state);
        let login_body = format!(r#"{{"token":"{token_secret}"}}"#);

        let login = app
            .clone()
            .oneshot(request("POST", "/api/login", None, Some(&login_body)))
            .await
            .expect("response");
        assert_eq!(login.status(), StatusCode::OK);
        assert_eq!(
            login
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
        let set_cookie = login
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .expect("set-cookie")
            .to_string();
        for attribute in [
            "HttpOnly",
            "SameSite=Strict",
            "Secure",
            "Path=/",
            "Max-Age=",
        ] {
            assert!(set_cookie.contains(attribute), "{set_cookie}");
        }
        assert!(
            !set_cookie.contains(&token_secret),
            "token is never in cookie"
        );
        let secret = set_cookie
            .split(';')
            .next()
            .and_then(|pair| pair.strip_prefix("ordonnanz_session="))
            .expect("cookie secret")
            .to_string();
        assert!(!secret.is_empty());
        let body = body_json(login).await;
        assert_eq!(body["token_name"], "test");
        assert_eq!(body["scopes"][0], "read");
        assert!(body["expires_at"].as_i64().is_some());
        let csrf = body["csrf_token"].as_str().expect("csrf").to_string();
        assert!(csrf.len() >= 32);

        // Session fixation: a client-supplied cookie is ignored and a fresh secret issued.
        let login_again = app
            .clone()
            .oneshot(request_with_headers(
                "POST",
                "/api/login",
                &[("cookie", "ordonnanz_session=attacker-known-cookie")],
                Some(&login_body),
            ))
            .await
            .expect("response");
        assert_eq!(login_again.status(), StatusCode::OK);
        let second_cookie = login_again
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .expect("set-cookie")
            .to_string();
        assert!(!second_cookie.contains("attacker-known-cookie"));
        let fixed = app
            .clone()
            .oneshot(request_with_headers(
                "GET",
                "/api/v1/clients",
                &[("cookie", "ordonnanz_session=attacker-known-cookie")],
                None,
            ))
            .await
            .expect("response");
        assert_eq!(fixed.status(), StatusCode::UNAUTHORIZED);

        let cookie_header = format!("ordonnanz_session={secret}");
        let clients = app
            .clone()
            .oneshot(request_with_headers(
                "GET",
                "/api/v1/clients",
                &[("cookie", &cookie_header)],
                None,
            ))
            .await
            .expect("response");
        assert_eq!(clients.status(), StatusCode::OK);

        let create = r#"{"email":"cookie@example","inbound_id":1,"secret":"s"}"#;
        let without_csrf = app
            .clone()
            .oneshot(request_with_headers(
                "POST",
                "/api/v1/clients",
                &[("cookie", &cookie_header)],
                Some(create),
            ))
            .await
            .expect("response");
        assert_eq!(without_csrf.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            body_json(without_csrf).await["error"]["code"],
            "csrf_invalid"
        );

        let wrong_csrf = app
            .clone()
            .oneshot(request_with_headers(
                "POST",
                "/api/v1/clients",
                &[("cookie", &cookie_header), ("x-csrf-token", "wrong")],
                Some(create),
            ))
            .await
            .expect("response");
        assert_eq!(wrong_csrf.status(), StatusCode::FORBIDDEN);

        let with_csrf = app
            .clone()
            .oneshot(request_with_headers(
                "POST",
                "/api/v1/clients",
                &[("cookie", &cookie_header), ("x-csrf-token", &csrf)],
                Some(create),
            ))
            .await
            .expect("response");
        assert_eq!(with_csrf.status(), StatusCode::CREATED);

        let me_response = app
            .clone()
            .oneshot(request_with_headers(
                "GET",
                "/api/me",
                &[("cookie", &cookie_header)],
                None,
            ))
            .await
            .expect("response");
        assert_eq!(me_response.status(), StatusCode::OK);
        let me = body_json(me_response).await;
        assert_eq!(me["token_name"], "test");
        assert_eq!(me["session"], true);
        assert!(me["expires_at"].as_i64().is_some());

        let logout_without_csrf = app
            .clone()
            .oneshot(request_with_headers(
                "POST",
                "/api/logout",
                &[("cookie", &cookie_header)],
                None,
            ))
            .await
            .expect("response");
        assert_eq!(logout_without_csrf.status(), StatusCode::FORBIDDEN);

        let logout = app
            .clone()
            .oneshot(request_with_headers(
                "POST",
                "/api/logout",
                &[("cookie", &cookie_header), ("x-csrf-token", &csrf)],
                None,
            ))
            .await
            .expect("response");
        assert_eq!(logout.status(), StatusCode::OK);
        let clear_cookie = logout
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .expect("set-cookie")
            .to_string();
        assert!(clear_cookie.contains("Max-Age=0"), "{clear_cookie}");
        assert_eq!(body_json(logout).await["status"], "logged_out");

        let after_logout = app
            .clone()
            .oneshot(request_with_headers(
                "GET",
                "/api/v1/clients",
                &[("cookie", &cookie_header)],
                None,
            ))
            .await
            .expect("response");
        assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);

        // Bearer authentication remains unaffected by cookie session state.
        let bearer = app
            .oneshot(request("GET", "/api/v1/clients", Some(&token_secret), None))
            .await
            .expect("response");
        assert_eq!(bearer.status(), StatusCode::OK);
    }
    #[tokio::test]
    async fn accounting_export_reports_windowed_series_with_read_scope() {
        let state = state();
        let read_token = token(&state, &[Scope::Read]);
        {
            let database = state.database.lock().expect("lock");
            let secret = Secret::new(b"secret".to_vec());
            clients::create(database.connection(), "alice@example", 1, &secret, 0).expect("client");
            crate::accounting::record_sample(
                database.connection(),
                "alice@example",
                "2026-12-15T12:00:00Z",
                10,
                20,
            )
            .expect("sample");
            crate::accounting::record_sample(
                database.connection(),
                "alice@example",
                "2026-12-15T12:05:00Z",
                5,
                7,
            )
            .expect("sample");
        }
        let app = router(state);
        let response = app
            .clone()
            .oneshot(request(
                "GET",
                "/api/v1/accounting/export?window=hour",
                Some(&read_token),
                None,
            ))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["window"], "hour");
        assert_eq!(body["series"][0]["email"], "alice@example");
        assert_eq!(body["series"][0]["sampled_at"], "2026-12-15T12");
        assert_eq!(body["series"][0]["up_bytes"], 15);
        assert_eq!(body["series"][0]["down_bytes"], 27);

        let filtered = app
            .clone()
            .oneshot(request(
                "GET",
                "/api/v1/accounting/export?window=raw&from=2026-12-15T12:00:00Z&to=2026-12-15T12:00:00Z",
                Some(&read_token),
                None,
            ))
            .await
            .expect("response");
        assert_eq!(filtered.status(), StatusCode::OK);
        let body = body_json(filtered).await;
        assert_eq!(body["series"].as_array().expect("series").len(), 1);
        assert_eq!(body["series"][0]["up_bytes"], 10);

        let invalid = app
            .clone()
            .oneshot(request(
                "GET",
                "/api/v1/accounting/export?window=week",
                Some(&read_token),
                None,
            ))
            .await
            .expect("response");
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_json(invalid).await["error"]["code"], "invalid_window");

        let anonymous = app
            .oneshot(request("GET", "/api/v1/accounting/export", None, None))
            .await
            .expect("response");
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    }
}
