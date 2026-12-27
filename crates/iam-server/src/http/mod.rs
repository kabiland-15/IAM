//! HTTP: the sign-in pages, the OAuth endpoints and the API the applications' adapters call.
//!
//! Everything a browser sees is under the IAM's own address. The router is built from [`AppState`]; `main` adds the access log.

pub mod admin;
pub mod api;
pub mod html;
pub mod pages;
pub mod protocol;
pub mod util;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN, VARY};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};

use crate::accounts::{AccountEvent, Accounts, UserStatus};
use crate::oauth::login::Login;
use crate::oauth::server::OAuth;
use crate::oauth::session::Sessions;
use crate::platform::Platform;

/// The origins browsers may call the token endpoint from: those of active clients' redirect URIs. Cached for half a minute.
pub struct OriginCache {
    cached: Mutex<Option<(Instant, Vec<String>)>>,
}

impl OriginCache {
    pub fn new() -> OriginCache {
        OriginCache {
            cached: Mutex::new(None),
        }
    }

    pub async fn allows(&self, oauth: &OAuth, origin: &str) -> bool {
        {
            let guard = self.cached.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((at, list)) = guard
                .as_ref()
                .filter(|(at, _)| at.elapsed() < Duration::from_secs(30))
            {
                let _ = at;
                return list.iter().any(|o| o == origin);
            }
        }
        let list = oauth.registry.allowed_origins().await.unwrap_or_default();
        let hit = list.iter().any(|o| o == origin);
        *self.cached.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), list));
        hit
    }
}

impl Default for OriginCache {
    fn default() -> Self {
        OriginCache::new()
    }
}

#[derive(Clone)]
pub struct AppState {
    pub platform: Platform,
    pub accounts: Accounts,
    pub login: Login,
    pub oauth: OAuth,
    pub sessions: Sessions,
    pub origins: Arc<OriginCache>,
}

impl AppState {
    pub fn new(platform: Platform, accounts: Accounts, login: Login, oauth: OAuth) -> AppState {
        let sessions = oauth.sessions.clone();
        AppState {
            platform,
            accounts,
            login,
            oauth,
            sessions,
            origins: Arc::new(OriginCache::new()),
        }
    }
}

pub fn router(state: AppState) -> Router {
    let trust_proxy = state.platform.config.public_facing;
    Router::new()
        .route("/", get(pages::home))
        .route("/assets/iam.css", get(pages::css))
        .route("/login", get(pages::login_page).post(pages::login_submit))
        .route(
            "/register",
            get(pages::register_page).post(pages::register_submit),
        )
        .route(
            "/verify-email",
            get(pages::verify_page).post(pages::verify_submit),
        )
        .route("/verify-email/resend", post(pages::resend_submit))
        .route("/login/{provider}", get(pages::provider_start))
        .route("/login/{provider}/callback", get(pages::provider_callback))
        .route("/login/{provider}/confirm", post(pages::provider_confirm))
        .route(
            "/forgot-password",
            get(pages::forgot_page).post(pages::forgot_submit),
        )
        .route(
            "/reset-password",
            get(pages::reset_page).post(pages::reset_submit),
        )
        .route("/account", get(pages::account))
        .route(
            "/account/password",
            get(pages::password_page).post(pages::password_submit),
        )
        .route(
            "/account/sign-out-everywhere",
            post(pages::sign_out_everywhere),
        )
        .route("/logout", post(pages::logout))
        .route("/admin", get(admin::home))
        .route("/admin/apps", post(admin::add_app))
        .route("/admin/apps/access", post(admin::set_mode))
        .route("/admin/apps/redirects", post(admin::set_redirects))
        .route("/admin/users", post(admin::find_user))
        .route("/admin/users/access", post(admin::set_access))
        .route("/oauth2/authorize", get(protocol::authorize))
        .route("/oauth2/token", post(protocol::token))
        .route("/oauth2/revoke", post(protocol::revoke))
        .route("/oauth2/introspect", post(protocol::introspect))
        .route("/oauth2/jwks", get(protocol::jwks))
        .route(
            "/userinfo",
            get(protocol::userinfo).post(protocol::userinfo),
        )
        .route(
            "/connect/logout",
            get(protocol::logout).post(protocol::logout_submit),
        )
        .route(
            "/.well-known/openid-configuration",
            get(protocol::discovery),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(protocol::discovery),
        )
        .route("/api/iam/v1/token/introspect", post(api::introspect))
        .route("/api/iam/v1/authorization/context", post(api::context))
        .route("/api/iam/v1/authorization/check", post(api::check))
        .route("/health", get(protocol::health))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn_with_state(state.clone(), cors))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers,
        ))
        .layer(middleware::from_fn_with_state(trust_proxy, util::client_ip))
        .layer(middleware::from_fn(crate::logging::remember_who))
        .with_state(state)
}

/// The same few headers on every answer. HTML gets a policy that forbids every script and every inline style; nothing is framed.
async fn security_headers(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let h = response.headers_mut();
    let is_html = h
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/html"));
    let csp = if is_html {
        "default-src 'none'; style-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'"
    } else {
        "default-src 'none'; frame-ancestors 'none'"
    };
    for (name, value) in [
        ("content-security-policy", csp),
        ("x-content-type-options", "nosniff"),
        // Not "no-referrer": under it a browser sends `Origin: null` with our own forms, and the CSRF check refuses them.
        // "same-origin" still sends nothing to any other site.
        ("referrer-policy", "same-origin"),
        ("x-frame-options", "DENY"),
        ("cross-origin-opener-policy", "same-origin"),
    ] {
        h.entry(name).or_insert(HeaderValue::from_static(value));
    }
    if state.platform.config.secure_cookies() {
        h.entry("strict-transport-security")
            .or_insert(HeaderValue::from_static(
                "max-age=31536000; includeSubDomains",
            ));
    }
    response
}

/// CORS for the endpoints a single-page app calls directly. Only origins of registered clients are answered; the public documents
/// (discovery, keys) are open to everyone. A preflight is answered here.
async fn cors(State(state): State<AppState>, request: Request, next: Next) -> Response {
    const CALLED_FROM_BROWSERS: [&str; 6] = [
        "/oauth2/token",
        "/oauth2/revoke",
        "/oauth2/jwks",
        "/userinfo",
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
    ];
    let path = request.uri().path().to_string();
    let origin = request
        .headers()
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let public_document = matches!(
        path.as_str(),
        "/oauth2/jwks"
            | "/.well-known/openid-configuration"
            | "/.well-known/oauth-authorization-server"
    );
    let allowed = match (&origin, CALLED_FROM_BROWSERS.contains(&path.as_str())) {
        (Some(o), true) => public_document || state.origins.allows(&state.oauth, o).await,
        _ => false,
    };
    let preflight = request.method() == Method::OPTIONS && allowed;
    let mut response = if preflight {
        let mut r = Response::new(axum::body::Body::empty());
        *r.status_mut() = StatusCode::NO_CONTENT;
        let h = r.headers_mut();
        h.insert(
            "access-control-allow-methods",
            HeaderValue::from_static("GET, POST, OPTIONS"),
        );
        h.insert(
            "access-control-allow-headers",
            HeaderValue::from_static("authorization, content-type"),
        );
        h.insert("access-control-max-age", HeaderValue::from_static("600"));
        r
    } else {
        next.run(request).await
    };
    if allowed {
        if let Some(o) = origin.and_then(|o| HeaderValue::from_str(&o).ok()) {
            response
                .headers_mut()
                .insert(ACCESS_CONTROL_ALLOW_ORIGIN, o);
            response
                .headers_mut()
                .append(VARY, HeaderValue::from_static("Origin"));
        }
    }
    response
}

/// When an account is suspended, deactivated or deleted, or a password was reset, every session and token of the person ends at once.
/// (If this task misses an event the checks at every use still refuse them: it is clean-up, not the safeguard.)
pub fn spawn_event_listener(
    accounts: &Accounts,
    sessions: Sessions,
) -> tokio::task::JoinHandle<()> {
    let mut events = accounts.subscribe();
    tokio::spawn(async move {
        loop {
            match events.recv().await {
                Ok(AccountEvent::UserStatusChanged { user_id, to, .. })
                    if to != UserStatus::Active =>
                {
                    if let Err(e) = sessions
                        .end_all_for_user(user_id, &format!("ACCOUNT_{}", to.as_str()), None)
                        .await
                    {
                        tracing::error!("could not end the sessions of user {user_id}: {e}");
                    }
                }
                Ok(AccountEvent::PasswordChanged {
                    user_id,
                    revoke_all_tokens: true,
                    ..
                }) => {
                    if let Err(e) = sessions
                        .end_all_for_user(user_id, "PASSWORD_RESET", None)
                        .await
                    {
                        tracing::error!("could not end the sessions of user {user_id}: {e}");
                    }
                }
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => tracing::warn!(
                    "missed {n} account events; sessions are still checked at every use"
                ),
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    })
}
