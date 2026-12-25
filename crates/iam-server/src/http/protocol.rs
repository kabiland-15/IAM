//! The OAuth 2.0 / OpenID Connect endpoints. All logic is in `oauth::server`; this reads parameters and writes answers.

use axum::Extension;
use axum::extract::{Form, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::AppState;
use super::html::{hidden, notice, page, simple};
use super::pages::current_session;
use super::util::{
    self, ClientIp, basic_credentials, bearer, csrf_for_form, csrf_ok, html as html_response,
    json as json_response, see_other,
};
use crate::oauth::server::{AuthorizeOutcome, AuthorizeRequest, OAuthError, TokenRequest};

/// RFC 6749 section 5.2.
pub fn oauth_error(e: OAuthError) -> Response {
    let mut r = json_response(
        StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_REQUEST),
        json!({"error": e.error, "error_description": e.description}),
    );
    if e.status == 401 {
        r.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"iam\""),
        );
    }
    r
}

fn no_cache(mut r: Response) -> Response {
    r.headers_mut()
        .insert("pragma", HeaderValue::from_static("no-cache"));
    r
}

#[derive(Deserialize, Default)]
pub struct AuthorizeQuery {
    client_id: Option<String>,
    redirect_uri: Option<String>,
    response_type: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    prompt: Option<String>,
    max_age: Option<String>,
}

pub async fn authorize(
    State(state): State<AppState>,
    Extension(ip): Extension<ClientIp>,
    headers: HeaderMap,
    uri: Uri,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    let session = current_session(&state, &headers).await;
    let req = AuthorizeRequest {
        client_id: q.client_id,
        redirect_uri: q.redirect_uri,
        response_type: q.response_type,
        scope: q.scope,
        state: q.state,
        nonce: q.nonce,
        code_challenge: q.code_challenge,
        code_challenge_method: q.code_challenge_method,
        prompt: q.prompt,
        max_age: q.max_age,
    };
    match state
        .oauth
        .authorize(&req, session.as_ref(), ip.0.as_deref())
        .await
    {
        AuthorizeOutcome::NeedsLogin { .. } => see_other(&util::login_url(
            &util::return_to_authorize(uri.query().unwrap_or("")),
        )),
        AuthorizeOutcome::Redirect(url) => see_other(&url),
        // Not redirected anywhere: the address could not be trusted, so the person reads this on the IAM's own page.
        AuthorizeOutcome::Error { message } => html_response(
            StatusCode::BAD_REQUEST,
            simple("Cannot sign you in", "error", &message, None),
            None,
        ),
    }
}

#[derive(Deserialize, Default)]
pub struct TokenForm {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    scope: Option<String>,
}

pub async fn token(
    State(state): State<AppState>,
    Extension(ip): Extension<ClientIp>,
    headers: HeaderMap,
    Form(f): Form<TokenForm>,
) -> Response {
    let req = TokenRequest {
        grant_type: f.grant_type,
        code: f.code,
        redirect_uri: f.redirect_uri,
        client_id: f.client_id,
        code_verifier: f.code_verifier,
        refresh_token: f.refresh_token,
        scope: f.scope,
    };
    match state
        .oauth
        .token(&req, &basic_credentials(&headers), ip.0.as_deref())
        .await
    {
        Ok(t) => no_cache(json_response(
            StatusCode::OK,
            serde_json::to_value(t).unwrap_or_default(),
        )),
        Err(e) => no_cache(oauth_error(e)),
    }
}

#[derive(Deserialize, Default)]
pub struct TokenOnly {
    token: Option<String>,
    client_id: Option<String>,
}

pub async fn revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<TokenOnly>,
) -> Response {
    let mut auth = basic_credentials(&headers);
    if auth.client_id.is_none() {
        auth.client_id = f.client_id.clone(); // a public client names itself in the body
    }
    match state
        .oauth
        .revoke(f.token.as_deref().unwrap_or(""), &auth)
        .await
    {
        Ok(()) => no_cache(StatusCode::OK.into_response()),
        Err(e) => no_cache(oauth_error(e)),
    }
}

/// RFC 7662 for an application's back end: the caller authenticates with its secret and can only ask about tokens made for ITS OWN
/// application; every other token is simply "inactive".
pub async fn introspect(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<TokenOnly>,
) -> Response {
    let client = match state
        .oauth
        .authenticate_confidential(&basic_credentials(&headers))
        .await
    {
        Ok(c) => c,
        Err(e) => return no_cache(oauth_error(e)),
    };
    if client.scope("iam.token.introspect").is_none() {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({"error": "insufficient_scope", "error_description": "this client may not introspect tokens"}),
        );
    }
    let result = state
        .oauth
        .introspect(f.token.as_deref().unwrap_or(""), Some(&client.audience))
        .await;
    no_cache(json_response(
        StatusCode::OK,
        serde_json::to_value(result).unwrap_or_default(),
    ))
}

pub async fn userinfo(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(token) = bearer(&headers) else {
        let mut r = json_response(StatusCode::UNAUTHORIZED, json!({"error": "invalid_token"}));
        r.headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return r;
    };
    match state.oauth.userinfo(&token).await {
        Ok(v) => no_cache(json_response(StatusCode::OK, v)),
        Err(e) => {
            let mut r = oauth_error(e.clone());
            r.headers_mut().insert(
                WWW_AUTHENTICATE,
                HeaderValue::from_str(&format!("Bearer error=\"{}\"", e.error))
                    .unwrap_or(HeaderValue::from_static("Bearer")),
            );
            r
        }
    }
}

pub async fn jwks(State(state): State<AppState>) -> Response {
    match state.oauth.keys.jwks().await {
        // Cache for 5 minutes: a new key is published at least 10 minutes before it signs its first token, so a cache is never caught out.
        Ok(v) => (
            [
                (CONTENT_TYPE, "application/json"),
                (CACHE_CONTROL, "public, max-age=300"),
            ],
            v.to_string(),
        )
            .into_response(),
        Err(e) => {
            tracing::error!("jwks unavailable: {e}");
            json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "temporarily_unavailable"}),
            )
        }
    }
}

pub async fn discovery(State(state): State<AppState>) -> Response {
    (
        [
            (CONTENT_TYPE, "application/json"),
            (CACHE_CONTROL, "public, max-age=3600"),
        ],
        state.oauth.discovery().to_string(),
    )
        .into_response()
}

#[derive(Deserialize, Default)]
pub struct LogoutQuery {
    client_id: Option<String>,
    id_token_hint: Option<String>,
    post_logout_redirect_uri: Option<String>,
    state: Option<String>,
}

fn signed_out_response(state: &AppState, destination: Option<String>) -> Response {
    let mut r = match destination {
        Some(url) => see_other(&url),
        None => html_response(
            StatusCode::OK,
            simple(
                "You are signed out",
                "ok",
                "Applications you used stop working for you within a few minutes.",
                Some(("/login", "Sign in again")),
            ),
            None,
        ),
    };
    r.headers_mut().append(
        axum::http::header::SET_COOKIE,
        util::set_cookie(
            util::session_cookie_name(&state.platform.config),
            "",
            Some(0),
            &state.platform.config,
            "Lax",
        ),
    );
    r
}

/// RP-initiated logout. With an `id_token_hint` it signs out at once; without one it asks first (a link on another site must not be able
/// to sign a person out unasked).
pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LogoutQuery>,
) -> Response {
    let current = current_session(&state, &headers).await;
    if q.id_token_hint.is_none() {
        let (csrf, cookie) = csrf_for_form(&headers, &state.platform.config);
        let body = format!(
            "<h1>Sign out?</h1>{}<form method=\"post\" action=\"/connect/logout\">{}<button type=\"submit\">Sign out</button></form><p class=\"links\"><a href=\"/account\">Stay signed in</a></p>",
            notice("ok", "Sign out of your account on all your applications?"),
            hidden("csrf", &csrf)
        );
        return html_response(StatusCode::OK, page("Sign out", &body), cookie);
    }
    match state
        .oauth
        .end_session(
            q.client_id.as_deref(),
            q.id_token_hint.as_deref(),
            q.post_logout_redirect_uri.as_deref(),
            q.state.as_deref(),
            current.as_ref(),
        )
        .await
    {
        Ok(dest) => signed_out_response(&state, dest),
        Err(e) => html_response(
            StatusCode::BAD_REQUEST,
            simple("Cannot sign you out", "error", &e.description, None),
            None,
        ),
    }
}

#[derive(Deserialize)]
pub struct LogoutForm {
    csrf: String,
}

pub async fn logout_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<LogoutForm>,
) -> Response {
    if !csrf_ok(&headers, &f.csrf, &state.platform.config) {
        return html_response(
            StatusCode::FORBIDDEN,
            simple(
                "Not signed out",
                "error",
                "Please reload the page and try again.",
                None,
            ),
            None,
        );
    }
    let current = current_session(&state, &headers).await;
    match state
        .oauth
        .end_session(None, None, None, None, current.as_ref())
        .await
    {
        Ok(_) => signed_out_response(&state, None),
        Err(e) => html_response(
            StatusCode::BAD_REQUEST,
            simple("Cannot sign you out", "error", &e.description, None),
            None,
        ),
    }
}

pub async fn health(State(state): State<AppState>) -> Response {
    let database = sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.platform.pool)
        .await
        .is_ok();
    let keys = state
        .oauth
        .keys
        .jwks()
        .await
        .map(|j| j["keys"].as_array().is_some_and(|k| !k.is_empty()))
        .unwrap_or(false);
    let up = |b: bool| if b { "UP" } else { "DOWN" };
    let status = if database && keys {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    json_response(
        status,
        json!({"status": up(database && keys), "database": up(database), "signingKeys": up(keys)}),
    )
}
