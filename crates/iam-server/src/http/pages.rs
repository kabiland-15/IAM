//! The pages a person sees: sign in, register, verify the address, forgot / reset password, a small account page.
//!
//! Every form POST carries a CSRF value (double-submit cookie) and answers the same way whether or not an address exists.

use axum::Extension;
use axum::extract::{Form, Path, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use super::AppState;
use super::html::{self, escape, field, hidden, notice, page, simple};
use super::util::{
    self, ClientIp, csrf_for_form, csrf_ok, html as html_response, safe_return, see_other,
    set_cookie,
};
use crate::accounts::{AccountError, FederatedOutcome, RegistrationRequest, VerifiedUser};
use crate::config::OidcProvider;
use crate::federation;
use crate::oauth::login::{Attempt, LoginError};
use crate::oauth::session::Session;

const BAD_CSRF: &str = "Your sign-in page was open too long or came from somewhere else. Please reload it and try again.";

pub async fn home(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let signed_in = current_session(&state, &headers).await.is_some();
    let body = if signed_in {
        "<h1>Account service</h1><p>You are signed in.</p><p class=\"links\"><a href=\"/account\">Your account</a></p>".to_string()
    } else {
        "<h1>Account service</h1><p>One account for all your applications.</p><p class=\"links\"><a href=\"/login\">Sign in</a><a href=\"/register\">Create an account</a></p>".to_string()
    };
    html_response(StatusCode::OK, page("Account service", &body), None)
}

pub async fn css() -> Response {
    (
        [
            (CONTENT_TYPE, "text/css; charset=utf-8"),
            (CACHE_CONTROL, "public, max-age=3600"),
        ],
        html::CSS,
    )
        .into_response()
}

pub async fn current_session(state: &AppState, headers: &HeaderMap) -> Option<Session> {
    let cookie = util::get_cookie(headers, util::session_cookie_name(&state.platform.config))?;
    let session = state.sessions.find(&cookie).await.ok().flatten();
    if let Some(s) = &session {
        crate::logging::identified(&s.subject, s.name.as_deref());
    }
    session
}

fn clear_cookie(state: &AppState, name: &str) -> HeaderValue {
    set_cookie(name, "", Some(0), &state.platform.config, "Lax")
}

fn form_page(
    state: &AppState,
    headers: &HeaderMap,
    status: StatusCode,
    build: impl FnOnce(&str) -> String,
) -> Response {
    let (csrf, cookie) = csrf_for_form(headers, &state.platform.config);
    html_response(status, build(&csrf), cookie)
}

// ------------------------------------------------------------------------------------------------ sign in

#[derive(Deserialize)]
pub struct ReturnQuery {
    r#return: Option<String>,
}

fn login_html(
    state: &AppState,
    csrf: &str,
    ret: Option<&str>,
    email: &str,
    message: Option<&str>,
) -> String {
    let providers: Vec<(&str, &str)> = state
        .platform
        .config
        .providers
        .iter()
        .map(|p| (p.key, p.name))
        .collect();
    html::login_form(csrf, ret, email, message, &providers)
}

/// Starts the person's IAM session (the thing that signs them in to every application) and sends them where they were going.
async fn start_session(
    state: &AppState,
    headers: &HeaderMap,
    ip: &ClientIp,
    user: VerifiedUser,
    method: &str,
    amr: &str,
    ret: Option<&str>,
) -> Response {
    crate::logging::identified(&user.subject, user.name.as_deref());
    // a fresh session id at every sign-in (session fixation); a previous one in this browser ends
    if let Some(old) = current_session(state, headers).await {
        let _ = state
            .sessions
            .end(&old.sid, "LOGGED_OUT", "REPLACED", Some(&old.subject))
            .await;
    }
    let ctx = util::request_context(ip, headers);
    let created = state
        .sessions
        .create(
            user.user_id,
            &user.subject,
            user.name.clone(),
            user.tenant_id,
            method,
            amr,
            ip.0.as_deref(),
            ctx.user_agent.as_deref(),
        )
        .await;
    let Ok((cookie, _session)) = created else {
        return problem("/login");
    };
    let config = &state.platform.config;
    let max_age = config.session_absolute.num_seconds();
    let mut r = see_other(ret.unwrap_or("/account"));
    r.headers_mut().append(
        SET_COOKIE,
        set_cookie(
            util::session_cookie_name(config),
            &cookie,
            Some(max_age),
            config,
            "Lax",
        ),
    );
    r
}

fn problem(back: &str) -> Response {
    html_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        simple(
            "Something went wrong",
            "error",
            "A temporary problem. Please try again.",
            Some((back, "Back")),
        ),
        None,
    )
}

pub async fn login_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ReturnQuery>,
) -> Response {
    let ret = q.r#return.as_deref().and_then(safe_return);
    if let (Some(_), Some(r)) = (current_session(&state, &headers).await, &ret) {
        return see_other(r); // already signed in: carry straight on (this is SSO for a person who opened the sign-in page directly)
    }
    form_page(&state, &headers, StatusCode::OK, |csrf| {
        login_html(&state, csrf, ret.as_deref(), "", None)
    })
}

#[derive(Deserialize)]
pub struct LoginForm {
    email: String,
    password: String,
    csrf: String,
    r#return: Option<String>,
}

pub async fn login_submit(
    State(state): State<AppState>,
    Extension(ip): Extension<ClientIp>,
    headers: HeaderMap,
    Form(f): Form<LoginForm>,
) -> Response {
    let ret = f.r#return.as_deref().and_then(safe_return);
    if !csrf_ok(&headers, &f.csrf, &state.platform.config) {
        return form_page(&state, &headers, StatusCode::FORBIDDEN, |csrf| {
            login_html(&state, csrf, ret.as_deref(), &f.email, Some(BAD_CSRF))
        });
    }
    let ctx = util::request_context(&ip, &headers);
    let attempt = Attempt {
        email: &f.email,
        password: &f.password,
        ip: ip.0.as_deref(),
        user_agent: ctx.user_agent.as_deref(),
        request_id: None,
    };
    match state.login.authenticate(attempt).await {
        Ok(user) => {
            let user = VerifiedUser {
                user_id: user.user_id,
                subject: user.subject,
                name: user.name,
                tenant_id: user.tenant_id,
            };
            start_session(
                &state,
                &headers,
                &ip,
                user,
                "PASSWORD",
                "pwd",
                ret.as_deref(),
            )
            .await
        }
        Err(LoginError::Unverified { user_id }) => {
            match state.accounts.restart_verification(user_id, &ctx).await {
                Ok(challenge) => verify_code_page(
                    &state,
                    &headers,
                    StatusCode::OK,
                    &challenge,
                    ret.as_deref(),
                    None,
                ),
                Err(e) => {
                    tracing::error!("could not send a confirmation code: {e}");
                    problem("/login")
                }
            }
        }
        Err(LoginError::Invalid) => form_page(&state, &headers, StatusCode::UNAUTHORIZED, |csrf| {
            login_html(
                &state,
                csrf,
                ret.as_deref(),
                &f.email,
                Some("The e-mail address or the password is wrong."),
            )
        }),
        Err(LoginError::RateLimited {
            retry_after_seconds,
        }) => {
            let minutes = retry_after_seconds.div_ceil(60);
            let mut r = form_page(&state, &headers, StatusCode::TOO_MANY_REQUESTS, |csrf| {
                login_html(
                    &state,
                    csrf,
                    ret.as_deref(),
                    &f.email,
                    Some(&format!(
                        "Too many attempts. Please wait about {minutes} minute(s) and try again."
                    )),
                )
            });
            if let Ok(v) = HeaderValue::from_str(&retry_after_seconds.to_string()) {
                r.headers_mut().insert(RETRY_AFTER, v);
            }
            r
        }
        Err(LoginError::Busy) => {
            form_page(&state, &headers, StatusCode::SERVICE_UNAVAILABLE, |csrf| {
                login_html(
                    &state,
                    csrf,
                    ret.as_deref(),
                    &f.email,
                    Some("The service is busy. Please try again in a moment."),
                )
            })
        }
        Err(LoginError::Internal) => html_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            simple(
                "Something went wrong",
                "error",
                "A temporary problem. Please try again.",
                Some(("/login", "Back")),
            ),
            None,
        ),
    }
}

// ------------------------------------------------------------------------------------------------ register

fn register_form(
    csrf: &str,
    message: Option<&str>,
    given: &str,
    family: &str,
    email: &str,
    ret: Option<&str>,
) -> String {
    let mut b = String::from("<h1>Create an account</h1>");
    if let Some(m) = message {
        b.push_str(&notice("error", m));
    }
    b.push_str("<form method=\"post\" action=\"/register\">");
    b.push_str(&hidden("csrf", csrf));
    if let Some(r) = ret {
        b.push_str(&hidden("return", r));
    }
    b.push_str(&field(
        "First name",
        "given_name",
        "text",
        "given-name",
        given,
    ));
    b.push_str(&field(
        "Last name",
        "family_name",
        "text",
        "family-name",
        family,
    ));
    b.push_str(&field("E-mail address", "email", "email", "email", email));
    b.push_str(&field(
        "Password (at least 12 characters)",
        "password",
        "password",
        "new-password",
        "",
    ));
    b.push_str("<button type=\"submit\">Create account</button></form><p class=\"links\"><a href=\"/login\">I already have an account</a></p>");
    page("Create an account", &b)
}

pub async fn register_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ReturnQuery>,
) -> Response {
    let ret = q.r#return.as_deref().and_then(safe_return);
    form_page(&state, &headers, StatusCode::OK, |csrf| {
        register_form(csrf, None, "", "", "", ret.as_deref())
    })
}

#[derive(Deserialize)]
pub struct RegisterForm {
    given_name: String,
    family_name: String,
    email: String,
    password: String,
    csrf: String,
    r#return: Option<String>,
}

pub async fn register_submit(
    State(state): State<AppState>,
    Extension(ip): Extension<ClientIp>,
    headers: HeaderMap,
    Form(f): Form<RegisterForm>,
) -> Response {
    let ret = f.r#return.as_deref().and_then(safe_return);
    if !csrf_ok(&headers, &f.csrf, &state.platform.config) {
        return form_page(&state, &headers, StatusCode::FORBIDDEN, |csrf| {
            register_form(
                csrf,
                Some(BAD_CSRF),
                &f.given_name,
                &f.family_name,
                &f.email,
                ret.as_deref(),
            )
        });
    }
    let req = RegistrationRequest {
        given_name: f.given_name.clone(),
        family_name: f.family_name.clone(),
        email: f.email.clone(),
        password: f.password.clone(),
        phone_number: None,
        custom_attributes: None,
    };
    match state
        .accounts
        .register(req, &util::request_context(&ip, &headers))
        .await
    {
        // The same page for a new address, an existing one and a suspended one: whoever owns the address learns the truth by mail.
        Ok(challenge) => verify_code_page(
            &state,
            &headers,
            StatusCode::OK,
            &challenge,
            ret.as_deref(),
            None,
        ),
        Err(AccountError::Validation(v)) => {
            form_page(&state, &headers, StatusCode::BAD_REQUEST, |csrf| {
                register_form(
                    csrf,
                    Some(&v.message),
                    &f.given_name,
                    &f.family_name,
                    &f.email,
                    ret.as_deref(),
                )
            })
        }
        Err(AccountError::Busy) => {
            form_page(&state, &headers, StatusCode::SERVICE_UNAVAILABLE, |csrf| {
                register_form(
                    csrf,
                    Some("The service is busy. Please try again in a moment."),
                    &f.given_name,
                    &f.family_name,
                    &f.email,
                    ret.as_deref(),
                )
            })
        }
        Err(e) => {
            tracing::error!("registration failed: {e}");
            html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                simple(
                    "Something went wrong",
                    "error",
                    "A temporary problem. Please try again.",
                    Some(("/register", "Back")),
                ),
                None,
            )
        }
    }
}

// ------------------------------------------------------------------------------------------------ verify the address

fn verify_code_page(
    state: &AppState,
    headers: &HeaderMap,
    status: StatusCode,
    challenge: &str,
    ret: Option<&str>,
    message: Option<(&str, &str)>,
) -> Response {
    form_page(state, headers, status, |csrf| {
        html::code_form(
            csrf,
            "/verify-email",
            challenge,
            ret,
            message,
            Some("/verify-email/resend"),
        )
    })
}

/// The code page only makes sense right after registering or signing in.
pub async fn verify_page() -> Response {
    see_other("/register")
}

#[derive(Deserialize)]
pub struct CodeForm {
    #[serde(default)]
    challenge: String,
    #[serde(default)]
    code: String,
    csrf: String,
    r#return: Option<String>,
}

pub async fn verify_submit(
    State(state): State<AppState>,
    Extension(ip): Extension<ClientIp>,
    headers: HeaderMap,
    Form(f): Form<CodeForm>,
) -> Response {
    let ret = f.r#return.as_deref().and_then(safe_return);
    let again = |status, message| {
        verify_code_page(
            &state,
            &headers,
            status,
            &f.challenge,
            ret.as_deref(),
            Some(("error", message)),
        )
    };
    if !csrf_ok(&headers, &f.csrf, &state.platform.config) {
        return again(StatusCode::FORBIDDEN, BAD_CSRF);
    }
    let ctx = util::request_context(&ip, &headers);
    match state
        .accounts
        .verify_email_code(&f.challenge, &f.code, &ctx)
        .await
    {
        // the browser proved both halves (it registered or knew the password, and it has the mailbox): sign it in
        Ok(user) => {
            start_session(
                &state,
                &headers,
                &ip,
                user,
                "PASSWORD",
                "pwd otp",
                ret.as_deref(),
            )
            .await
        }
        Err(AccountError::InvalidCode) => again(
            StatusCode::BAD_REQUEST,
            "That code is wrong or has expired. After five wrong tries, ask for a new one.",
        ),
        Err(e) => {
            tracing::error!("code verification failed: {e}");
            problem("/register")
        }
    }
}

pub async fn resend_submit(
    State(state): State<AppState>,
    Extension(ip): Extension<ClientIp>,
    headers: HeaderMap,
    Form(f): Form<CodeForm>,
) -> Response {
    let ret = f.r#return.as_deref().and_then(safe_return);
    let show = |status, kind, message| {
        verify_code_page(
            &state,
            &headers,
            status,
            &f.challenge,
            ret.as_deref(),
            Some((kind, message)),
        )
    };
    if !csrf_ok(&headers, &f.csrf, &state.platform.config) {
        return show(StatusCode::FORBIDDEN, "error", BAD_CSRF);
    }
    match state
        .accounts
        .resend_code(&f.challenge, &util::request_context(&ip, &headers))
        .await
    {
        // the same words whether or not anything was sent
        Ok(()) => show(
            StatusCode::OK,
            "ok",
            "If another code can be sent, it is on its way. Wait a minute between requests.",
        ),
        Err(e) => {
            tracing::error!("resending a code failed: {e}");
            problem("/register")
        }
    }
}

// ------------------------------------------------------------------------------------------------ sign in with an external provider

const FEDERATION_SECONDS: i64 = 600;

fn federation_cookie_name(state: &AppState) -> &'static str {
    if state.platform.config.secure_cookies() {
        "__Host-iam_fed"
    } else {
        "iam_fed"
    }
}

fn provider_of<'a>(state: &'a AppState, key: &str) -> Option<&'a OidcProvider> {
    state
        .platform
        .config
        .providers
        .iter()
        .find(|p| p.key == key)
}

fn provider_failed(name: &str, status: StatusCode) -> Response {
    html_response(
        status,
        simple(
            "Sign-in did not work",
            "error",
            &format!(
                "We could not sign you in with {name}. Please try again, or use your e-mail address."
            ),
            Some(("/login", "Back to sign in")),
        ),
        None,
    )
}

pub async fn provider_start(
    State(state): State<AppState>,
    Path(key): Path<String>,
    Query(q): Query<ReturnQuery>,
) -> Response {
    let Some(provider) = provider_of(&state, &key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let ret = q.r#return.as_deref().and_then(safe_return);
    let start = federation::start(provider, &state.platform.config.issuer, ret.as_deref());
    let mut r = see_other(&start.redirect_to);
    r.headers_mut().append(
        SET_COOKIE,
        set_cookie(
            federation_cookie_name(&state),
            &start.cookie,
            Some(FEDERATION_SECONDS),
            &state.platform.config,
            "Lax",
        ),
    );
    r
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
}

pub async fn provider_callback(
    State(state): State<AppState>,
    Extension(ip): Extension<ClientIp>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Some(provider) = provider_of(&state, &key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // the answer must belong to a sign-in THIS browser started
    let pending = util::get_cookie(&headers, federation_cookie_name(&state))
        .and_then(|c| federation::Pending::read(&c))
        .filter(|p| q.state.as_deref() == Some(p.state.as_str()));
    let (Some(pending), Some(code)) = (pending, q.code.as_deref()) else {
        return provider_failed(provider.name, StatusCode::BAD_REQUEST);
    };
    let ret = pending.return_to.as_deref().and_then(safe_return);
    let issuer = &state.platform.config.issuer;
    let profile = match federation::finish(provider, issuer, code, &pending).await {
        Ok(p) => p,
        Err(why) => {
            tracing::warn!("{} sign-in failed: {why}", provider.name);
            return provider_failed(provider.name, StatusCode::BAD_GATEWAY);
        }
    };
    let ctx = util::request_context(&ip, &headers);
    let mut response = match state
        .accounts
        .federated_sign_in(provider.key, &profile, &ctx)
        .await
    {
        Ok(FederatedOutcome::SignedIn(user)) => {
            let method = provider.key.to_uppercase();
            start_session(&state, &headers, &ip, user, &method, "fed", ret.as_deref()).await
        }
        Ok(FederatedOutcome::ConfirmLink { challenge }) => {
            let action = format!("/login/{}/confirm", provider.key);
            form_page(&state, &headers, StatusCode::OK, |csrf| {
                html::code_form(csrf, &action, &challenge, ret.as_deref(), None, None)
            })
        }
        Ok(FederatedOutcome::Refused(_)) => provider_failed(provider.name, StatusCode::FORBIDDEN),
        Err(e) => {
            tracing::error!("{} sign-in failed: {e}", provider.name);
            problem("/login")
        }
    };
    // one use
    response.headers_mut().append(
        SET_COOKIE,
        clear_cookie(&state, federation_cookie_name(&state)),
    );
    response
}

pub async fn provider_confirm(
    State(state): State<AppState>,
    Extension(ip): Extension<ClientIp>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Form(f): Form<CodeForm>,
) -> Response {
    let Some(provider) = provider_of(&state, &key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let ret = f.r#return.as_deref().and_then(safe_return);
    let action = format!("/login/{}/confirm", provider.key);
    let again = |status, message| {
        form_page(&state, &headers, status, |csrf| {
            html::code_form(
                csrf,
                &action,
                &f.challenge,
                ret.as_deref(),
                Some(("error", message)),
                None,
            )
        })
    };
    if !csrf_ok(&headers, &f.csrf, &state.platform.config) {
        return again(StatusCode::FORBIDDEN, BAD_CSRF);
    }
    let ctx = util::request_context(&ip, &headers);
    match state
        .accounts
        .confirm_link(&f.challenge, &f.code, &ctx)
        .await
    {
        Ok(user) => {
            let method = provider.key.to_uppercase();
            start_session(
                &state,
                &headers,
                &ip,
                user,
                &method,
                "fed otp",
                ret.as_deref(),
            )
            .await
        }
        Err(AccountError::InvalidCode) => again(
            StatusCode::BAD_REQUEST,
            "That code is wrong or has expired. After five wrong tries, start again from the sign-in page.",
        ),
        Err(e) => {
            tracing::error!("linking failed: {e}");
            problem("/login")
        }
    }
}

// ------------------------------------------------------------------------------------------------ forgot / reset

fn forgot_form(csrf: &str, message: Option<&str>) -> String {
    let mut b = String::from("<h1>Forgot your password?</h1>");
    if let Some(m) = message {
        b.push_str(&notice("error", m));
    }
    b.push_str("<form method=\"post\" action=\"/forgot-password\">");
    b.push_str(&hidden("csrf", csrf));
    b.push_str(&field("E-mail address", "email", "email", "email", ""));
    b.push_str("<button type=\"submit\">Send me a link</button></form><p class=\"links\"><a href=\"/login\">Back to sign in</a></p>");
    page("Forgot your password?", &b)
}

pub async fn forgot_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    form_page(&state, &headers, StatusCode::OK, |csrf| {
        forgot_form(csrf, None)
    })
}

#[derive(Deserialize)]
pub struct ForgotForm {
    email: String,
    csrf: String,
}

pub async fn forgot_submit(
    State(state): State<AppState>,
    Extension(ip): Extension<ClientIp>,
    headers: HeaderMap,
    Form(f): Form<ForgotForm>,
) -> Response {
    if !csrf_ok(&headers, &f.csrf, &state.platform.config) {
        return form_page(&state, &headers, StatusCode::FORBIDDEN, |csrf| {
            forgot_form(csrf, Some(BAD_CSRF))
        });
    }
    match state
        .accounts
        .request_password_reset(&f.email, &util::request_context(&ip, &headers))
        .await
    {
        // identical whether the address has an account or not
        Ok(()) => html_response(
            StatusCode::OK,
            simple(
                "Check your e-mail",
                "ok",
                "If this address has an account, we have sent a link to choose a new password. It works for 30 minutes.",
                Some(("/login", "Back to sign in")),
            ),
            None,
        ),
        Err(AccountError::Validation(v)) => {
            form_page(&state, &headers, StatusCode::BAD_REQUEST, |csrf| {
                forgot_form(csrf, Some(&v.message))
            })
        }
        Err(e) => {
            tracing::error!("password reset request failed: {e}");
            html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                simple(
                    "Something went wrong",
                    "error",
                    "A temporary problem. Please try again.",
                    Some(("/forgot-password", "Back")),
                ),
                None,
            )
        }
    }
}

#[derive(Deserialize)]
pub struct TokenQuery {
    token: Option<String>,
}

fn reset_form(csrf: &str, token: &str, message: Option<&str>) -> String {
    let mut b = String::from("<h1>Choose a new password</h1>");
    if let Some(m) = message {
        b.push_str(&notice("error", m));
    }
    b.push_str("<form method=\"post\" action=\"/reset-password\">");
    b.push_str(&hidden("csrf", csrf));
    b.push_str(&hidden("token", token));
    b.push_str(&field(
        "New password (at least 12 characters)",
        "password",
        "password",
        "new-password",
        "",
    ));
    b.push_str("<button type=\"submit\">Save password</button></form>");
    page("Choose a new password", &b)
}

pub async fn reset_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    let token = q.token.unwrap_or_default();
    form_page(&state, &headers, StatusCode::OK, |csrf| {
        reset_form(csrf, &token, None)
    })
}

#[derive(Deserialize)]
pub struct ResetForm {
    token: String,
    password: String,
    csrf: String,
}

pub async fn reset_submit(
    State(state): State<AppState>,
    Extension(ip): Extension<ClientIp>,
    headers: HeaderMap,
    Form(f): Form<ResetForm>,
) -> Response {
    if !csrf_ok(&headers, &f.csrf, &state.platform.config) {
        return form_page(&state, &headers, StatusCode::FORBIDDEN, |csrf| {
            reset_form(csrf, &f.token, Some(BAD_CSRF))
        });
    }
    match state
        .accounts
        .complete_password_reset(&f.token, &f.password, &util::request_context(&ip, &headers))
        .await
    {
        Ok(()) => html_response(
            StatusCode::OK,
            simple(
                "Password saved",
                "ok",
                "Your password was changed and every earlier sign-in was ended. You can sign in now.",
                Some(("/login", "Sign in")),
            ),
            None,
        ),
        // a weak or reused password does not use up the link: the person can try again
        Err(AccountError::Validation(v)) => {
            form_page(&state, &headers, StatusCode::BAD_REQUEST, |csrf| {
                reset_form(csrf, &f.token, Some(&v.message))
            })
        }
        Err(AccountError::Busy) => {
            form_page(&state, &headers, StatusCode::SERVICE_UNAVAILABLE, |csrf| {
                reset_form(
                    csrf,
                    &f.token,
                    Some("The service is busy. Please try again in a moment."),
                )
            })
        }
        Err(_) => html_response(
            StatusCode::BAD_REQUEST,
            simple(
                "This link did not work",
                "error",
                "The link is invalid or has expired. Ask for a new one.",
                Some(("/forgot-password", "Send me a new link")),
            ),
            None,
        ),
    }
}

// ------------------------------------------------------------------------------------------------ account

pub async fn account(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return see_other(&util::login_url("/account"));
    };
    let sessions = state
        .sessions
        .list_for_user(session.user_id)
        .await
        .unwrap_or_default();
    let (csrf, cookie) = csrf_for_form(&headers, &state.platform.config);
    let mut b = format!(
        "<h1>{}</h1><p class=\"muted\">Your account is used to sign in to all your applications.</p>",
        escape(session.name.as_deref().unwrap_or("Your account"))
    );
    b.push_str("<h2 style=\"font-size:1rem\">Where you are signed in</h2><table><tr><th>Since</th><th>Last seen</th><th>From</th></tr>");
    for s in sessions {
        let here = if s.sid == session.sid {
            " (this browser)"
        } else {
            ""
        };
        b.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}{}</td></tr>",
            s.created_at.format("%Y-%m-%d %H:%M"),
            s.last_seen_at.format("%Y-%m-%d %H:%M"),
            escape(
                &s.user_agent
                    .unwrap_or_default()
                    .chars()
                    .take(40)
                    .collect::<String>()
            ),
            here
        ));
    }
    b.push_str("</table>");
    b.push_str(&format!("<form method=\"post\" action=\"/logout\">{}<button class=\"secondary\" type=\"submit\">Sign out</button></form>", hidden("csrf", &csrf)));
    b.push_str(&format!("<form method=\"post\" action=\"/account/sign-out-everywhere\">{}<button class=\"secondary\" type=\"submit\">Sign out everywhere</button></form>", hidden("csrf", &csrf)));
    b.push_str("<p class=\"links\"><a href=\"/account/password\">Change password</a></p>");
    html_response(StatusCode::OK, page("Your account", &b), cookie)
}

#[derive(Deserialize)]
pub struct CsrfOnly {
    csrf: String,
}

pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<CsrfOnly>,
) -> Response {
    if !csrf_ok(&headers, &f.csrf, &state.platform.config) {
        return html_response(
            StatusCode::FORBIDDEN,
            simple(
                "Not signed out",
                "error",
                BAD_CSRF,
                Some(("/account", "Back")),
            ),
            None,
        );
    }
    if let Some(s) = current_session(&state, &headers).await {
        let _ = state
            .sessions
            .end(&s.sid, "LOGGED_OUT", "USER_LOGOUT", Some(&s.subject))
            .await;
    }
    let mut r = html_response(
        StatusCode::OK,
        simple(
            "You are signed out",
            "ok",
            "Applications you used stop working for you within a few minutes.",
            Some(("/login", "Sign in again")),
        ),
        None,
    );
    r.headers_mut().append(
        SET_COOKIE,
        clear_cookie(&state, util::session_cookie_name(&state.platform.config)),
    );
    r
}

pub async fn sign_out_everywhere(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<CsrfOnly>,
) -> Response {
    if !csrf_ok(&headers, &f.csrf, &state.platform.config) {
        return html_response(
            StatusCode::FORBIDDEN,
            simple(
                "Nothing changed",
                "error",
                BAD_CSRF,
                Some(("/account", "Back")),
            ),
            None,
        );
    }
    let Some(s) = current_session(&state, &headers).await else {
        return see_other("/login");
    };
    let _ = sqlx::query("UPDATE iam_users SET tokens_valid_after = ? WHERE id = ?")
        .bind(state.platform.clock.now().naive_utc())
        .bind(s.user_id)
        .execute(&state.platform.pool)
        .await;
    let _ = state
        .sessions
        .end_all_for_user(s.user_id, "SIGNED_OUT_EVERYWHERE", Some(&s.subject))
        .await;
    let mut r = html_response(
        StatusCode::OK,
        simple(
            "Signed out everywhere",
            "ok",
            "Every sign-in of yours, on every device and in every application, has been ended.",
            Some(("/login", "Sign in again")),
        ),
        None,
    );
    r.headers_mut().append(
        SET_COOKIE,
        clear_cookie(&state, util::session_cookie_name(&state.platform.config)),
    );
    r
}

fn password_form(csrf: &str, message: Option<(&str, &str)>) -> String {
    let mut b = String::from("<h1>Change password</h1>");
    if let Some((kind, m)) = message {
        b.push_str(&notice(kind, m));
    }
    b.push_str("<form method=\"post\" action=\"/account/password\">");
    b.push_str(&hidden("csrf", csrf));
    b.push_str(&field(
        "Current password",
        "current",
        "password",
        "current-password",
        "",
    ));
    b.push_str(&field(
        "New password (at least 12 characters)",
        "new",
        "password",
        "new-password",
        "",
    ));
    b.push_str("<button type=\"submit\">Change password</button></form><p class=\"links\"><a href=\"/account\">Back</a></p>");
    page("Change password", &b)
}

pub async fn password_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if current_session(&state, &headers).await.is_none() {
        return see_other(&util::login_url("/account/password"));
    }
    form_page(&state, &headers, StatusCode::OK, |csrf| {
        password_form(csrf, None)
    })
}

#[derive(Deserialize)]
pub struct PasswordForm {
    current: String,
    new: String,
    csrf: String,
}

pub async fn password_submit(
    State(state): State<AppState>,
    Extension(ip): Extension<ClientIp>,
    headers: HeaderMap,
    Form(f): Form<PasswordForm>,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return see_other(&util::login_url("/account/password"));
    };
    if !csrf_ok(&headers, &f.csrf, &state.platform.config) {
        return form_page(&state, &headers, StatusCode::FORBIDDEN, |csrf| {
            password_form(csrf, Some(("error", BAD_CSRF)))
        });
    }
    match state
        .accounts
        .change_password(
            &session.subject,
            &f.current,
            &f.new,
            &util::request_context(&ip, &headers),
        )
        .await
    {
        Ok(()) => {
            // the person's OTHER sessions end; the one they are using stays
            let _ = state
                .sessions
                .end_others(session.user_id, &session.sid, "PASSWORD_CHANGED")
                .await;
            form_page(&state, &headers, StatusCode::OK, |csrf| {
                password_form(
                    csrf,
                    Some((
                        "ok",
                        "Your password was changed. Your other sign-ins were ended.",
                    )),
                )
            })
        }
        Err(AccountError::Validation(v)) => {
            form_page(&state, &headers, StatusCode::BAD_REQUEST, |csrf| {
                password_form(csrf, Some(("error", &v.message)))
            })
        }
        Err(AccountError::InvalidCredentials) => {
            form_page(&state, &headers, StatusCode::UNAUTHORIZED, |csrf| {
                password_form(csrf, Some(("error", "The current password is wrong.")))
            })
        }
        Err(AccountError::Busy) => {
            form_page(&state, &headers, StatusCode::SERVICE_UNAVAILABLE, |csrf| {
                password_form(
                    csrf,
                    Some((
                        "error",
                        "The service is busy. Please try again in a moment.",
                    )),
                )
            })
        }
        Err(e) => {
            tracing::error!("password change failed: {e}");
            html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                simple(
                    "Something went wrong",
                    "error",
                    "A temporary problem. Please try again.",
                    Some(("/account", "Back")),
                ),
                None,
            )
        }
    }
}
