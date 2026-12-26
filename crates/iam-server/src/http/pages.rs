//! The pages a person sees: sign in, register, verify the address, forgot / reset password, a small account page.
//!
//! Every form POST carries a CSRF value (double-submit cookie) and answers the same way whether or not an address exists.

use axum::Extension;
use axum::extract::{Form, Query, State};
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
use crate::accounts::{AccountError, RegistrationRequest};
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
        html::login_form(csrf, ret.as_deref(), "", None)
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
            html::login_form(csrf, ret.as_deref(), &f.email, Some(BAD_CSRF))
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
            crate::logging::identified(&user.subject, user.name.as_deref());
            // a fresh session id at every sign-in (session fixation); a previous one in this browser ends
            if let Some(old) = current_session(&state, &headers).await {
                let _ = state
                    .sessions
                    .end(&old.sid, "LOGGED_OUT", "REPLACED", Some(&old.subject))
                    .await;
            }
            let created = state
                .sessions
                .create(
                    user.user_id,
                    &user.subject,
                    user.name.clone(),
                    user.tenant_id,
                    "PASSWORD",
                    "pwd",
                    ip.0.as_deref(),
                    ctx.user_agent.as_deref(),
                )
                .await;
            let Ok((cookie, _session)) = created else {
                return html_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    simple(
                        "Something went wrong",
                        "error",
                        "A temporary problem. Please try again.",
                        Some(("/login", "Back")),
                    ),
                    None,
                );
            };
            let config = &state.platform.config;
            let max_age = config.session_absolute.num_seconds();
            let mut r = see_other(ret.as_deref().unwrap_or("/account"));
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
        Err(LoginError::Invalid) => form_page(&state, &headers, StatusCode::UNAUTHORIZED, |csrf| {
            html::login_form(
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
                html::login_form(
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
                html::login_form(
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
) -> String {
    let mut b = String::from("<h1>Create an account</h1>");
    if let Some(m) = message {
        b.push_str(&notice("error", m));
    }
    b.push_str("<form method=\"post\" action=\"/register\">");
    b.push_str(&hidden("csrf", csrf));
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

pub async fn register_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    form_page(&state, &headers, StatusCode::OK, |csrf| {
        register_form(csrf, None, "", "", "")
    })
}

#[derive(Deserialize)]
pub struct RegisterForm {
    given_name: String,
    family_name: String,
    email: String,
    password: String,
    csrf: String,
}

pub async fn register_submit(
    State(state): State<AppState>,
    Extension(ip): Extension<ClientIp>,
    headers: HeaderMap,
    Form(f): Form<RegisterForm>,
) -> Response {
    if !csrf_ok(&headers, &f.csrf, &state.platform.config) {
        return form_page(&state, &headers, StatusCode::FORBIDDEN, |csrf| {
            register_form(
                csrf,
                Some(BAD_CSRF),
                &f.given_name,
                &f.family_name,
                &f.email,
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
        Ok(()) => html_response(
            StatusCode::OK,
            simple(
                "Check your e-mail",
                "ok",
                "If this address can be registered, we have sent a message with a link to confirm it. The link works for 24 hours.",
                Some(("/login", "Back to sign in")),
            ),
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

#[derive(Deserialize)]
pub struct TokenQuery {
    token: Option<String>,
}

fn verify_form(csrf: &str, token: &str, message: Option<&str>) -> String {
    let mut b = String::from(
        "<h1>Confirm your e-mail address</h1><p class=\"muted\">Enter the password you chose when you registered.</p>",
    );
    if let Some(m) = message {
        b.push_str(&notice("error", m));
    }
    b.push_str("<form method=\"post\" action=\"/verify-email\">");
    b.push_str(&hidden("csrf", csrf));
    b.push_str(&hidden("token", token));
    b.push_str(&field(
        "Password",
        "password",
        "password",
        "current-password",
        "",
    ));
    b.push_str("<button type=\"submit\">Confirm</button></form><p class=\"links\"><a href=\"/forgot-password\">I do not remember it</a></p>");
    page("Confirm your e-mail address", &b)
}

pub async fn verify_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    let token = q.token.unwrap_or_default();
    form_page(&state, &headers, StatusCode::OK, |csrf| {
        verify_form(csrf, &token, None)
    })
}

#[derive(Deserialize)]
pub struct VerifyForm {
    token: String,
    password: String,
    csrf: String,
}

pub async fn verify_submit(
    State(state): State<AppState>,
    Extension(ip): Extension<ClientIp>,
    headers: HeaderMap,
    Form(f): Form<VerifyForm>,
) -> Response {
    if !csrf_ok(&headers, &f.csrf, &state.platform.config) {
        return form_page(&state, &headers, StatusCode::FORBIDDEN, |csrf| {
            verify_form(csrf, &f.token, Some(BAD_CSRF))
        });
    }
    match state
        .accounts
        .verify_email(&f.token, &f.password, &util::request_context(&ip, &headers))
        .await
    {
        Ok(_) => html_response(
            StatusCode::OK,
            simple(
                "Your account is active",
                "ok",
                "Your e-mail address is confirmed. You can sign in now.",
                Some(("/login", "Sign in")),
            ),
            None,
        ),
        Err(AccountError::Busy) => {
            form_page(&state, &headers, StatusCode::SERVICE_UNAVAILABLE, |csrf| {
                verify_form(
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
                "The link is invalid or has expired, or the password was not the one chosen at registration. If you do not remember it, choose a new one.",
                Some(("/forgot-password", "Reset my password")),
            ),
            None,
        ),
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
