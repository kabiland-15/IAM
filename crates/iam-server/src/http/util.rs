//! Small shared pieces: the caller's address, cookies, the CSRF check, answers, and Basic client credentials.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, REFERER, SET_COOKIE,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use iam_core::tokens;

use crate::accounts::RequestContext;
use crate::config::Config;
use crate::oauth::server::{ClientAuth, urlencode};

/// The caller's address as seen by the IAM. Behind a reverse proxy (`IAM_PUBLIC_FACING=true`) it is the LAST entry of
/// `X-Forwarded-For`: the one the proxy itself appended. Earlier entries are whatever the client sent and are never trusted.
#[derive(Debug, Clone, Default)]
pub struct ClientIp(pub Option<String>);

pub async fn client_ip(
    State(trust_proxy): State<bool>,
    mut request: Request,
    next: Next,
) -> Response {
    let from_proxy = trust_proxy
        .then(|| {
            request
                .headers()
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.rsplit(',').next())
                .map(|s| s.trim().to_string())
        })
        .flatten()
        .filter(|s| !s.is_empty() && s.len() <= 45);
    let ip = from_proxy.or_else(|| {
        request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip().to_string())
    });
    request.extensions_mut().insert(ClientIp(ip));
    next.run(request).await
}

pub fn request_context(ip: &ClientIp, headers: &HeaderMap) -> RequestContext {
    RequestContext {
        ip: ip.0.clone(),
        user_agent: headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.chars().take(512).collect()),
        request_id: None,
    }
}

// ------------------------------------------------------------------------------------------------ cookies

pub fn session_cookie_name(c: &Config) -> &'static str {
    if c.secure_cookies() {
        "__Host-iam_session"
    } else {
        "iam_session"
    }
}

pub fn csrf_cookie_name(c: &Config) -> &'static str {
    if c.secure_cookies() {
        "__Host-iam_csrf"
    } else {
        "iam_csrf"
    }
}

pub fn get_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| {
            let (k, v) = pair.trim().split_once('=')?;
            (k == name).then(|| v.to_string())
        })
}

/// Host-only (no `Domain`), `HttpOnly`, `SameSite`, and `Secure` whenever the public address is https. With https the name carries the
/// `__Host-` prefix, so a browser also refuses it if it is not Secure, not host-only, or not path `/`.
pub fn set_cookie(
    name: &str,
    value: &str,
    max_age: Option<i64>,
    config: &Config,
    same_site: &str,
) -> HeaderValue {
    let mut c = format!("{name}={value}; Path=/; HttpOnly; SameSite={same_site}");
    if config.secure_cookies() {
        c.push_str("; Secure");
    }
    if let Some(m) = max_age {
        c.push_str(&format!("; Max-Age={m}"));
    }
    HeaderValue::from_str(&c).unwrap_or_else(|_| HeaderValue::from_static(""))
}

// ------------------------------------------------------------------------------------------------ CSRF

/// Double-submit: the form carries the same random value as the cookie, and (when the browser says where the request came from) the
/// origin must be this service. A page on another site can make the browser POST here but can neither read nor set the cookie.
pub fn csrf_ok(headers: &HeaderMap, form_token: &str, config: &Config) -> bool {
    let cookie = get_cookie(headers, csrf_cookie_name(config)).unwrap_or_default();
    if !tokens::looks_like_token(&cookie) || !tokens::constant_time_eq(&cookie, form_token) {
        return false;
    }
    let own = crate::oauth::registry::origin_of(&config.issuer).unwrap_or_default();
    let from = headers
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(String::from)
        .or_else(|| {
            headers
                .get(REFERER)
                .and_then(|v| v.to_str().ok())
                .and_then(crate::oauth::registry::origin_of)
        });
    from.is_none_or(|f| f == own)
}

/// A token for a form, plus the cookie to set when the browser did not have one yet.
pub fn csrf_for_form(headers: &HeaderMap, config: &Config) -> (String, Option<HeaderValue>) {
    match get_cookie(headers, csrf_cookie_name(config)).filter(|c| tokens::looks_like_token(c)) {
        Some(existing) => (existing, None),
        None => {
            let fresh = tokens::generate();
            let cookie = set_cookie(
                csrf_cookie_name(config),
                &fresh,
                Some(3600),
                config,
                "Strict",
            );
            (fresh, Some(cookie))
        }
    }
}

// ------------------------------------------------------------------------------------------------ answers

pub fn html(status: StatusCode, body: String, extra_cookie: Option<HeaderValue>) -> Response {
    let mut r = (
        status,
        [
            (CONTENT_TYPE, "text/html; charset=utf-8"),
            (CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response();
    if let Some(c) = extra_cookie {
        r.headers_mut().append(SET_COOKIE, c);
    }
    r
}

pub fn see_other(to: &str) -> Response {
    let mut r = StatusCode::SEE_OTHER.into_response();
    if let Ok(v) = HeaderValue::from_str(to) {
        r.headers_mut().insert(LOCATION, v);
    }
    r.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

pub fn json(status: StatusCode, value: serde_json::Value) -> Response {
    (
        status,
        [
            (CONTENT_TYPE, "application/json"),
            (CACHE_CONTROL, "no-store"),
        ],
        value.to_string(),
    )
        .into_response()
}

/// Where a sign-in may send the browser afterwards: a path on THIS service, the authorize endpoint or the account page. Anything else
/// (another site, a scheme-relative `//host`, a backslash trick) is ignored: this is the open-redirect check for the sign-in page.
pub fn safe_return(r: &str) -> Option<String> {
    let ok_start = r.starts_with("/oauth2/authorize?")
        || r == "/account"
        || r == "/admin"
        || r.starts_with("/account/");
    (ok_start
        && r.len() <= 2000
        && !r.starts_with("//")
        && !r.contains('\\')
        && !r.chars().any(|c| c.is_control() || c.is_whitespace()))
    .then(|| r.to_string())
}

/// `/oauth2/authorize?...` for sending the person back after signing in. A forced re-sign-in (`prompt=login`) is satisfied by the
/// sign-in that just happened, so that prompt is dropped here, or the person would be asked forever.
pub fn return_to_authorize(query: &str) -> String {
    let kept: Vec<String> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .filter(|p| {
            let Some((k, v)) = p.split_once('=') else {
                return true;
            };
            !(k == "prompt" && v.split(['+', ' ']).any(|x| x == "login") || k == "max_age")
        })
        .map(String::from)
        .collect();
    format!("/oauth2/authorize?{}", kept.join("&"))
}

pub fn login_url(return_path: &str) -> String {
    format!("/login?return={}", urlencode(return_path))
}

// ------------------------------------------------------------------------------------------------ client credentials

/// `Authorization: Basic base64(client_id:client_secret)`, both parts form-url-encoded (RFC 6749 section 2.3.1).
pub fn basic_credentials(headers: &HeaderMap) -> ClientAuth {
    let Some(value) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return ClientAuth::default();
    };
    let Some((scheme, rest)) = value.split_once(' ') else {
        return ClientAuth::default();
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return ClientAuth::default();
    }
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(rest.trim()) else {
        return ClientAuth::default();
    };
    let Ok(text) = String::from_utf8(raw) else {
        return ClientAuth::default();
    };
    let Some((id, secret)) = text.split_once(':') else {
        return ClientAuth::default();
    };
    ClientAuth {
        client_id: Some(percent_decode(id)),
        secret: Some(percent_decode(secret)),
    }
}

pub fn bearer(headers: &HeaderMap) -> Option<String> {
    let v = headers.get(AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = v.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty())
        .then(|| token.trim().to_string())
}

pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                Ok(v) => {
                    out.push(v);
                    i += 3;
                }
                Err(_) => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sign_in_can_only_return_to_this_service() {
        for ok in [
            "/oauth2/authorize?client_id=x&state=1",
            "/account",
            "/account/password",
        ] {
            assert_eq!(safe_return(ok).as_deref(), Some(ok));
        }
        for bad in [
            "https://evil.example/",
            "//evil.example/",
            "/\\evil.example",
            "/oauth2/authorize?x=1\r\nSet-Cookie: a=b",
            "/login",
            "javascript:alert(1)",
            "/oauth2/authorize?a b",
            "",
            "/accountx",
        ] {
            assert!(safe_return(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn a_forced_sign_in_prompt_is_dropped_when_returning() {
        assert_eq!(
            return_to_authorize("client_id=a&prompt=login&state=s&max_age=0"),
            "/oauth2/authorize?client_id=a&state=s"
        );
        assert_eq!(
            return_to_authorize("client_id=a&prompt=consent+login"),
            "/oauth2/authorize?client_id=a"
        );
        assert_eq!(
            return_to_authorize("client_id=a&prompt=none"),
            "/oauth2/authorize?client_id=a&prompt=none"
        );
    }

    #[test]
    fn basic_credentials_are_decoded_and_malformed_ones_are_empty() {
        let mut h = HeaderMap::new();
        h.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode("chess-api:s%3Acr+et")
            ))
            .unwrap(),
        );
        let a = basic_credentials(&h);
        assert_eq!(
            (a.client_id.as_deref(), a.secret.as_deref()),
            (Some("chess-api"), Some("s:cr et"))
        );
        for bad in ["Basic !!!", "Bearer abc", "Basic", "Basic Zm9v"] {
            let mut h = HeaderMap::new();
            h.insert(AUTHORIZATION, HeaderValue::from_str(bad).unwrap());
            assert!(basic_credentials(&h).client_id.is_none(), "{bad}");
        }
    }

    #[test]
    fn cookies_are_read_by_exact_name_and_set_hardened() {
        let mut h = HeaderMap::new();
        h.insert(
            COOKIE,
            HeaderValue::from_static("a=1; iam_session=abc; xiam_session=zzz"),
        );
        assert_eq!(get_cookie(&h, "iam_session").as_deref(), Some("abc"));
        let https = crate::config::config_from_map(&[
            ("IAM_DATABASE_URL", "mysql://x"),
            ("IAM_ISSUER", "https://login.example.com"),
        ])
        .unwrap();
        let c = set_cookie(session_cookie_name(&https), "v", Some(60), &https, "Lax");
        let c = c.to_str().unwrap();
        assert!(
            c.starts_with("__Host-iam_session=v;")
                && c.contains("HttpOnly")
                && c.contains("Secure")
                && c.contains("SameSite=Lax")
                && !c.contains("Domain"),
            "{c}"
        );
    }
}
