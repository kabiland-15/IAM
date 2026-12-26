//! The OAuth 2.0 / OpenID Connect logic, independent of HTTP (the HTTP layer only reads parameters and writes answers).
//!
//! Supported, deliberately narrow: **Authorization Code with PKCE (S256 only)**, **refresh-token rotation with reuse detection**,
//! `client_credentials` for confidential back ends, revocation, introspection, UserInfo, RP-initiated logout, discovery. First-party
//! applications only: no consent screen, no implicit flow, no password grant, no dynamic registration. Anything not in that list is
//! refused with a standard error, never silently accepted.

use std::collections::BTreeSet;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, NaiveDateTime};
use iam_core::tokens;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::FromRow;

use super::authz::Authz;
use super::keys::SigningKeys;
use super::registry::{Client, Registry};
use super::session::{Session, Sessions};
use crate::audit::{AuthEvent, Outcome, event_types};
use crate::platform::Platform;

pub const CODE_TTL: Duration = Duration::seconds(60);

// ---------------------------------------------------------------------------------------------------- small helpers

/// RFC 3986 percent-encoding (unreserved characters stay).
pub fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn append_query(base: &str, pairs: &[(&str, &str)]) -> String {
    let mut url = base.to_string();
    let mut sep = if base.contains('?') { '&' } else { '?' };
    for (k, v) in pairs {
        url.push(sep);
        url.push_str(k);
        url.push('=');
        url.push_str(&urlencode(v));
        sep = '&';
    }
    url
}

fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// RFC 7636: 43 to 128 characters of `A-Z a-z 0-9 - . _ ~`.
fn valid_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn valid_challenge(c: &str) -> bool {
    c.len() == 43
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn sql<T>(e: sqlx::Error) -> Result<T, OAuthError> {
    tracing::error!("oauth database error: {e}");
    Err(OAuthError::server("a temporary problem, please try again"))
}

macro_rules! db {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return sql(e),
        }
    };
}

// ---------------------------------------------------------------------------------------------------- types

/// An RFC 6749 error, as the token endpoint (and the redirect) report it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthError {
    pub status: u16,
    pub error: &'static str,
    pub description: String,
}

impl OAuthError {
    pub fn new(status: u16, error: &'static str, description: impl Into<String>) -> OAuthError {
        OAuthError {
            status,
            error,
            description: description.into(),
        }
    }
    pub fn request(d: impl Into<String>) -> OAuthError {
        OAuthError::new(400, "invalid_request", d)
    }
    pub fn grant(d: impl Into<String>) -> OAuthError {
        OAuthError::new(400, "invalid_grant", d)
    }
    pub fn client(d: impl Into<String>) -> OAuthError {
        OAuthError::new(401, "invalid_client", d)
    }
    pub fn scope(d: impl Into<String>) -> OAuthError {
        OAuthError::new(400, "invalid_scope", d)
    }
    pub fn server(d: impl Into<String>) -> OAuthError {
        OAuthError::new(500, "server_error", d)
    }
}

#[derive(Debug, Default, Clone)]
pub struct AuthorizeRequest {
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub response_type: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub prompt: Option<String>,
    pub max_age: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizeOutcome {
    /// Show the sign-in page, then come back to this same request.
    NeedsLogin { force: bool },
    /// Send the browser here (the code, or an error the application is entitled to hear).
    Redirect(String),
    /// The request cannot be trusted (unknown client, unregistered redirect URI): show this on the IAM page and redirect NOWHERE.
    Error { message: String },
}

#[derive(Debug, Default, Clone)]
pub struct TokenRequest {
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub client_id: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub scope: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct ClientAuth {
    pub client_id: Option<String>,
    pub secret: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
}

/// What an access token says. Deliberately small: no roles, no permissions, no e-mail (see docs/CONTRACT.md).
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AccessClaims {
    pub iss: String,
    pub sub: String,
    #[serde(default)]
    pub aud: Value,
    pub exp: i64,
    pub iat: i64,
    pub nbf: i64,
    pub jti: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The token family (the authorization it came from): lets one revocation reach every access token of the family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fid: Option<String>,
}

fn aud_matches(aud: &Value, expected: &str) -> bool {
    match aud {
        Value::String(s) => s == expected,
        Value::Array(a) => a.iter().any(|v| v.as_str() == Some(expected)),
        _ => false,
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Introspection {
    pub active: bool,
    #[serde(flatten)]
    pub claims: Option<Value>,
}

impl Introspection {
    pub fn inactive() -> Introspection {
        Introspection {
            active: false,
            claims: None,
        }
    }
}

#[derive(FromRow)]
struct AuthRow {
    id: String,
    client_pk: u64,
    user_id: Option<u64>,
    session_id: Option<u64>,
    authorized_scopes: Option<String>,
    attributes: Option<String>,
    code_expires_at: Option<NaiveDateTime>,
    code_invalidated: bool,
    access_token_invalidated: bool,
}

#[derive(FromRow)]
struct RefreshRow {
    id: u64,
    authorization_id: String,
    client_pk: u64,
    user_id: Option<u64>,
    session_id: Option<u64>,
    generation: u32,
    status: String,
    issued_at: NaiveDateTime,
    expires_at: NaiveDateTime,
}

#[derive(FromRow)]
struct UserState {
    subject: String,
    status: String,
    tokens_valid_after: Option<NaiveDateTime>,
    email: String,
    email_verified: bool,
    given_name: Option<String>,
    family_name: Option<String>,
    display_name: Option<String>,
    locale: Option<String>,
}

/// The attributes stored with an authorization code (never a token, never a secret).
#[derive(Serialize, Deserialize)]
struct CodeAttributes {
    redirect_uri: String,
    code_challenge: String,
    nonce: Option<String>,
    audience: String,
    tenant_id: u64,
    auth_time: i64,
    amr: Vec<String>,
    sid: String,
}

#[derive(Clone)]
pub struct OAuth {
    platform: Platform,
    pub registry: Arc<Registry>,
    pub keys: Arc<SigningKeys>,
    pub sessions: Sessions,
    pub authz: Authz,
}

impl OAuth {
    pub fn new(
        platform: Platform,
        registry: Arc<Registry>,
        keys: Arc<SigningKeys>,
        sessions: Sessions,
        authz: Authz,
    ) -> OAuth {
        OAuth {
            platform,
            registry,
            keys,
            sessions,
            authz,
        }
    }

    pub fn issuer(&self) -> &str {
        &self.platform.config.issuer
    }

    async fn audience_of(&self, app_id: u64) -> Result<String, sqlx::Error> {
        sqlx::query_scalar("SELECT audience FROM iam_applications WHERE id = ?")
            .bind(app_id)
            .fetch_one(&self.platform.pool)
            .await
    }

    async fn user_state(&self, user_id: u64) -> Result<Option<UserState>, sqlx::Error> {
        sqlx::query_as("SELECT u.subject, u.status, u.tokens_valid_after, u.email, u.email_verified, p.given_name, p.family_name, p.display_name, p.locale FROM iam_users u LEFT JOIN iam_user_profiles p ON p.user_id = u.id WHERE u.id = ?").bind(user_id).fetch_optional(&self.platform.pool).await
    }

    // ================================================================================================== authorize

    fn redirect_error(
        &self,
        redirect_uri: &str,
        error: &str,
        description: &str,
        state: Option<&str>,
    ) -> AuthorizeOutcome {
        let mut pairs = vec![
            ("error", error),
            ("error_description", description),
            ("iss", self.issuer()),
        ];
        if let Some(s) = state {
            pairs.push(("state", s));
        }
        AuthorizeOutcome::Redirect(append_query(redirect_uri, &pairs))
    }

    /// Decides what the browser does next. `session` is the person's live IAM session, if the cookie had one.
    pub async fn authorize(
        &self,
        req: &AuthorizeRequest,
        session: Option<&Session>,
        ip: Option<&str>,
    ) -> AuthorizeOutcome {
        let bad = |m: &str| AuthorizeOutcome::Error {
            message: m.to_string(),
        };
        // 1. Who is asking, and where may the answer go? Until BOTH are proven, nothing is ever redirected.
        let Some(client_id) = req
            .client_id
            .as_deref()
            .filter(|c| !c.is_empty() && c.len() <= 100)
        else {
            return bad("The application did not say who it is (client_id is missing).");
        };
        let client = match self.registry.find_client(client_id).await {
            Ok(Some(c)) if c.active && c.app_active => c,
            Ok(_) => {
                return bad(
                    "This application is not known to the sign-in service, or has been switched off.",
                );
            }
            Err(e) => {
                tracing::error!("authorize: registry lookup failed: {e}");
                return bad("A temporary problem. Please try again.");
            }
        };
        let Some(redirect_uri) = req.redirect_uri.as_deref() else {
            return bad(
                "The application did not say where to send you back (redirect_uri is missing).",
            );
        };
        if !client.has_redirect_uri(redirect_uri) {
            return bad(
                "The address this application asked to send you back to is not registered for it, so you were not sent there.",
            );
        }
        let state = req.state.as_deref();
        let fail = |error: &str, description: &str| {
            self.redirect_error(redirect_uri, error, description, state)
        };

        // 2. The request itself.
        if !client.allows_grant("authorization_code") {
            return fail(
                "unauthorized_client",
                "this application may not sign people in",
            );
        }
        if req.response_type.as_deref() != Some("code") {
            return fail(
                "unsupported_response_type",
                "only response_type=code is supported (there is no implicit flow)",
            );
        }
        let Some(state_value) = state.filter(|s| !s.is_empty() && s.len() <= 512) else {
            return fail("invalid_request", "state is required");
        };
        let _ = state_value;
        let challenge = req.code_challenge.as_deref().unwrap_or("");
        if !valid_challenge(challenge) || req.code_challenge_method.as_deref() != Some("S256") {
            return fail(
                "invalid_request",
                "PKCE is required: send code_challenge (S256, 43 characters) and code_challenge_method=S256",
            );
        }
        if req.nonce.as_deref().is_some_and(|n| n.len() > 512) {
            return fail("invalid_request", "nonce is too long");
        }
        let requested: BTreeSet<&str> = req
            .scope
            .as_deref()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        if requested.is_empty() || requested.len() > 20 {
            return fail(
                "invalid_scope",
                "ask for at least one scope (and at most 20)",
            );
        }
        let mut app_ids = BTreeSet::new();
        for s in &requested {
            match client.scope(s) {
                None => {
                    return fail(
                        "invalid_scope",
                        &format!("scope '{s}' is not allowed for this application"),
                    );
                }
                Some(scope) => {
                    if let Some(a) = scope.application_id {
                        app_ids.insert(a);
                    }
                }
            }
        }
        if client.single_audience && app_ids.len() > 1 {
            return fail(
                "invalid_scope",
                "scopes of more than one application cannot be mixed in one request",
            );
        }
        let audience = match app_ids.iter().next() {
            None => client.audience.clone(),
            Some(a) if *a == client.application_id => client.audience.clone(),
            Some(a) => match self.audience_of(*a).await {
                Ok(v) => v,
                Err(_) => return fail("server_error", "a temporary problem"),
            },
        };
        let prompts: BTreeSet<&str> = req
            .prompt
            .as_deref()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        if prompts.contains("none") && prompts.len() > 1 {
            return fail(
                "invalid_request",
                "prompt=none cannot be combined with other values",
            );
        }
        if client.mfa_required {
            return fail(
                "unmet_authentication_requirements",
                "this application requires multi-factor sign-in, which this service does not offer yet",
            );
        }
        if !client.first_party || client.require_consent {
            return fail(
                "consent_required",
                "this service has no consent screen; only first-party applications can be registered",
            );
        }

        // 3. Is there a person? (SSO: a live session skips the sign-in page.)
        let max_age = req
            .max_age
            .as_deref()
            .and_then(|m| m.parse::<i64>().ok())
            .filter(|m| *m >= 0)
            .or(client.max_auth_age_seconds.map(i64::from));
        let now = self.platform.clock.now();
        let stale = |s: &Session| max_age.is_some_and(|m| now - s.auth_time > Duration::seconds(m));
        let session = match session {
            Some(s) if !prompts.contains("login") && !stale(s) => s,
            other => {
                return if prompts.contains("none") {
                    fail("login_required", "you are not signed in")
                } else {
                    let _ = other;
                    AuthorizeOutcome::NeedsLogin {
                        force: prompts.contains("login"),
                    }
                };
            }
        };

        // 4. May this person use this application?
        match self
            .authz
            .has_app_access(
                session.user_id,
                client.application_id,
                session.tenant_id,
                client.require_user_assignment,
            )
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                self.platform
                    .audit
                    .authentication(
                        AuthEvent::new(event_types::TOKEN_ISSUED, Outcome::Denied)
                            .user(session.user_id, &session.subject)
                            .client(&client.client_id)
                            .session(&session.sid)
                            .reason("no_app_access")
                            .source(ip, None),
                    )
                    .await;
                return fail(
                    "access_denied",
                    "you do not have access to this application",
                );
            }
            Err(e) => {
                tracing::error!("authorize: access check failed: {e}");
                return fail("server_error", "a temporary problem");
            }
        }

        // 5. The one-time code (60 s, single use), bound to this client, this redirect URI and this PKCE challenge.
        let code = tokens::generate();
        let attributes = CodeAttributes {
            redirect_uri: redirect_uri.to_string(),
            code_challenge: challenge.to_string(),
            nonce: req.nonce.clone(),
            audience,
            tenant_id: session.tenant_id,
            auth_time: session.auth_time.timestamp(),
            amr: session.amr.split_whitespace().map(String::from).collect(),
            sid: session.sid.clone(),
        };
        let scope_text = requested.iter().copied().collect::<Vec<_>>().join(" ");
        let stored = sqlx::query("INSERT INTO iam_oauth_authorizations (id, client_pk, user_id, session_id, principal_name, grant_type, authorized_scopes, attributes, code_hash, code_issued_at, code_expires_at) VALUES (?,?,?,?,?,'authorization_code',?,?,?,?,?)")
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(client.pk)
            .bind(session.user_id)
            .bind(session.id)
            .bind(&session.subject)
            .bind(&scope_text)
            .bind(serde_json::to_string(&attributes).unwrap_or_default())
            .bind(tokens::sha256_hex(&code))
            .bind(now.naive_utc())
            .bind((now + CODE_TTL).naive_utc())
            .execute(&self.platform.pool)
            .await;
        if let Err(e) = stored {
            tracing::error!("authorize: cannot store the code: {e}");
            return fail("server_error", "a temporary problem");
        }
        let _ = sqlx::query("INSERT INTO iam_session_clients (session_id, client_pk) VALUES (?,?) ON DUPLICATE KEY UPDATE last_token_at = NULL").bind(session.id).bind(client.pk).execute(&self.platform.pool).await;
        AuthorizeOutcome::Redirect(append_query(
            redirect_uri,
            &[
                ("code", &code),
                ("state", state.unwrap_or("")),
                ("iss", self.issuer()),
            ],
        ))
    }

    // ================================================================================================== token endpoint

    async fn authenticate_client(
        &self,
        auth: &ClientAuth,
        body_client_id: Option<&str>,
    ) -> Result<Client, OAuthError> {
        let id = match (auth.client_id.as_deref(), body_client_id) {
            (Some(a), Some(b)) if a != b => {
                return Err(OAuthError::client(
                    "client_id does not match the credentials",
                ));
            }
            (Some(a), _) => a,
            (None, Some(b)) => b,
            (None, None) => return Err(OAuthError::client("client_id is required")),
        };
        let client = db!(self.registry.find_client(id).await);
        let Some(client) = client.filter(|c| c.active && c.app_active) else {
            let _ = self
                .platform
                .ident
                .hash(auth.secret.as_deref().unwrap_or("")); // same work for unknown clients
            return Err(OAuthError::client("unknown client"));
        };
        if client.public {
            if auth.secret.is_some() {
                return Err(OAuthError::client(
                    "a public client does not authenticate with a secret",
                ));
            }
        } else {
            let Some(secret) = auth.secret.as_deref() else {
                return Err(OAuthError::client("this client must authenticate"));
            };
            if !db!(self.registry.verify_client_secret(client.pk, secret).await) {
                return Err(OAuthError::client("client authentication failed"));
            }
        }
        Ok(client)
    }

    /// A caller that must prove itself with a secret (the API for applications' back ends). Public clients never qualify.
    pub async fn authenticate_confidential(&self, auth: &ClientAuth) -> Result<Client, OAuthError> {
        let client = self.authenticate_client(auth, None).await?;
        if client.public {
            return Err(OAuthError::client(
                "this endpoint needs a client that authenticates with a secret",
            ));
        }
        Ok(client)
    }

    pub async fn token(
        &self,
        req: &TokenRequest,
        auth: &ClientAuth,
        ip: Option<&str>,
    ) -> Result<TokenResponse, OAuthError> {
        let client = self
            .authenticate_client(auth, req.client_id.as_deref())
            .await?;
        match req.grant_type.as_deref() {
            Some("authorization_code") if client.allows_grant("authorization_code") => {
                self.exchange_code(&client, req, ip).await
            }
            Some("refresh_token") if client.allows_grant("refresh_token") => {
                self.refresh(&client, req, ip).await
            }
            Some("client_credentials")
                if client.allows_grant("client_credentials") && !client.public =>
            {
                self.client_credentials(&client, req).await
            }
            Some("password") | Some("implicit") => Err(OAuthError::new(
                400,
                "unsupported_grant_type",
                "this grant is not supported",
            )),
            Some("authorization_code" | "refresh_token" | "client_credentials") => {
                Err(OAuthError::new(
                    400,
                    "unauthorized_client",
                    "this client may not use that grant",
                ))
            }
            Some(_) => Err(OAuthError::new(
                400,
                "unsupported_grant_type",
                "unknown grant_type",
            )),
            None => Err(OAuthError::request("grant_type is required")),
        }
    }

    async fn exchange_code(
        &self,
        client: &Client,
        req: &TokenRequest,
        ip: Option<&str>,
    ) -> Result<TokenResponse, OAuthError> {
        let (Some(code), Some(verifier), Some(redirect_uri)) = (
            req.code.as_deref(),
            req.code_verifier.as_deref(),
            req.redirect_uri.as_deref(),
        ) else {
            return Err(OAuthError::request(
                "code, redirect_uri and code_verifier are required",
            ));
        };
        if !tokens::looks_like_token(code) || !valid_verifier(verifier) {
            return Err(OAuthError::grant("the code or the verifier is not valid"));
        }
        let hash = tokens::sha256_hex(code);
        let row: Option<AuthRow> = db!(sqlx::query_as("SELECT id, client_pk, user_id, session_id, authorized_scopes, attributes, code_expires_at, code_invalidated, access_token_invalidated FROM iam_oauth_authorizations WHERE code_hash = ?").bind(&hash).fetch_optional(&self.platform.pool).await);
        let Some(row) = row else {
            return Err(OAuthError::grant("the code is not valid"));
        };
        if row.client_pk != client.pk {
            return Err(OAuthError::grant(
                "the code was issued to another application",
            ));
        }
        let now = self.platform.clock.now();
        // The single use: whoever flips this flag first owns the code. A second use means it leaked: everything issued from it is revoked.
        let won = db!(sqlx::query("UPDATE iam_oauth_authorizations SET code_invalidated = 1 WHERE id = ? AND code_invalidated = 0").bind(&row.id).execute(&self.platform.pool).await).rows_affected() == 1;
        if !won || row.code_invalidated {
            self.revoke_family(&row.id, "CODE_REPLAY").await;
            self.platform
                .audit
                .authentication(
                    AuthEvent::new(event_types::TOKEN_ISSUED, Outcome::Blocked)
                        .client(&client.client_id)
                        .reason("code_replay")
                        .source(ip, None),
                )
                .await;
            return Err(OAuthError::grant("the code was already used"));
        }
        if row.code_expires_at.is_none_or(|t| t <= now.naive_utc()) {
            return Err(OAuthError::grant("the code has expired"));
        }
        let attrs: CodeAttributes = serde_json::from_str(row.attributes.as_deref().unwrap_or(""))
            .map_err(|_| OAuthError::grant("the code is not valid"))?;
        if attrs.redirect_uri != redirect_uri {
            return Err(OAuthError::grant(
                "redirect_uri does not match the authorization request",
            ));
        }
        if !tokens::constant_time_eq(&pkce_challenge(verifier), &attrs.code_challenge) {
            return Err(OAuthError::grant(
                "the code_verifier does not match the code_challenge",
            ));
        }
        let (Some(user_id), Some(session_id)) = (row.user_id, row.session_id) else {
            return Err(OAuthError::grant("the code is not valid"));
        };
        self.ensure_may_hold_tokens(client, user_id, Some(&attrs.sid), attrs.tenant_id, None)
            .await?;
        let scopes: Vec<String> = row
            .authorized_scopes
            .unwrap_or_default()
            .split_whitespace()
            .map(String::from)
            .collect();
        self.issue(
            client,
            &row.id,
            user_id,
            Some(session_id),
            &attrs,
            &scopes,
            None,
            None,
            ip,
        )
        .await
    }

    /// Everything that must still be true at the moment tokens are made (and again at every refresh).
    async fn ensure_may_hold_tokens(
        &self,
        client: &Client,
        user_id: u64,
        sid: Option<&str>,
        tenant_id: u64,
        token_issued_at: Option<NaiveDateTime>,
    ) -> Result<(), OAuthError> {
        let user = db!(self.user_state(user_id).await);
        let Some(user) = user.filter(|u| u.status == "ACTIVE") else {
            return Err(OAuthError::grant("the account is not active"));
        };
        if let (Some(after), Some(issued)) = (user.tokens_valid_after, token_issued_at) {
            if issued < after {
                return Err(OAuthError::grant(
                    "the sign-in was ended after this token was issued",
                ));
            }
        }
        if let Some(sid) = sid {
            if !db!(self.sessions.is_live(sid).await) {
                return Err(OAuthError::grant("the sign-in session has ended"));
            }
        }
        if !db!(self
            .authz
            .has_app_access(
                user_id,
                client.application_id,
                tenant_id,
                client.require_user_assignment
            )
            .await)
        {
            return Err(OAuthError::grant(
                "access to this application was withdrawn",
            ));
        }
        Ok(())
    }

    async fn revoke_family(&self, authorization_id: &str, reason: &str) {
        let now = self.platform.clock.now().naive_utc();
        let _ = sqlx::query("UPDATE iam_refresh_tokens SET status = 'REVOKED', revoked_at = ?, revoke_reason = ? WHERE authorization_id = ? AND status IN ('ACTIVE','ROTATED')").bind(now).bind(reason).bind(authorization_id).execute(&self.platform.pool).await;
        let _ = sqlx::query("UPDATE iam_oauth_authorizations SET access_token_invalidated = 1, code_invalidated = 1 WHERE id = ?").bind(authorization_id).execute(&self.platform.pool).await;
    }

    /// Makes the access token (+ ID token when `openid`, + refresh token when the client may refresh) and records them.
    #[allow(clippy::too_many_arguments)]
    async fn issue(
        &self,
        client: &Client,
        authorization_id: &str,
        user_id: u64,
        session_id: Option<u64>,
        attrs: &CodeAttributes,
        scopes: &[String],
        parent: Option<(u64, u32, NaiveDateTime)>,
        only_scopes: Option<&[String]>,
        ip: Option<&str>,
    ) -> Result<TokenResponse, OAuthError> {
        let now = self.platform.clock.now();
        let user = db!(self.user_state(user_id).await)
            .ok_or_else(|| OAuthError::grant("the account no longer exists"))?;
        crate::logging::identified(&user.subject, user.display_name.as_deref());
        let granted: Vec<String> = match only_scopes {
            Some(subset) => scopes
                .iter()
                .filter(|s| subset.contains(s))
                .cloned()
                .collect(),
            None => scopes.to_vec(),
        };
        let scope_text = granted.join(" ");
        let jti = uuid::Uuid::new_v4().to_string();
        let name = granted
            .iter()
            .any(|s| s == "profile")
            .then(|| user.display_name.clone())
            .flatten();
        let claims = AccessClaims {
            iss: self.issuer().to_string(),
            sub: user.subject.clone(),
            aud: Value::String(attrs.audience.clone()),
            exp: (now + Duration::seconds(client.access_ttl_seconds as i64)).timestamp(),
            iat: now.timestamp(),
            nbf: now.timestamp(),
            jti: jti.clone(),
            scope: scope_text.clone(),
            client_id: client.client_id.clone(),
            sid: Some(attrs.sid.clone()),
            tenant_id: attrs.tenant_id.to_string(),
            name,
            fid: Some(authorization_id.to_string()),
        };
        let access_token = self.keys.sign("at+jwt", &claims).await.map_err(|e| {
            tracing::error!("cannot sign an access token: {e}");
            OAuthError::server("cannot sign the token")
        })?;

        let id_token = if granted.iter().any(|s| s == "openid") {
            let mut id = json!({"iss": self.issuer(), "sub": user.subject, "aud": client.client_id, "exp": (now + Duration::seconds(client.id_token_ttl_seconds as i64)).timestamp(), "iat": now.timestamp(), "auth_time": attrs.auth_time, "sid": attrs.sid, "amr": attrs.amr});
            if let Some(n) = &attrs.nonce {
                id["nonce"] = json!(n);
            }
            if granted.iter().any(|s| s == "profile") {
                id["name"] = json!(user.display_name);
                id["given_name"] = json!(user.given_name);
                id["family_name"] = json!(user.family_name);
                id["locale"] = json!(user.locale);
            }
            if granted.iter().any(|s| s == "email") {
                id["email"] = json!(user.email);
                id["email_verified"] = json!(user.email_verified);
            }
            Some(
                self.keys
                    .sign("JWT", &id)
                    .await
                    .map_err(|_| OAuthError::server("cannot sign the token"))?,
            )
        } else {
            None
        };

        let refresh_token = if client.allows_grant("refresh_token") {
            let raw = tokens::generate();
            // the family's absolute lifetime is fixed when it starts; rotation never extends it
            let (parent_id, generation, expires) = match parent {
                Some((id, g, exp)) => (Some(id), g + 1, exp),
                None => (
                    None,
                    1,
                    (now + Duration::seconds(client.refresh_ttl_seconds as i64)).naive_utc(),
                ),
            };
            db!(sqlx::query("INSERT INTO iam_refresh_tokens (token_hash, authorization_id, client_pk, user_id, session_id, generation, parent_token_id, status, issued_at, expires_at) VALUES (?,?,?,?,?,?,?,'ACTIVE',?,?)")
                .bind(tokens::sha256_hex(&raw)).bind(authorization_id).bind(client.pk).bind(user_id).bind(session_id).bind(generation).bind(parent_id).bind(now.naive_utc()).bind(expires)
                .execute(&self.platform.pool).await);
            Some(raw)
        } else {
            None
        };
        let _ = sqlx::query("UPDATE iam_oauth_authorizations SET access_token_jti = ?, access_token_issued_at = ?, access_token_expires_at = ?, access_token_scopes = ? WHERE id = ?")
            .bind(&jti).bind(now.naive_utc()).bind(DateTime::from_timestamp(claims.exp, 0).map(|t| t.naive_utc())).bind(&scope_text).bind(authorization_id).execute(&self.platform.pool).await;
        if let Some(sid) = session_id {
            let _ = sqlx::query("UPDATE iam_session_clients SET last_token_at = ? WHERE session_id = ? AND client_pk = ?").bind(now.naive_utc()).bind(sid).bind(client.pk).execute(&self.platform.pool).await;
            // an application that keeps refreshing is using the session: it must not be idled out underneath it (the absolute limit still applies)
            let _ = sqlx::query(
                "UPDATE iam_sessions SET last_seen_at = ? WHERE id = ? AND status = 'ACTIVE'",
            )
            .bind(now.naive_utc())
            .bind(sid)
            .execute(&self.platform.pool)
            .await;
        }
        self.platform
            .audit
            .authentication(
                AuthEvent::new(event_types::TOKEN_ISSUED, Outcome::Success)
                    .user(user_id, &user.subject)
                    .client(&client.client_id)
                    .session(&attrs.sid)
                    .source(ip, None)
                    .details(json!({"scope": scope_text, "refreshed": parent.is_some()})),
            )
            .await;
        Ok(TokenResponse {
            access_token,
            token_type: "Bearer",
            expires_in: client.access_ttl_seconds as i64,
            refresh_token,
            scope: scope_text,
            id_token,
        })
    }

    async fn refresh(
        &self,
        client: &Client,
        req: &TokenRequest,
        ip: Option<&str>,
    ) -> Result<TokenResponse, OAuthError> {
        let Some(raw) = req
            .refresh_token
            .as_deref()
            .filter(|t| tokens::looks_like_token(t))
        else {
            return Err(OAuthError::grant("the refresh token is not valid"));
        };
        let hash = tokens::sha256_hex(raw);
        let row: Option<RefreshRow> = db!(sqlx::query_as("SELECT id, authorization_id, client_pk, user_id, session_id, generation, status, issued_at, expires_at FROM iam_refresh_tokens WHERE token_hash = ?").bind(&hash).fetch_optional(&self.platform.pool).await);
        let Some(row) = row else {
            return Err(OAuthError::grant("the refresh token is not valid"));
        };
        if row.client_pk != client.pk {
            return Err(OAuthError::grant(
                "the refresh token was issued to another application",
            ));
        }
        let now = self.platform.clock.now().naive_utc();
        let reuse = |why: &'static str| {
            let (family, user, client_id) = (
                row.authorization_id.clone(),
                row.user_id,
                client.client_id.clone(),
            );
            async move {
                self.revoke_family(&family, "ROTATED_REUSE_DETECTED").await;
                let mut e = AuthEvent::new(event_types::REFRESH_REUSE_DETECTED, Outcome::Blocked)
                    .client(&client_id)
                    .reason(why)
                    .source(ip, None);
                if let Some(u) = user {
                    e.user_id = Some(u);
                }
                self.platform.audit.authentication(e).await;
                OAuthError::grant("the refresh token was already used")
            }
        };
        // A token that was already ROTATED being presented again is the signature of theft: the whole family is revoked. A token that is
        // merely REVOKED or EXPIRED is just dead (its family is already gone), not a new alarm.
        match row.status.as_str() {
            "ACTIVE" => {}
            "ROTATED" => return Err(reuse("rotated_token_presented_again").await),
            _ => return Err(OAuthError::grant("the refresh token is not valid")),
        }
        if row.expires_at <= now {
            let _ = sqlx::query("UPDATE iam_refresh_tokens SET status = 'EXPIRED' WHERE id = ? AND status = 'ACTIVE'").bind(row.id).execute(&self.platform.pool).await;
            return Err(OAuthError::grant("the refresh token has expired"));
        }
        if client
            .refresh_idle_ttl_seconds
            .is_some_and(|idle| row.issued_at + Duration::seconds(idle as i64) <= now)
        {
            return Err(OAuthError::grant(
                "the refresh token has been idle too long",
            ));
        }
        let auth: Option<AuthRow> = db!(sqlx::query_as("SELECT id, client_pk, user_id, session_id, authorized_scopes, attributes, code_expires_at, code_invalidated, access_token_invalidated FROM iam_oauth_authorizations WHERE id = ?").bind(&row.authorization_id).fetch_optional(&self.platform.pool).await);
        let Some(auth) = auth.filter(|a| !a.access_token_invalidated) else {
            return Err(OAuthError::grant("the sign-in was ended"));
        };
        let (Some(user_id), attrs) = (
            row.user_id,
            serde_json::from_str::<CodeAttributes>(auth.attributes.as_deref().unwrap_or("")),
        ) else {
            return Err(OAuthError::grant("the refresh token is not valid"));
        };
        let attrs = attrs.map_err(|_| OAuthError::grant("the refresh token is not valid"))?;
        self.ensure_may_hold_tokens(
            client,
            user_id,
            Some(&attrs.sid),
            attrs.tenant_id,
            Some(row.issued_at),
        )
        .await?;
        let authorized: Vec<String> = auth
            .authorized_scopes
            .unwrap_or_default()
            .split_whitespace()
            .map(String::from)
            .collect();
        let narrowed: Option<Vec<String>> = match req.scope.as_deref() {
            None => None,
            Some(s) => {
                let asked: Vec<String> = s.split_whitespace().map(String::from).collect();
                if asked.iter().any(|a| !authorized.contains(a)) {
                    return Err(OAuthError::scope(
                        "a refresh cannot add scopes that were not granted",
                    ));
                }
                Some(asked)
            }
        };
        // Rotate. ONE conditional UPDATE decides the race: exactly one presentation of this token can win.
        let won = db!(sqlx::query("UPDATE iam_refresh_tokens SET status = 'ROTATED', rotated_at = ? WHERE id = ? AND status = 'ACTIVE'").bind(now).bind(row.id).execute(&self.platform.pool).await).rows_affected() == 1;
        if !won {
            return Err(reuse("lost_rotation_race").await);
        }
        self.issue(
            client,
            &row.authorization_id,
            user_id,
            row.session_id,
            &attrs,
            &authorized,
            Some((row.id, row.generation, row.expires_at)),
            narrowed.as_deref(),
            ip,
        )
        .await
    }

    async fn client_credentials(
        &self,
        client: &Client,
        req: &TokenRequest,
    ) -> Result<TokenResponse, OAuthError> {
        let requested: Vec<String> = match req.scope.as_deref() {
            Some(s) => s.split_whitespace().map(String::from).collect(),
            None => client
                .scopes
                .iter()
                .filter(|s| s.name != "openid" && s.application_id.is_some())
                .map(|s| s.name.clone())
                .collect(),
        };
        if requested
            .iter()
            .any(|s| s == "openid" || client.scope(s).is_none())
        {
            return Err(OAuthError::scope("a scope is not allowed for this client"));
        }
        let now = self.platform.clock.now();
        let claims = AccessClaims {
            iss: self.issuer().to_string(),
            sub: client.client_id.clone(),
            aud: Value::String(client.audience.clone()),
            exp: (now + Duration::seconds(client.access_ttl_seconds as i64)).timestamp(),
            iat: now.timestamp(),
            nbf: now.timestamp(),
            jti: uuid::Uuid::new_v4().to_string(),
            scope: requested.join(" "),
            client_id: client.client_id.clone(),
            sid: None,
            tenant_id: "1".into(),
            name: None,
            fid: None,
        };
        let access_token = self
            .keys
            .sign("at+jwt", &claims)
            .await
            .map_err(|_| OAuthError::server("cannot sign the token"))?;
        Ok(TokenResponse {
            access_token,
            token_type: "Bearer",
            expires_in: client.access_ttl_seconds as i64,
            refresh_token: None,
            scope: claims.scope,
            id_token: None,
        })
    }

    // ================================================================================================== revoke / introspect / userinfo

    /// RFC 7009. Always "succeeds" (the caller learns nothing about whether the token existed).
    pub async fn revoke(&self, token: &str, auth: &ClientAuth) -> Result<(), OAuthError> {
        let client = self.authenticate_client(auth, None).await?;
        if tokens::looks_like_token(token) {
            let row: Option<(String, u64)> = db!(sqlx::query_as(
                "SELECT authorization_id, client_pk FROM iam_refresh_tokens WHERE token_hash = ?"
            )
            .bind(tokens::sha256_hex(token))
            .fetch_optional(&self.platform.pool)
            .await);
            if let Some((family, owner)) = row.filter(|(_, owner)| *owner == client.pk) {
                let _ = owner;
                self.revoke_family(&family, "REVOKED_BY_CLIENT").await;
            }
        } else if let Ok((c, _)) = self
            .keys
            .verify::<AccessClaims>(token, self.issuer(), false)
            .await
        {
            if c.client_id == client.client_id {
                let exp = DateTime::from_timestamp(c.exp, 0).map(|t| t.naive_utc());
                let _ = sqlx::query("INSERT IGNORE INTO iam_revoked_tokens (jti, expires_at, reason) VALUES (?,?,'REVOKED_BY_CLIENT')").bind(&c.jti).bind(exp).execute(&self.platform.pool).await;
            }
        }
        Ok(())
    }

    /// Is this access token still good RIGHT NOW? Local verification cannot see a revocation, a sign-out, a suspension or withdrawn access;
    /// this does. `expected_audience` makes the audience check part of the answer. Anything wrong is plainly `{"active": false}`.
    pub async fn introspect(&self, token: &str, expected_audience: Option<&str>) -> Introspection {
        match self.introspect_inner(token, expected_audience).await {
            Ok(Some(c)) => Introspection {
                active: true,
                claims: Some(c),
            },
            _ => Introspection::inactive(),
        }
    }

    async fn introspect_inner(
        &self,
        token: &str,
        expected_audience: Option<&str>,
    ) -> Result<Option<Value>, sqlx::Error> {
        let Ok((c, header)) = self
            .keys
            .verify::<AccessClaims>(token, self.issuer(), false)
            .await
        else {
            return Ok(None);
        };
        if !header
            .typ
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("at+jwt"))
        {
            return Ok(None); // an ID token is not an access token
        }
        // expiry against THE SERVICE'S clock (the JWT library uses the system clock; they are the same in production)
        let now_ts = self.platform.clock.now().timestamp();
        if c.exp <= now_ts || c.nbf > now_ts + 30 {
            return Ok(None);
        }
        let audience = match &c.aud {
            Value::String(s) => s.clone(),
            Value::Array(a) if a.len() == 1 => a[0].as_str().unwrap_or_default().to_string(),
            _ => return Ok(None),
        };
        if expected_audience.is_some_and(|e| !aud_matches(&c.aud, e)) {
            return Ok(None);
        }
        let revoked: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM iam_revoked_tokens WHERE jti = ?")
                .bind(&c.jti)
                .fetch_one(&self.platform.pool)
                .await?;
        if revoked > 0 {
            return Ok(None);
        }
        if let Some(sid) = &c.sid {
            if !self.sessions.is_live(sid).await? {
                return Ok(None);
            }
        }
        if let Some(fid) = &c.fid {
            let invalid: Option<bool> = sqlx::query_scalar(
                "SELECT access_token_invalidated FROM iam_oauth_authorizations WHERE id = ?",
            )
            .bind(fid)
            .fetch_optional(&self.platform.pool)
            .await?;
            if invalid != Some(false) {
                return Ok(None);
            }
        }
        let name = c.name.clone();
        if c.sid.is_some() {
            // a person's token: the person must still be ACTIVE, the token must postdate any invalidation, and access must still stand
            let user: Option<(u64, String, Option<NaiveDateTime>)> = sqlx::query_as(
                "SELECT id, status, tokens_valid_after FROM iam_users WHERE subject = ?",
            )
            .bind(&c.sub)
            .fetch_optional(&self.platform.pool)
            .await?;
            let Some((user_id, status, after)) = user else {
                return Ok(None);
            };
            // `iat` has one-second precision, the watermark has microseconds: compare whole seconds, so a token issued in the same
            // second AFTER a reset is not mistaken for an older one
            if status != "ACTIVE" || after.is_some_and(|a| c.iat < a.and_utc().timestamp()) {
                return Ok(None);
            }
            let app: Option<(u64, bool)> = sqlx::query_as("SELECT id, require_user_assignment FROM iam_applications WHERE audience = ? AND status = 'ACTIVE'").bind(&audience).fetch_optional(&self.platform.pool).await?;
            let Some((app_id, require)) = app else {
                return Ok(None);
            };
            if !self
                .authz
                .has_app_access(user_id, app_id, c.tenant_id.parse().unwrap_or(1), require)
                .await?
            {
                return Ok(None);
            }
        }
        let mut out = json!({"sub": c.sub, "client_id": c.client_id, "aud": [audience], "scope": c.scope, "exp": c.exp, "iat": c.iat, "nbf": c.nbf, "jti": c.jti, "iss": c.iss, "token_type": "Bearer", "tenant_id": c.tenant_id});
        if let Some(sid) = &c.sid {
            out["sid"] = json!(sid);
        }
        if let Some(n) = name {
            out["name"] = json!(n);
        }
        Ok(Some(out))
    }

    /// OIDC UserInfo: the claims the token's scopes allow.
    pub async fn userinfo(&self, token: &str) -> Result<Value, OAuthError> {
        let active = self.introspect(token, None).await;
        let Some(claims) = active.claims.filter(|_| active.active) else {
            return Err(OAuthError::new(
                401,
                "invalid_token",
                "the access token is not valid",
            ));
        };
        if let Some(subject) = claims["sub"].as_str() {
            crate::logging::identified(subject, None);
        }
        let scopes: Vec<&str> = claims["scope"]
            .as_str()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        if !scopes.contains(&"openid") {
            return Err(OAuthError::new(
                403,
                "insufficient_scope",
                "the token needs the openid scope",
            ));
        }
        let sub = claims["sub"].as_str().unwrap_or_default();
        let user_id: Option<u64> = db!(sqlx::query_scalar(
            "SELECT id FROM iam_users WHERE subject = ?"
        )
        .bind(sub)
        .fetch_optional(&self.platform.pool)
        .await);
        let Some(user) = db!(self.user_state(user_id.unwrap_or(0)).await) else {
            return Err(OAuthError::new(401, "invalid_token", "unknown user"));
        };
        let mut out = json!({"sub": sub});
        if scopes.contains(&"profile") {
            out["name"] = json!(user.display_name);
            crate::logging::identified(&user.subject, user.display_name.as_deref());
            out["given_name"] = json!(user.given_name);
            out["family_name"] = json!(user.family_name);
            out["locale"] = json!(user.locale);
        }
        if scopes.contains(&"email") {
            out["email"] = json!(user.email);
            out["email_verified"] = json!(user.email_verified);
        }
        Ok(out)
    }

    // ================================================================================================== logout / discovery

    /// RP-initiated logout. Returns where to send the browser (the registered post-logout URI, with `state`), or `None` to show the
    /// "you are signed out" page. The `id_token_hint` only has to be OURS (an expired one is fine: the person is leaving).
    pub async fn end_session(
        &self,
        client_id: Option<&str>,
        id_token_hint: Option<&str>,
        post_logout_redirect_uri: Option<&str>,
        state: Option<&str>,
        current: Option<&Session>,
    ) -> Result<Option<String>, OAuthError> {
        let mut hint_client: Option<String> = None;
        let mut hint_sid: Option<String> = None;
        if let Some(hint) = id_token_hint {
            let (claims, _) = self
                .keys
                .verify::<Value>(hint, self.issuer(), true)
                .await
                .map_err(|_| OAuthError::request("the id_token_hint is not valid"))?;
            hint_client = claims["aud"].as_str().map(String::from);
            hint_sid = claims["sid"].as_str().map(String::from);
        }
        let named = client_id.map(String::from).or(hint_client.clone());
        if let (Some(a), Some(b)) = (client_id, hint_client.as_deref()) {
            if a != b {
                return Err(OAuthError::request(
                    "client_id does not match the id_token_hint",
                ));
            }
        }
        // the destination is only honoured when it is registered, exactly, for a client we know
        let destination = match (post_logout_redirect_uri, named.as_deref()) {
            (Some(uri), Some(cid)) => {
                let client = db!(self.registry.find_client(cid).await)
                    .ok_or_else(|| OAuthError::request("unknown client"))?;
                if !client.has_post_logout_uri(uri) {
                    return Err(OAuthError::request(
                        "post_logout_redirect_uri is not registered for this client",
                    ));
                }
                Some(uri.to_string())
            }
            (Some(_), None) => {
                return Err(OAuthError::request(
                    "post_logout_redirect_uri needs client_id or id_token_hint",
                ));
            }
            _ => None,
        };
        // End the session in the browser's cookie, and the one the hint names if it is a different one (same person only).
        if let Some(s) = current {
            db!(self
                .sessions
                .end(&s.sid, "LOGGED_OUT", "USER_LOGOUT", Some(&s.subject))
                .await);
            self.platform
                .audit
                .authentication(
                    AuthEvent::new(event_types::LOGOUT, Outcome::Success)
                        .user(s.user_id, &s.subject)
                        .session(&s.sid),
                )
                .await;
        }
        if let (Some(sid), Some(s)) = (hint_sid.as_deref(), current) {
            if sid != s.sid {
                let same_person: Option<u64> = db!(sqlx::query_scalar(
                    "SELECT user_id FROM iam_sessions WHERE sid = ?"
                )
                .bind(sid)
                .fetch_optional(&self.platform.pool)
                .await);
                if same_person == Some(s.user_id) {
                    db!(self
                        .sessions
                        .end(sid, "LOGGED_OUT", "USER_LOGOUT", Some(&s.subject))
                        .await);
                }
            }
        }
        Ok(destination.map(|d| match state {
            Some(s) => append_query(&d, &[("state", s)]),
            None => d,
        }))
    }

    pub fn discovery(&self) -> Value {
        let i = self.issuer();
        json!({
            "issuer": i,
            "authorization_endpoint": format!("{i}/oauth2/authorize"),
            "token_endpoint": format!("{i}/oauth2/token"),
            "userinfo_endpoint": format!("{i}/userinfo"),
            "jwks_uri": format!("{i}/oauth2/jwks"),
            "revocation_endpoint": format!("{i}/oauth2/revoke"),
            "introspection_endpoint": format!("{i}/oauth2/introspect"),
            "end_session_endpoint": format!("{i}/connect/logout"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["ES256"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_basic"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": ["openid", "profile", "email"],
            "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "sid", "amr", "name", "given_name", "family_name", "locale", "email", "email_verified"],
            "authorization_response_iss_parameter_supported": true
        })
    }

    /// Housekeeping: codes that were never used, expired refresh tokens and revoked-token rows past their expiry are removed.
    pub async fn sweep(&self, keep: Duration) -> Result<u64, sqlx::Error> {
        let now = self.platform.clock.now().naive_utc();
        let mut n = sqlx::query("DELETE FROM iam_revoked_tokens WHERE expires_at < ?")
            .bind(now)
            .execute(&self.platform.pool)
            .await?
            .rows_affected();
        n += sqlx::query(
            "DELETE FROM iam_refresh_tokens WHERE status <> 'ACTIVE' AND expires_at < ?",
        )
        .bind(now - keep)
        .execute(&self.platform.pool)
        .await?
        .rows_affected();
        n += sqlx::query("DELETE a FROM iam_oauth_authorizations a LEFT JOIN iam_refresh_tokens r ON r.authorization_id = a.id WHERE r.id IS NULL AND a.created_at < ? AND (a.access_token_expires_at IS NULL OR a.access_token_expires_at < ?)").bind(now - keep).bind(now - keep).execute(&self.platform.pool).await?.rows_affected();
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encoding_keeps_only_unreserved_characters() {
        assert_eq!(urlencode("a b&c=d/é~-._"), "a%20b%26c%3Dd%2F%C3%A9~-._");
    }

    #[test]
    fn query_parameters_are_appended_with_the_right_separator() {
        assert_eq!(
            append_query("https://a.example/cb", &[("code", "x y"), ("state", "1")]),
            "https://a.example/cb?code=x%20y&state=1"
        );
        assert_eq!(
            append_query("https://a.example/cb?z=1", &[("code", "x")]),
            "https://a.example/cb?z=1&code=x"
        );
    }

    #[test]
    fn pkce_challenge_matches_the_rfc_7636_example() {
        // RFC 7636 appendix B
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert!(valid_verifier(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        ));
        assert!(!valid_verifier("short"));
        assert!(!valid_verifier(&"a".repeat(129)));
        assert!(!valid_verifier(&format!("{}!", "a".repeat(50))));
    }

    #[test]
    fn audience_may_be_a_string_or_an_array() {
        assert!(aud_matches(&json!("chess"), "chess"));
        assert!(aud_matches(&json!(["x", "chess"]), "chess"));
        assert!(!aud_matches(&json!("inventory"), "chess"));
        assert!(!aud_matches(&json!(null), "chess"));
    }
}
