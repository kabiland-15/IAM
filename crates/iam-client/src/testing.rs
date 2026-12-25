//! A fake IAM service for tests (feature `test-support`).
//!
//! It is a small HTTP server on an ephemeral port of this machine that serves what an application's back end uses
//! (CONTRACT.md): the key set, the discovery document, token introspection and the two authorization calls. It signs
//! real ES256 tokens with keys made by `ring`, so what a test exercises is the real verification path.
//!
//! Every reply closes its connection, so a test can stop the server and see "connection refused", and counts of requests
//! are exact. This is test code: it unwraps freely and checks little.

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use tokio::task::JoinHandle;

use crate::{IamClientConfig, IntrospectionAuth};

/// The id and secret of the fake's confidential client. The fake refuses any other Basic credentials with 401.
pub const API_CLIENT_ID: &str = "fake-api";
pub const API_CLIENT_SECRET: &str = "fake-api-secret";

/// Seconds since the epoch.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

// ---------------------------------------------------------------------------------------------------- keys and tokens

/// An ES256 signing key.
pub struct TestKey {
    pub kid: String,
    pair: EcdsaKeyPair,
    pkcs8: Vec<u8>,
}

impl TestKey {
    pub fn generate(kid: impl Into<String>) -> TestKey {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .unwrap()
            .as_ref()
            .to_vec();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng).unwrap();
        TestKey {
            kid: kid.into(),
            pair,
            pkcs8,
        }
    }

    /// The uncompressed public point (65 bytes, starting 0x04).
    pub fn public_point(&self) -> Vec<u8> {
        self.pair.public_key().as_ref().to_vec()
    }

    /// The PKCS#8 private key, for signing with another library.
    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// The key as a JWKS entry.
    pub fn jwk(&self) -> Value {
        let point = self.public_point();
        json!({"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": self.kid,
               "x": b64(&point[1..33]), "y": b64(&point[33..65])})
    }

    /// An ES256 signature (the 64 byte `r||s` form JWS wants).
    pub fn sign(&self, input: &[u8]) -> Vec<u8> {
        self.pair
            .sign(&SystemRandom::new(), input)
            .unwrap()
            .as_ref()
            .to_vec()
    }
}

/// The header an IAM access token has.
pub fn standard_header(kid: &str) -> Value {
    json!({"alg": "ES256", "typ": "at+jwt", "kid": kid})
}

fn signing_input(header: &Value, claims: &Value) -> String {
    format!(
        "{}.{}",
        b64(header.to_string().as_bytes()),
        b64(claims.to_string().as_bytes())
    )
}

/// A token signed by `key` with exactly this header and these claims, so a test can make any kind of bad token.
pub fn sign_es256(key: &TestKey, header: &Value, claims: &Value) -> String {
    let input = signing_input(header, claims);
    let signature = key.sign(input.as_bytes());
    format!("{input}.{}", b64(&signature))
}

/// A token "signed" with HMAC-SHA256 and `secret`: the classic algorithm confusion attack uses the public key as secret.
pub fn sign_hs256(secret: &[u8], header: &Value, claims: &Value) -> String {
    let input = signing_input(header, claims);
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let tag = ring::hmac::sign(&key, input.as_bytes());
    format!("{input}.{}", b64(tag.as_ref()))
}

/// A token with the given header and no signature at all (`alg` none style).
pub fn sign_none(header: &Value, claims: &Value) -> String {
    format!("{}.", signing_input(header, claims))
}

/// A token with a made-up signature of the right size, for headers that must be refused before any key is used.
pub fn sign_garbage(header: &Value, claims: &Value) -> String {
    format!("{}.{}", signing_input(header, claims), b64(&[7u8; 64]))
}

/// The same token with another payload and the old signature, which is what tampering looks like.
pub fn replace_payload(token: &str, claims: &Value) -> String {
    let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
    parts[1] = b64(claims.to_string().as_bytes());
    parts.join(".")
}

/// The claims of the token with the signature checked by nobody: reads the payload.
pub fn payload_of(token: &str) -> Value {
    let part = token.split('.').nth(1).unwrap_or("");
    let bytes = URL_SAFE_NO_PAD.decode(part).unwrap_or_default();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

// ---------------------------------------------------------------------------------------------------- the server

/// What the key set endpoint does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwksMode {
    Normal,
    /// Answers with this status and no keys.
    Status(u16),
    /// Redirects somewhere else (a client must not follow it).
    Redirect,
    /// A good set padded to far more than 64 KiB.
    Oversized,
}

/// What one of the application calls does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveMode {
    Normal,
    /// Answers with this status and no body.
    Status(u16),
    /// Accepts the request and does not answer for a long time.
    Hang,
    /// 200 with a body that is not JSON.
    Garbage,
}

/// What the fake saw of the last request to an application call.
#[derive(Debug, Clone)]
pub struct Captured {
    pub authorization: Option<String>,
    pub body: Value,
}

struct FakeState {
    issuer: String,
    keys: Vec<Arc<TestKey>>,
    extra_jwks_entries: Vec<Value>,
    jwks_mode: JwksMode,
    cache_control: Option<String>,
    jwks_saw_credentials: bool,
    revoked: HashSet<String>,
    introspect_mode: LiveMode,
    context_mode: LiveMode,
    check_mode: LiveMode,
    granted: Vec<String>,
    context_ttl: u64,
    last_introspect: Option<Captured>,
    last_context: Option<Captured>,
    last_check: Option<Captured>,
    key_counter: u32,
}

#[derive(Default)]
struct Counters {
    jwks: AtomicUsize,
    introspect: AtomicUsize,
    context: AtomicUsize,
    check: AtomicUsize,
}

struct Shared {
    state: Mutex<FakeState>,
    hits: Counters,
}

/// The running fake. Dropping it stops it.
pub struct FakeIam {
    url: String,
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

impl Drop for FakeIam {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeIam {
    /// Starts the fake with one published key (`key-1`).
    pub async fn start() -> FakeIam {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let shared = Arc::new(Shared {
            state: Mutex::new(FakeState {
                issuer: url.clone(),
                keys: vec![Arc::new(TestKey::generate("key-1"))],
                extra_jwks_entries: Vec::new(),
                jwks_mode: JwksMode::Normal,
                cache_control: Some("public, max-age=300".into()),
                jwks_saw_credentials: false,
                revoked: HashSet::new(),
                introspect_mode: LiveMode::Normal,
                context_mode: LiveMode::Normal,
                check_mode: LiveMode::Normal,
                granted: vec!["chess.game.play".into()],
                context_ttl: 30,
                last_introspect: None,
                last_context: None,
                last_check: None,
                key_counter: 1,
            }),
            hits: Counters::default(),
        });
        let app = Router::new()
            .route("/oauth2/jwks", get(jwks))
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/api/iam/v1/token/introspect", post(introspect))
            .route("/api/iam/v1/authorization/context", post(context))
            .route("/api/iam/v1/authorization/check", post(check))
            .layer(axum::middleware::map_response(close_connection))
            .with_state(shared.clone());
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        FakeIam { url, shared, task }
    }

    /// An address on this machine where nothing listens (connection refused).
    pub async fn closed_url() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        url
    }

    /// The fake's address, which is also its issuer: `http://127.0.0.1:PORT`.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// A client configuration for this fake: issuer, the given audience, the fake's credentials, and short times so
    /// tests do not sleep long.
    pub fn config(&self, audience: &str) -> IamClientConfig {
        let mut config = IamClientConfig::new(self.url.clone(), audience);
        config.introspection = Some(IntrospectionAuth::new(API_CLIENT_ID, API_CLIENT_SECRET));
        config.request_timeout = Duration::from_millis(1500);
        config.connect_timeout = Duration::from_millis(500);
        config.jwks_min_refetch = Duration::from_millis(250);
        config.live_cache_ttl = Duration::from_millis(400);
        config.negative_cache_ttl = Duration::from_millis(400);
        config.breaker_open_for = Duration::from_millis(400);
        config
    }

    fn state(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.shared.state.lock().unwrap()
    }

    /// Stops answering: from now on connections are refused.
    pub fn stop(&self) {
        self.task.abort();
    }

    // ---- keys and tokens

    /// The first published key.
    pub fn key(&self) -> Arc<TestKey> {
        self.state().keys[0].clone()
    }

    /// Makes a new key and publishes it. Returns it so a test can sign with it.
    pub fn publish_new_key(&self) -> Arc<TestKey> {
        let mut state = self.state();
        state.key_counter += 1;
        let key = Arc::new(TestKey::generate(format!("key-{}", state.key_counter)));
        state.keys.push(key.clone());
        key
    }

    /// A key the fake never publishes.
    pub fn unpublished_key(&self) -> Arc<TestKey> {
        let mut state = self.state();
        state.key_counter += 1;
        Arc::new(TestKey::generate(format!("key-{}", state.key_counter)))
    }

    /// Stops publishing a key (a rotation that has finished).
    pub fn unpublish(&self, kid: &str) {
        self.state().keys.retain(|k| k.kid != kid);
    }

    /// Adds raw entries to the key set (to test that unusable ones are ignored).
    pub fn add_jwks_entries(&self, entries: Vec<Value>) {
        self.state().extra_jwks_entries.extend(entries);
    }

    /// Claims of a good token for `audience`, ready to change: this issuer, a random subject, valid for 5 minutes.
    pub fn claims(&self, audience: &str) -> Value {
        let issued = now();
        let id = random_id();
        json!({
            "iss": self.state().issuer,
            "sub": format!("user-{id}"),
            "aud": audience,
            "exp": issued + 300,
            "iat": issued,
            "nbf": issued,
            "jti": format!("jti-{id}"),
            "scope": "openid profile chess",
            "client_id": "chess-web",
            "sid": format!("sid-{id}"),
            "tenant_id": "1",
            "name": "Ada Lovelace",
        })
    }

    /// A good token with these claims, signed by the first key with a proper header.
    pub fn token(&self, claims: &Value) -> String {
        let key = self.key();
        sign_es256(&key, &standard_header(&key.kid), claims)
    }

    /// A good token for `audience` for the person `subject` (with the display name `name`, if any).
    pub fn token_for(&self, audience: &str, subject: &str, name: Option<&str>) -> String {
        let mut claims = self.claims(audience);
        claims["sub"] = json!(subject);
        match name {
            Some(name) => claims["name"] = json!(name),
            None => {
                claims.as_object_mut().unwrap().remove("name");
            }
        }
        self.token(&claims)
    }

    // ---- the key set endpoint

    pub fn set_jwks_mode(&self, mode: JwksMode) {
        self.state().jwks_mode = mode;
    }

    /// The `Cache-Control` header of the key set (`None`: no header).
    pub fn set_cache_control(&self, value: Option<&str>) {
        self.state().cache_control = value.map(str::to_string);
    }

    pub fn jwks_requests(&self) -> usize {
        self.shared.hits.jwks.load(Ordering::SeqCst)
    }

    /// Did any key set request carry an `Authorization` or `Cookie` header?
    pub fn jwks_saw_credentials(&self) -> bool {
        self.state().jwks_saw_credentials
    }

    // ---- the application calls

    /// From now on this token id is "revoked": introspection says `{"active":false}`.
    pub fn revoke(&self, jti: &str) {
        self.state().revoked.insert(jti.to_string());
    }

    pub fn unrevoke(&self, jti: &str) {
        self.state().revoked.remove(jti);
    }

    pub fn set_introspect_mode(&self, mode: LiveMode) {
        self.state().introspect_mode = mode;
    }

    pub fn set_context_mode(&self, mode: LiveMode) {
        self.state().context_mode = mode;
    }

    pub fn set_check_mode(&self, mode: LiveMode) {
        self.state().check_mode = mode;
    }

    /// The permissions the fake's people hold.
    pub fn grant(&self, permissions: &[&str]) {
        self.state().granted = permissions.iter().map(|p| p.to_string()).collect();
    }

    pub fn set_context_ttl(&self, seconds: u64) {
        self.state().context_ttl = seconds;
    }

    pub fn introspect_requests(&self) -> usize {
        self.shared.hits.introspect.load(Ordering::SeqCst)
    }

    pub fn context_requests(&self) -> usize {
        self.shared.hits.context.load(Ordering::SeqCst)
    }

    pub fn check_requests(&self) -> usize {
        self.shared.hits.check.load(Ordering::SeqCst)
    }

    pub fn last_introspect(&self) -> Option<Captured> {
        self.state().last_introspect.clone()
    }

    pub fn last_context(&self) -> Option<Captured> {
        self.state().last_context.clone()
    }

    pub fn last_check(&self) -> Option<Captured> {
        self.state().last_check.clone()
    }
}

fn random_id() -> String {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 8];
    SystemRandom::new().fill(&mut bytes).unwrap();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------------------------------- the endpoints

async fn close_connection(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

fn json_response(status: u16, body: Value) -> Response {
    (
        StatusCode::from_u16(status).unwrap(),
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

async fn jwks(State(shared): State<Arc<Shared>>, headers: HeaderMap) -> Response {
    shared.hits.jwks.fetch_add(1, Ordering::SeqCst);
    let mut state = shared.state.lock().unwrap();
    if headers.contains_key(header::AUTHORIZATION) || headers.contains_key(header::COOKIE) {
        state.jwks_saw_credentials = true;
    }
    let mode = state.jwks_mode;
    let mut keys: Vec<Value> = state.keys.iter().map(|k| k.jwk()).collect();
    keys.extend(state.extra_jwks_entries.iter().cloned());
    let cache_control = state.cache_control.clone();
    drop(state);

    let mut response = match mode {
        JwksMode::Status(code) => return json_response(code, json!({"error": "down"})),
        JwksMode::Redirect => {
            return (StatusCode::FOUND, [(header::LOCATION, "/elsewhere")]).into_response();
        }
        JwksMode::Oversized => {
            // Plenty of harmless unusable entries after the good ones.
            for i in 0..2000 {
                keys.push(
                    json!({"kty": "oct", "kid": format!("padding-{i}"), "k": "A".repeat(40)}),
                );
            }
            json_response(200, json!({"keys": keys}))
        }
        JwksMode::Normal => json_response(200, json!({"keys": keys})),
    };
    if let Some(value) = cache_control {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_str(&value).unwrap(),
        );
    }
    response
}

async fn discovery(State(shared): State<Arc<Shared>>) -> Response {
    let issuer = shared.state.lock().unwrap().issuer.clone();
    json_response(
        200,
        json!({"issuer": issuer, "jwks_uri": format!("{issuer}/oauth2/jwks"),
               "token_endpoint": format!("{issuer}/oauth2/token"),
               "authorization_endpoint": format!("{issuer}/oauth2/authorize")}),
    )
}

fn basic_is_right(headers: &HeaderMap) -> Option<String> {
    let value = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .to_string();
    let encoded = value.strip_prefix("Basic ")?;
    let decoded = String::from_utf8(STANDARD.decode(encoded).ok()?).ok()?;
    (decoded == format!("{API_CLIENT_ID}:{API_CLIENT_SECRET}")).then_some(value)
}

/// Common to the three calls: count, check the credentials, capture the request, apply the scripted behaviour.
async fn serve_call(
    shared: &Shared,
    counter: &AtomicUsize,
    headers: &HeaderMap,
    body: &Bytes,
    mode: impl Fn(&FakeState) -> LiveMode,
    capture: impl Fn(&mut FakeState, Captured),
) -> Result<Value, Response> {
    counter.fetch_add(1, Ordering::SeqCst);
    let request: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let mode = {
        let mut state = shared.state.lock().unwrap();
        capture(
            &mut state,
            Captured {
                authorization: headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string),
                body: request.clone(),
            },
        );
        mode(&state)
    };
    match mode {
        LiveMode::Status(code) => return Err(json_response(code, json!({"error": "scripted"}))),
        LiveMode::Hang => {
            tokio::time::sleep(Duration::from_secs(30)).await;
            return Err(json_response(504, json!({})));
        }
        LiveMode::Garbage => return Err((StatusCode::OK, "<html>not json</html>").into_response()),
        LiveMode::Normal => {}
    }
    if basic_is_right(headers).is_none() {
        return Err(json_response(401, json!({"error": "invalid_client"})));
    }
    Ok(request)
}

async fn introspect(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let request = match serve_call(
        &shared,
        &shared.hits.introspect,
        &headers,
        &body,
        |s| s.introspect_mode,
        |s, c| s.last_introspect = Some(c),
    )
    .await
    {
        Ok(request) => request,
        Err(response) => return response,
    };
    let token = request["token"].as_str().unwrap_or("");
    let claims = payload_of(token);
    let jti = claims["jti"].as_str().unwrap_or("").to_string();
    let wanted = request["expected_audience"].as_str().unwrap_or("");
    let audience_ok = match &claims["aud"] {
        Value::String(one) => one == wanted,
        Value::Array(many) => many.iter().any(|a| a == wanted),
        _ => false,
    };
    let revoked = shared.state.lock().unwrap().revoked.contains(&jti);
    if revoked || !audience_ok {
        return json_response(200, json!({"active": false}));
    }
    let mut reply = claims;
    reply["active"] = json!(true);
    reply["token_type"] = json!("Bearer");
    json_response(200, reply)
}

async fn context(State(shared): State<Arc<Shared>>, headers: HeaderMap, body: Bytes) -> Response {
    let request = match serve_call(
        &shared,
        &shared.hits.context,
        &headers,
        &body,
        |s| s.context_mode,
        |s, c| s.last_context = Some(c),
    )
    .await
    {
        Ok(request) => request,
        Err(response) => return response,
    };
    let state = shared.state.lock().unwrap();
    json_response(
        200,
        json!({"active": true, "status": "ACTIVE", "app_access": true, "name": "Ada Lovelace",
               "tenant_id": request.get("tenant_id").cloned().unwrap_or(json!("1")),
               "roles": ["CHESS_PLAYER"], "permissions": state.granted,
               "authz_version": 3, "policy_epoch": 1, "cache_ttl_seconds": state.context_ttl}),
    )
}

async fn check(State(shared): State<Arc<Shared>>, headers: HeaderMap, body: Bytes) -> Response {
    let request = match serve_call(
        &shared,
        &shared.hits.check,
        &headers,
        &body,
        |s| s.check_mode,
        |s, c| s.last_check = Some(c),
    )
    .await
    {
        Ok(request) => request,
        Err(response) => return response,
    };
    let state = shared.state.lock().unwrap();
    let results: Vec<Value> = request["checks"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|c| {
            let permission = c["permission"].as_str().unwrap_or("");
            // Anything on one particular resource is denied, to give a test both answers.
            let authorized =
                state.granted.iter().any(|g| g == permission) && c.get("resource_id").is_none();
            json!({"permission": permission, "authorized": authorized})
        })
        .collect();
    json_response(200, json!({"results": results}))
}
