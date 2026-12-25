#![allow(dead_code)]
//! Shared set-up for the integration tests: a migrated database, the services wired like in production, and the registered chess
//! application (browser client `chess-web`, back-end client `chess-api`).

use std::sync::Arc;

use iam_core::{ManualClock, tokens};
use iam_server::Platform;
use iam_server::oauth::authz::Authz;
use iam_server::oauth::keys::SigningKeys;
use iam_server::oauth::login::{Attempt, AuthenticatedUser, Login};
use iam_server::oauth::registry::{NewClient, Registry};
use iam_server::oauth::server::{
    AuthorizeOutcome, AuthorizeRequest, ClientAuth, OAuth, TokenRequest, TokenResponse,
};
use iam_server::oauth::session::{Session, Sessions};
use iam_server::testkit::TestDb;
use sha2::{Digest, Sha256};

pub const REDIRECT: &str = "http://localhost:8080/";
pub const POST_LOGOUT: &str = "http://localhost:8080/";
pub const PASSWORD: &str = "correct horse battery staple";

pub struct World {
    pub db: TestDb,
    pub platform: Platform,
    pub clock: Arc<ManualClock>,
    pub oauth: OAuth,
    pub login: Login,
    pub sessions: Sessions,
    pub authz: Authz,
    pub registry: Arc<Registry>,
    pub keys: Arc<SigningKeys>,
    pub api_secret: String,
}

impl World {
    pub async fn new() -> Option<World> {
        let db = TestDb::try_new().await?;
        let (platform, clock) = db.platform();
        let registry = Arc::new(Registry::new(platform.clone()));
        let keys = Arc::new(SigningKeys::new(
            db.pool.clone(),
            platform.clock.clone(),
            platform.keyring.clone(),
        ));
        keys.ensure_active().await.unwrap();
        let sessions = Sessions::new(platform.clone());
        let authz = Authz::new(platform.clone());
        let oauth = OAuth::new(
            platform.clone(),
            registry.clone(),
            keys.clone(),
            sessions.clone(),
            authz.clone(),
        );
        let login = Login::new(platform.clone());

        registry
            .register_application("chess", "Chess", "chess", true)
            .await
            .unwrap();
        registry
            .add_scope("chess", "chess", "play chess")
            .await
            .unwrap();
        registry
            .register_client(&NewClient {
                app_key: "chess".into(),
                client_id: "chess-web".into(),
                name: "Chess board".into(),
                public: true,
                redirect_uris: vec![REDIRECT.into()],
                post_logout_uris: vec![POST_LOGOUT.into()],
                scopes: vec![
                    "openid".into(),
                    "profile".into(),
                    "email".into(),
                    "chess".into(),
                ],
                access_ttl_seconds: 300,
                refresh_ttl_seconds: 14 * 24 * 3600,
                allow_client_credentials: false,
            })
            .await
            .unwrap();
        registry
            .register_client(&NewClient {
                app_key: "chess".into(),
                client_id: "chess-api".into(),
                name: "Chess back end".into(),
                public: false,
                redirect_uris: vec![],
                post_logout_uris: vec![],
                scopes: vec![
                    "chess".into(),
                    "iam.token.introspect".into(),
                    "iam.authz.read".into(),
                ],
                access_ttl_seconds: 300,
                refresh_ttl_seconds: 3600,
                allow_client_credentials: true,
            })
            .await
            .unwrap();
        let api_secret = registry
            .create_client_secret("chess-api", "test")
            .await
            .unwrap();
        Some(World {
            db,
            platform,
            clock,
            oauth,
            login,
            sessions,
            authz,
            registry,
            keys,
            api_secret,
        })
    }

    /// An ACTIVE person with a password, inserted directly (the account flows have their own tests).
    pub async fn add_user(&self, email: &str, password: &str, name: &str) -> (u64, String) {
        let subject = tokens::new_subject();
        let hash = self.platform.hasher.hash(password).await.unwrap();
        let id = sqlx::query("INSERT INTO iam_users (subject, email, email_normalized, email_verified, status) VALUES (?,?,?,1,'ACTIVE')").bind(&subject).bind(email).bind(email.to_lowercase()).execute(&self.db.pool).await.unwrap().last_insert_id();
        sqlx::query("INSERT INTO iam_user_credentials (user_id, password_hash) VALUES (?,?)")
            .bind(id)
            .bind(hash)
            .execute(&self.db.pool)
            .await
            .unwrap();
        let (given, family) = name.split_once(' ').unwrap_or((name, ""));
        sqlx::query("INSERT INTO iam_user_profiles (user_id, given_name, family_name, display_name) VALUES (?,?,?,?)").bind(id).bind(given).bind(family).bind(name).execute(&self.db.pool).await.unwrap();
        (id, subject)
    }

    /// A person who may use chess.
    pub async fn add_player(&self, email: &str, name: &str) -> (u64, String) {
        let u = self.add_user(email, PASSWORD, name).await;
        self.authz
            .grant_access(None, &u.1, "chess", 1)
            .await
            .unwrap();
        u
    }

    pub async fn sign_in(
        &self,
        email: &str,
        password: &str,
    ) -> Result<(String, Session), iam_server::oauth::login::LoginError> {
        let user: AuthenticatedUser = self
            .login
            .authenticate(Attempt {
                email,
                password,
                ip: Some("203.0.113.5"),
                user_agent: Some("tests"),
                request_id: None,
            })
            .await?;
        Ok(self
            .sessions
            .create(
                user.user_id,
                &user.subject,
                user.name,
                user.tenant_id,
                "PASSWORD",
                "pwd",
                Some("203.0.113.5"),
                Some("tests"),
            )
            .await
            .unwrap())
    }

    pub fn clock_now(&self) -> chrono::NaiveDateTime {
        self.platform.clock.now().naive_utc()
    }

    pub fn authorize_request(&self, challenge: &str) -> AuthorizeRequest {
        AuthorizeRequest {
            client_id: Some("chess-web".into()),
            redirect_uri: Some(REDIRECT.into()),
            response_type: Some("code".into()),
            scope: Some("openid profile chess".into()),
            state: Some("st4te".into()),
            nonce: Some("n0nce".into()),
            code_challenge: Some(challenge.into()),
            code_challenge_method: Some("S256".into()),
            ..Default::default()
        }
    }

    /// Runs authorize for a signed-in session and returns the code.
    pub async fn get_code(&self, session: &Session, challenge: &str) -> String {
        match self
            .oauth
            .authorize(&self.authorize_request(challenge), Some(session), None)
            .await
        {
            AuthorizeOutcome::Redirect(url) => {
                query_param(&url, "code").unwrap_or_else(|| panic!("no code in {url}"))
            }
            other => panic!("expected a redirect with a code, got {other:?}"),
        }
    }

    pub fn code_request(&self, code: &str, verifier: &str) -> TokenRequest {
        TokenRequest {
            grant_type: Some("authorization_code".into()),
            code: Some(code.into()),
            redirect_uri: Some(REDIRECT.into()),
            client_id: Some("chess-web".into()),
            code_verifier: Some(verifier.into()),
            ..Default::default()
        }
    }

    pub async fn exchange(
        &self,
        code: &str,
        verifier: &str,
    ) -> Result<TokenResponse, iam_server::oauth::server::OAuthError> {
        self.oauth
            .token(
                &self.code_request(code, verifier),
                &ClientAuth {
                    client_id: Some("chess-web".into()),
                    secret: None,
                },
                None,
            )
            .await
    }

    pub async fn refresh(
        &self,
        token: &str,
    ) -> Result<TokenResponse, iam_server::oauth::server::OAuthError> {
        let req = TokenRequest {
            grant_type: Some("refresh_token".into()),
            refresh_token: Some(token.into()),
            client_id: Some("chess-web".into()),
            ..Default::default()
        };
        self.oauth
            .token(
                &req,
                &ClientAuth {
                    client_id: Some("chess-web".into()),
                    secret: None,
                },
                None,
            )
            .await
    }

    /// sign in + authorize + exchange: a fresh, complete login.
    pub async fn full_login(&self, email: &str) -> (String, Session, TokenResponse) {
        let (cookie, session) = self.sign_in(email, PASSWORD).await.unwrap();
        let (verifier, challenge) = pkce();
        let code = self.get_code(&session, &challenge).await;
        let tokens = self.exchange(&code, &verifier).await.unwrap();
        (cookie, session, tokens)
    }
}

pub fn pkce() -> (String, String) {
    use base64::Engine;
    let verifier = tokens::generate();
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

pub fn query_param(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    query.split('&').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        (k == key).then(|| percent_decode(v))
    })
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decodes a JWT payload without verifying it (to look at claims in assertions).
pub fn claims_of(jwt: &str) -> serde_json::Value {
    use base64::Engine;
    let payload = jwt.split('.').nth(1).unwrap();
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap(),
    )
    .unwrap()
}

pub fn header_of(jwt: &str) -> serde_json::Value {
    use base64::Engine;
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(jwt.split('.').next().unwrap())
            .unwrap(),
    )
    .unwrap()
}

/// A cookie-keeping test browser in front of the real router.
pub mod web {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderMap, Request, StatusCode};
    use http_body_util::BodyExt;
    use iam_server::accounts::Accounts;
    use iam_server::accounts::testing::RecordingMailer;
    use iam_server::http::{self, AppState};
    use iam_server::oauth::server::urlencode;
    use tower::ServiceExt;

    use super::World;

    pub struct Site {
        pub router: Router,
        pub mailer: Arc<RecordingMailer>,
        pub accounts: Accounts,
    }

    impl World {
        pub fn site(&self) -> Site {
            let mailer = Arc::new(RecordingMailer::new());
            let accounts = Accounts::new(self.platform.clone(), mailer.clone());
            let state = AppState::new(
                self.platform.clone(),
                accounts.clone(),
                self.login.clone(),
                self.oauth.clone(),
            );
            Site {
                router: http::router(state),
                mailer,
                accounts,
            }
        }
    }

    pub struct Reply {
        pub status: StatusCode,
        pub headers: HeaderMap,
        pub body: String,
    }

    impl Reply {
        pub fn header(&self, name: &str) -> &str {
            self.headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
        }
        pub fn location(&self) -> String {
            self.header("location").to_string()
        }
        pub fn set_cookies(&self) -> Vec<String> {
            self.headers
                .get_all("set-cookie")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .map(String::from)
                .collect()
        }
    }

    pub struct Browser {
        router: Router,
        pub jar: BTreeMap<String, String>,
    }

    impl Browser {
        pub fn new(site: &Site) -> Browser {
            Browser {
                router: site.router.clone(),
                jar: BTreeMap::new(),
            }
        }

        pub async fn send(&mut self, mut req: Request<Body>) -> Reply {
            if !self.jar.is_empty() && !req.headers().contains_key("cookie") {
                let cookie = self
                    .jar
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                req.headers_mut().insert("cookie", cookie.parse().unwrap());
            }
            let response = self.router.clone().oneshot(req).await.unwrap();
            let (parts, body) = response.into_parts();
            let bytes = body.collect().await.unwrap().to_bytes();
            let reply = Reply {
                status: parts.status,
                headers: parts.headers,
                body: String::from_utf8_lossy(&bytes).into_owned(),
            };
            for c in reply.set_cookies() {
                let first = c.split(';').next().unwrap_or("");
                if let Some((k, v)) = first.split_once('=') {
                    if c.contains("Max-Age=0") || v.is_empty() {
                        self.jar.remove(k);
                    } else {
                        self.jar.insert(k.to_string(), v.to_string());
                    }
                }
            }
            reply
        }

        pub async fn get(&mut self, path: &str) -> Reply {
            self.get_with(path, &[]).await
        }

        pub async fn get_with(&mut self, path: &str, headers: &[(&str, &str)]) -> Reply {
            let mut b = Request::builder().method("GET").uri(path);
            for (k, v) in headers {
                b = b.header(*k, *v);
            }
            self.send(b.body(Body::empty()).unwrap()).await
        }

        pub async fn post_form(
            &mut self,
            path: &str,
            fields: &[(&str, &str)],
            headers: &[(&str, &str)],
        ) -> Reply {
            let body = fields
                .iter()
                .map(|(k, v)| format!("{k}={}", urlencode(v)))
                .collect::<Vec<_>>()
                .join("&");
            let mut b = Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/x-www-form-urlencoded");
            for (k, v) in headers {
                b = b.header(*k, *v);
            }
            self.send(b.body(Body::from(body)).unwrap()).await
        }

        pub async fn post_json(
            &mut self,
            path: &str,
            json: serde_json::Value,
            headers: &[(&str, &str)],
        ) -> Reply {
            let mut b = Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json");
            for (k, v) in headers {
                b = b.header(*k, *v);
            }
            self.send(b.body(Body::from(json.to_string())).unwrap())
                .await
        }

        pub async fn options(&mut self, path: &str, origin: &str) -> Reply {
            let req = Request::builder()
                .method("OPTIONS")
                .uri(path)
                .header("origin", origin)
                .header("access-control-request-method", "POST")
                .body(Body::empty())
                .unwrap();
            self.send(req).await
        }

        /// Loads a form page and returns its CSRF value.
        pub async fn csrf_from(&mut self, path: &str) -> String {
            let page = self.get(path).await;
            hidden_value(&page.body, "csrf")
                .unwrap_or_else(|| panic!("no csrf field on {path}: {}", page.body))
        }
    }

    pub fn html_unescape(s: &str) -> String {
        s.replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&")
    }

    pub fn hidden_value(html: &str, name: &str) -> Option<String> {
        let marker = format!("name=\"{name}\" value=\"");
        let start = html.find(&marker)? + marker.len();
        let end = html[start..].find('"')? + start;
        Some(html_unescape(&html[start..end]))
    }

    pub fn basic(id: &str, secret: &str) -> String {
        use base64::Engine;
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"))
        )
    }

    pub const HTTPS_CSRF: &str = "__Host-iam_csrf";
    pub const HTTPS_SESSION: &str = "__Host-iam_session";
}

#[macro_export]
macro_rules! world {
    () => {
        match $crate::common::World::new().await {
            Some(w) => w,
            None => return,
        }
    };
}
