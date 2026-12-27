//! Signing in with an external provider, against a stand-in for Google on this machine, and single sign-on across applications.

mod common;

use std::sync::{Arc, Mutex, OnceLock};

use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::web::*;
use common::*;
use iam_server::accounts::Accounts;
use iam_server::accounts::testing::RecordingMailer;
use iam_server::config::OidcProvider;
use iam_server::http::{self, AppState};
use iam_server::oauth::registry::NewClient;
use iam_server::oauth::server::urlencode;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const SESSION: &str = "__Host-iam_session";

fn rsa_key() -> &'static rsa::RsaPrivateKey {
    static KEY: OnceLock<rsa::RsaPrivateKey> = OnceLock::new();
    KEY.get_or_init(|| rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap())
}

#[derive(Default)]
struct Answer {
    claims: Value,
    verifier_seen: Option<String>,
}

struct Google {
    provider: OidcProvider,
    answer: Arc<Mutex<Answer>>,
}

async fn fake_google() -> Google {
    let answer = Arc::new(Mutex::new(Answer::default()));
    let tokens = answer.clone();
    let app = Router::new()
        .route(
            "/token",
            post(
                move |Form(f): Form<std::collections::HashMap<String, String>>| async move {
                    let mut a = tokens.lock().unwrap();
                    a.verifier_seen = f.get("code_verifier").cloned();
                    let mut header = Header::new(Algorithm::RS256);
                    header.kid = Some("k1".into());
                    let der = rsa_key().to_pkcs1_der().unwrap();
                    let id_token = jsonwebtoken::encode(
                        &header,
                        &a.claims,
                        &EncodingKey::from_rsa_der(der.as_bytes()),
                    )
                    .unwrap();
                    Json(json!({ "id_token": id_token }))
                },
            ),
        )
        .route(
            "/jwks",
            get(|| async {
                let public = rsa_key().to_public_key();
                Json(json!({"keys": [{
                    "kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k1",
                    "n": URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
                    "e": URL_SAFE_NO_PAD.encode(public.e().to_bytes_be()),
                }]}))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut provider = OidcProvider::google("client-at-google".into(), "secret-at-google".into());
    provider.authorization_url = format!("{base}/authorize");
    provider.token_url = format!("{base}/token");
    provider.jwks_url = format!("{base}/jwks");
    Google { provider, answer }
}

fn site_with(w: &World, google: &Google) -> Site {
    let mut platform = w.platform.clone();
    let mut config = (*platform.config).clone();
    config.providers = vec![google.provider.clone()];
    platform.config = Arc::new(config);
    let mailer = Arc::new(RecordingMailer::new());
    let accounts = Accounts::new(platform.clone(), mailer.clone());
    let state = AppState::new(platform, accounts.clone(), w.login.clone(), w.oauth.clone());
    Site {
        router: http::router(state),
        mailer,
        accounts,
    }
}

fn param(url: &str, name: &str) -> String {
    query_param(url, name).unwrap_or_else(|| panic!("no {name} in {url}"))
}

/// Presses the Google button and comes back from the provider with `claims` (issuer, audience and nonce filled in unless given).
async fn via_google(google: &Google, b: &mut Browser, claims: Value) -> Reply {
    let start = b.get("/login/google?return=%2Faccount").await;
    assert_eq!(start.status, 303, "{}", start.body);
    let to = start.location();
    let mut all = json!({
        "iss": "https://accounts.google.com",
        "aud": "client-at-google",
        "exp": chrono::Utc::now().timestamp() + 300,
        "nonce": param(&to, "nonce"),
        "sub": "g-1",
        "email": "nia@example.com",
        "email_verified": true,
        "given_name": "Nia",
        "family_name": "Newcomer",
    });
    for (k, v) in claims.as_object().unwrap() {
        all[k] = v.clone();
    }
    google.answer.lock().unwrap().claims = all;
    let back = b
        .get(&format!(
            "/login/google/callback?code=abc&state={}",
            param(&to, "state")
        ))
        .await;
    let verifier = google.answer.lock().unwrap().verifier_seen.clone();
    if let Some(v) = verifier {
        assert_eq!(
            URL_SAFE_NO_PAD.encode(Sha256::digest(v.as_bytes())),
            param(&to, "code_challenge"),
            "PKCE"
        );
    }
    back
}

async fn count(w: &World, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&w.db.pool).await.unwrap()
}

#[tokio::test]
async fn a_new_person_gets_a_confirmed_account_without_a_password_and_is_recognised_next_time() {
    let w = world!();
    let google = fake_google().await;
    let site = site_with(&w, &google);
    let mut b = Browser::new(&site);
    assert!(b.get("/login").await.body.contains("Continue with Google"));

    let r = via_google(&google, &mut b, json!({})).await;
    assert_eq!(r.status, 303, "{}", r.body);
    assert_eq!(r.location(), "/account");
    assert!(b.jar.contains_key(SESSION));
    assert_eq!(
        count(
            &w,
            "SELECT COUNT(*) FROM iam_users WHERE email_verified = 1 AND status = 'ACTIVE'"
        )
        .await,
        1
    );
    assert_eq!(
        count(&w, "SELECT COUNT(*) FROM iam_user_credentials").await,
        0
    );

    // the same Google person, even after the address changed there
    let mut again = Browser::new(&site);
    let r = via_google(&google, &mut again, json!({"email": "renamed@example.com"})).await;
    assert_eq!(r.status, 303, "{}", r.body);
    assert_eq!(count(&w, "SELECT COUNT(*) FROM iam_users").await, 1);
    assert_eq!(
        count(&w, "SELECT COUNT(*) FROM iam_external_identities").await,
        1
    );
}

async fn confirm(site: &Site, b: &mut Browser, page: &Reply, email: &str) -> (Reply, Reply) {
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(!b.jar.contains_key(SESSION), "nothing before the code");
    site.accounts.outbox().dispatch_due().await.unwrap();
    let mail = site.mailer.to(email).pop().expect("a code mail");
    let code = mail.text.split("code is: ").nth(1).unwrap()[..6].to_string();
    let wrong = format!("{:06}", (code.parse::<u32>().unwrap() + 1) % 1_000_000);
    let challenge = hidden_value(&page.body, "challenge").unwrap();
    let csrf = hidden_value(&page.body, "csrf").unwrap();
    let mut send = Vec::new();
    for c in [&wrong, &code] {
        send.push(
            b.post_form(
                "/login/google/confirm",
                &[
                    ("challenge", &challenge),
                    ("code", c),
                    ("csrf", &csrf),
                    ("return", "/account"),
                ],
                &[],
            )
            .await,
        );
    }
    let right = send.pop().unwrap();
    (send.pop().unwrap(), right)
}

#[tokio::test]
async fn an_existing_account_is_linked_only_after_the_mailed_code_and_keeps_its_password() {
    let w = world!();
    let google = fake_google().await;
    let site = site_with(&w, &google);
    w.add_user("nia@example.com", PASSWORD, "Nia Newcomer")
        .await;
    let mut b = Browser::new(&site);
    let page = via_google(&google, &mut b, json!({})).await;
    let (wrong, right) = confirm(&site, &mut b, &page, "nia@example.com").await;
    assert_eq!(wrong.status, 400);
    assert_eq!(right.status, 303, "{}", right.body);
    assert!(b.jar.contains_key(SESSION));
    assert_eq!(
        count(&w, "SELECT COUNT(*) FROM iam_external_identities").await,
        1
    );
    assert_eq!(
        count(&w, "SELECT COUNT(*) FROM iam_user_credentials").await,
        1
    );
    assert!(w.sign_in("nia@example.com", PASSWORD).await.is_ok());
}

#[tokio::test]
async fn linking_an_unconfirmed_account_removes_the_password_somebody_else_may_have_chosen() {
    let w = world!();
    let google = fake_google().await;
    let site = site_with(&w, &google);
    let (id, _) = w
        .add_user("nia@example.com", PASSWORD, "Some Stranger")
        .await;
    sqlx::query(
        "UPDATE iam_users SET status = 'PENDING_VERIFICATION', email_verified = 0 WHERE id = ?",
    )
    .bind(id)
    .execute(&w.db.pool)
    .await
    .unwrap();
    let mut b = Browser::new(&site);
    let page = via_google(&google, &mut b, json!({})).await;
    let (_, right) = confirm(&site, &mut b, &page, "nia@example.com").await;
    assert_eq!(right.status, 303, "{}", right.body);
    assert_eq!(
        count(&w, "SELECT COUNT(*) FROM iam_user_credentials").await,
        0
    );
    assert_eq!(
        count(
            &w,
            "SELECT COUNT(*) FROM iam_users WHERE email_verified = 1 AND status = 'ACTIVE'"
        )
        .await,
        1
    );
}

#[tokio::test]
async fn anything_doubtful_signs_nobody_in_and_creates_nothing() {
    let w = world!();
    let google = fake_google().await;
    let site = site_with(&w, &google);
    for bad in [
        json!({"email_verified": false}),
        json!({"nonce": "somebody-elses"}),
        json!({"aud": "another-application"}),
        json!({"iss": "https://evil.example"}),
        json!({"exp": 1}),
    ] {
        let mut b = Browser::new(&site);
        let r = via_google(&google, &mut b, bad.clone()).await;
        assert!(
            r.status.is_client_error() || r.status.is_server_error(),
            "{bad}: {}",
            r.status
        );
        assert!(!b.jar.contains_key(SESSION), "{bad}");
    }
    // an answer that this browser did not ask for
    let mut b = Browser::new(&site);
    assert_eq!(
        b.get("/login/google/callback?code=abc&state=x")
            .await
            .status,
        400
    );
    b.get("/login/google").await;
    assert_eq!(
        b.get("/login/google/callback?code=abc&state=x")
            .await
            .status,
        400
    );
    assert_eq!(count(&w, "SELECT COUNT(*) FROM iam_users").await, 0);

    // a suspended person stays out
    let (id, _) = w
        .add_user("nia@example.com", PASSWORD, "Nia Newcomer")
        .await;
    sqlx::query("UPDATE iam_users SET status = 'SUSPENDED' WHERE id = ?")
        .bind(id)
        .execute(&w.db.pool)
        .await
        .unwrap();
    let mut b = Browser::new(&site);
    assert_eq!(via_google(&google, &mut b, json!({})).await.status, 403);
    assert!(!b.jar.contains_key(SESSION));
}

#[tokio::test]
async fn without_credentials_there_is_no_button_and_no_route() {
    let w = world!();
    let site = w.site();
    let mut b = Browser::new(&site);
    assert!(!b.get("/login").await.body.contains("Google"));
    assert_eq!(b.get("/login/google").await.status, 404);
}

#[tokio::test]
async fn one_sign_in_opens_a_second_application_with_no_access_grant() {
    let w = world!();
    let google = fake_google().await;
    let site = site_with(&w, &google);
    w.registry
        .register_application("notes", "Notes", "notes", false)
        .await
        .unwrap();
    let back = "https://notes.test.example/";
    w.registry
        .register_client(&NewClient {
            app_key: "notes".into(),
            client_id: "notes-web".into(),
            name: "Notes".into(),
            public: true,
            redirect_uris: vec![back.into()],
            post_logout_uris: vec![],
            scopes: vec!["openid".into()],
            access_ttl_seconds: 300,
            refresh_ttl_seconds: 3600,
            allow_client_credentials: false,
        })
        .await
        .unwrap();
    let mut b = Browser::new(&site);
    via_google(&google, &mut b, json!({})).await;
    let r = b
        .get(&format!(
            "/oauth2/authorize?response_type=code&client_id=notes-web&redirect_uri={}&scope=openid&state=s&code_challenge={}&code_challenge_method=S256",
            urlencode(back),
            "a".repeat(43)
        ))
        .await;
    assert!(
        r.location().starts_with(&format!("{back}?code=")),
        "{}",
        r.location()
    );
}
