//! The service over HTTP, the way a browser and an application's back end use it.

mod common;

use common::web::*;
use common::*;
use iam_server::oauth::server::urlencode;
use serde_json::{Value, json};

const CHESS_ORIGIN: &str = "http://localhost:8080";

fn authorize_path(challenge: &str) -> String {
    format!(
        "/oauth2/authorize?response_type=code&client_id=chess-web&redirect_uri={}&scope=openid%20profile%20chess&state=xyz&nonce=n1&code_challenge={challenge}&code_challenge_method=S256",
        urlencode(REDIRECT)
    )
}

/// Signs in through the sign-in page and returns the browser, signed in.
async fn signed_in(site: &Site, email: &str) -> Browser {
    let mut b = Browser::new(site);
    let csrf = b.csrf_from("/login").await;
    let r = b
        .post_form(
            "/login",
            &[("email", email), ("password", PASSWORD), ("csrf", &csrf)],
            &[],
        )
        .await;
    assert_eq!(r.status, 303, "{}", r.body);
    assert!(b.jar.contains_key(HTTPS_SESSION));
    b
}

async fn register(b: &mut Browser, csrf: &str, email: &str) -> Reply {
    b.post_form(
        "/register",
        &[
            ("given_name", "Nia"),
            ("family_name", "Newcomer"),
            ("email", email),
            ("password", PASSWORD),
            ("csrf", csrf),
        ],
        &[],
    )
    .await
}

fn json_of(r: &Reply) -> Value {
    serde_json::from_str(&r.body).unwrap_or_else(|_| panic!("not JSON: {}", r.body))
}

#[tokio::test]
async fn the_whole_flow_of_the_contract_from_the_chess_board_to_the_back_end_check() {
    let w = world!();
    let site = w.site();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let mut browser = Browser::new(&site);
    let (verifier, challenge) = pkce();

    // 1. the board sends the browser to the IAM; nobody is signed in, so it is sent on to the sign-in page, remembering where to come back to
    let r = browser.get(&authorize_path(&challenge)).await;
    assert_eq!(r.status, 303);
    let to_login = r.location();
    assert!(
        to_login.starts_with("/login?return=%2Foauth2%2Fauthorize%3F"),
        "{to_login}"
    );

    // 2. the sign-in page carries the way back and a CSRF value
    let page = browser.get(&to_login).await;
    assert_eq!(page.status, 200);
    let csrf = hidden_value(&page.body, "csrf").unwrap();
    let back = hidden_value(&page.body, "return").unwrap();
    assert_eq!(back, authorize_path(&challenge));

    // 3. signing in sets the SSO cookie and goes back to the authorize request
    let r = browser
        .post_form(
            "/login",
            &[
                ("email", "ada@example.com"),
                ("password", PASSWORD),
                ("csrf", &csrf),
                ("return", &back),
            ],
            &[],
        )
        .await;
    assert_eq!(
        (r.status.as_u16(), r.location().as_str()),
        (303, back.as_str())
    );
    let cookie = r
        .set_cookies()
        .into_iter()
        .find(|c| c.starts_with(HTTPS_SESSION))
        .expect("a session cookie");
    for attr in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"] {
        assert!(cookie.contains(attr), "{cookie}");
    }
    assert!(
        !cookie.contains("Domain"),
        "host-only: never shared with an application: {cookie}"
    );

    // 4. now authorize answers with a code, redirected to the registered address
    let r = browser.get(&back).await;
    assert_eq!(r.status, 303);
    let location = r.location();
    assert!(
        location.starts_with(&format!("{REDIRECT}?code=")),
        "{location}"
    );
    assert_eq!(query_param(&location, "state").as_deref(), Some("xyz"));
    assert_eq!(
        query_param(&location, "iss").as_deref(),
        Some("https://iam.test.example")
    );
    let code = query_param(&location, "code").unwrap();

    // 5. the page (another origin, no IAM cookie) exchanges the code
    let mut page_js = Browser::new(&site);
    let r = page_js
        .post_form(
            "/oauth2/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT),
                ("client_id", "chess-web"),
                ("code_verifier", &verifier),
            ],
            &[("origin", CHESS_ORIGIN)],
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.header("cache-control"), "no-store");
    assert_eq!(
        r.header("access-control-allow-origin"),
        CHESS_ORIGIN,
        "the board may read the answer"
    );
    let t = json_of(&r);
    let access = t["access_token"].as_str().unwrap().to_string();
    assert_eq!(t["token_type"], "Bearer");
    assert!(t["refresh_token"].is_string() && t["id_token"].is_string());

    // 6. chess's back end asks the IAM about the token (one call: validity + who + what they may do)
    let auth = basic("chess-api", &w.api_secret);
    let r = page_js
        .post_json(
            "/api/iam/v1/token/introspect",
            json!({"token": access, "expected_audience": "chess", "include_context": true}),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let v = json_of(&r);
    assert_eq!(v["active"], true);
    assert_eq!(v["aud"], json!(["chess"]));
    assert_eq!(v["name"], "Ada Lovelace");
    assert_eq!(v["context"]["app_access"], true);
    assert_eq!(v["context"]["status"], "ACTIVE");

    // 7. userinfo with the access token
    let r = page_js
        .get_with(
            "/userinfo",
            &[("authorization", &format!("Bearer {access}"))],
        )
        .await;
    assert_eq!(json_of(&r)["name"], "Ada Lovelace");

    // 8. sign out from the board: the IAM session ends, the token stops at the next live check, the browser is sent back
    let hint = t["id_token"].as_str().unwrap();
    let r = browser.get(&format!("/connect/logout?client_id=chess-web&id_token_hint={}&post_logout_redirect_uri={}&state=bye", urlencode(hint), urlencode(REDIRECT))).await;
    assert_eq!(
        (r.status.as_u16(), r.location()),
        (303, format!("{REDIRECT}?state=bye"))
    );
    assert!(
        !browser.jar.contains_key(HTTPS_SESSION),
        "the cookie is cleared"
    );
    let r = page_js
        .post_json(
            "/api/iam/v1/token/introspect",
            json!({"token": access}),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(json_of(&r), json!({"active": false}));
    // and the browser needs to sign in again
    assert!(
        browser
            .get(&back)
            .await
            .location()
            .starts_with("/login?return=")
    );
}

#[tokio::test]
async fn sso_the_second_application_gets_its_code_without_a_sign_in_page() {
    let w = world!();
    let site = w.site();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let mut b = signed_in(&site, "ada@example.com").await;
    let (_, challenge) = pkce();
    let r = b.get(&authorize_path(&challenge)).await;
    assert!(
        r.location().starts_with(REDIRECT),
        "straight to the application: {}",
        r.location()
    );
    assert!(query_param(&r.location(), "code").is_some());
    // the same browser asking with prompt=none is also answered silently; a stranger gets login_required, not a page
    let mut stranger = Browser::new(&site);
    let r = stranger
        .get(&format!("{}&prompt=none", authorize_path(&challenge)))
        .await;
    assert_eq!(
        query_param(&r.location(), "error").as_deref(),
        Some("login_required")
    );
}

#[tokio::test]
async fn an_unregistered_redirect_uri_is_never_redirected_to() {
    let w = world!();
    let site = w.site();
    let mut b = Browser::new(&site);
    let (_, challenge) = pkce();
    let path = format!(
        "/oauth2/authorize?response_type=code&client_id=chess-web&redirect_uri={}&scope=openid&state=s&code_challenge={challenge}&code_challenge_method=S256",
        urlencode("https://evil.example/steal")
    );
    let r = b.get(&path).await;
    assert_eq!(r.status, 400);
    assert_eq!(r.header("location"), "", "no redirect at all");
    assert!(r.body.contains("not registered"));
}

#[tokio::test]
async fn the_sign_in_page_only_ever_returns_to_this_service() {
    let w = world!();
    let site = w.site();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    for evil in [
        "https://evil.example/",
        "//evil.example/x",
        "/\\evil.example",
        "javascript:alert(1)",
    ] {
        let mut b = Browser::new(&site);
        let csrf = b
            .csrf_from(&format!("/login?return={}", urlencode(evil)))
            .await;
        let r = b
            .post_form(
                "/login",
                &[
                    ("email", "ada@example.com"),
                    ("password", PASSWORD),
                    ("csrf", &csrf),
                    ("return", evil),
                ],
                &[],
            )
            .await;
        assert_eq!(
            (r.status.as_u16(), r.location().as_str()),
            (303, "/account"),
            "{evil}"
        );
    }
}

#[tokio::test]
async fn every_form_post_needs_the_csrf_value_and_a_matching_origin() {
    let w = world!();
    let site = w.site();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let good = [("email", "ada@example.com"), ("password", PASSWORD)];
    // no cookie, no field
    let mut b = Browser::new(&site);
    assert_eq!(
        b.post_form("/login", &[good[0], good[1], ("csrf", "x")], &[])
            .await
            .status,
        403
    );
    // a cookie, but the field does not match it
    let mut b = Browser::new(&site);
    b.csrf_from("/login").await;
    assert_eq!(
        b.post_form(
            "/login",
            &[good[0], good[1], ("csrf", &"a".repeat(43))],
            &[]
        )
        .await
        .status,
        403
    );
    // right pair, wrong origin (a page on another site)
    let mut b = Browser::new(&site);
    let csrf = b.csrf_from("/login").await;
    assert_eq!(
        b.post_form(
            "/login",
            &[good[0], good[1], ("csrf", &csrf)],
            &[("origin", "https://evil.example")]
        )
        .await
        .status,
        403
    );
    assert_eq!(
        b.post_form(
            "/login",
            &[good[0], good[1], ("csrf", &csrf)],
            &[("referer", "https://evil.example/page")]
        )
        .await
        .status,
        403
    );
    // right pair, own origin: fine
    assert_eq!(
        b.post_form(
            "/login",
            &[good[0], good[1], ("csrf", &csrf)],
            &[("origin", "https://iam.test.example")]
        )
        .await
        .status,
        303
    );
    // the other forms are guarded the same way
    for path in [
        "/register",
        "/forgot-password",
        "/reset-password",
        "/verify-email",
        "/verify-email/resend",
        "/logout",
        "/account/sign-out-everywhere",
        "/connect/logout",
    ] {
        let mut b = Browser::new(&site);
        assert_eq!(
            b.post_form(
                path,
                &[
                    ("csrf", "x"),
                    ("email", "a@example.com"),
                    ("token", "t"),
                    ("password", "p"),
                    ("given_name", "A"),
                    ("family_name", "B")
                ],
                &[]
            )
            .await
            .status,
            403,
            "{path}"
        );
    }
}

#[tokio::test]
async fn a_wrong_password_looks_the_same_whatever_the_reason_and_repeated_attempts_are_slowed() {
    let w = world!();
    let site = w.site();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let mut b = Browser::new(&site);
    let csrf = b.csrf_from("/login").await;
    let mut bodies = Vec::new();
    for (email, pw) in [
        ("ada@example.com", "wrong wrong wrong wrong"),
        ("nobody@example.com", PASSWORD),
    ] {
        let r = b
            .post_form(
                "/login",
                &[("email", email), ("password", pw), ("csrf", &csrf)],
                &[],
            )
            .await;
        assert_eq!(r.status, 401);
        bodies.push(r.body.replace(&csrf, "CSRF").replace(email, "EMAIL"));
    }
    assert_eq!(
        bodies[0], bodies[1],
        "the same page for a wrong password and an unknown address"
    );
    for _ in 0..12 {
        let _ = b
            .post_form(
                "/login",
                &[
                    ("email", "ada@example.com"),
                    ("password", "wrong wrong wrong wrong"),
                    ("csrf", &csrf),
                ],
                &[],
            )
            .await;
    }
    let r = b
        .post_form(
            "/login",
            &[
                ("email", "ada@example.com"),
                ("password", PASSWORD),
                ("csrf", &csrf),
            ],
            &[],
        )
        .await;
    assert_eq!(r.status, 429);
    assert!(r.header("retry-after").parse::<u64>().unwrap() > 0);
}

#[tokio::test]
async fn pages_and_answers_carry_the_security_headers_and_no_secret_is_cached() {
    let w = world!();
    let site = w.site();
    let mut b = Browser::new(&site);
    let page = b.get("/login").await;
    assert!(
        page.header("content-security-policy")
            .contains("default-src 'none'")
            && page
                .header("content-security-policy")
                .contains("style-src 'self'")
            && page
                .header("content-security-policy")
                .contains("frame-ancestors 'none'")
    );
    assert!(
        !page
            .header("content-security-policy")
            .contains("unsafe-inline")
            && !page.body.contains("<script")
    );
    assert_eq!(page.header("x-content-type-options"), "nosniff");
    // "no-referrer" would make a browser send `Origin: null` with the sign-in form, which the CSRF check refuses.
    assert_eq!(page.header("referrer-policy"), "same-origin");
    assert_eq!(page.header("x-frame-options"), "DENY");
    assert_eq!(page.header("cache-control"), "no-store");
    assert!(
        page.header("strict-transport-security")
            .starts_with("max-age="),
        "https issuer: HSTS"
    );
    let csrf_cookie = page
        .set_cookies()
        .into_iter()
        .find(|c| c.starts_with(HTTPS_CSRF))
        .unwrap();
    assert!(
        csrf_cookie.contains("SameSite=Strict")
            && csrf_cookie.contains("Secure")
            && csrf_cookie.contains("HttpOnly")
    );
    let css = b.get("/assets/iam.css").await;
    assert_eq!(css.header("content-type"), "text/css; charset=utf-8");
    let health = b.get("/health").await;
    assert_eq!(json_of(&health)["status"], "UP");
    let big = "x".repeat(70 * 1024);
    assert_eq!(
        b.post_form("/login", &[("email", &big)], &[]).await.status,
        413,
        "bodies are capped"
    );
}

#[tokio::test]
async fn cors_answers_only_the_origins_of_registered_clients_and_only_on_the_endpoints_a_page_calls()
 {
    let w = world!();
    let site = w.site();
    let mut b = Browser::new(&site);
    let ok = b.options("/oauth2/token", CHESS_ORIGIN).await;
    assert_eq!(ok.status, 204);
    assert_eq!(ok.header("access-control-allow-origin"), CHESS_ORIGIN);
    assert!(
        ok.header("access-control-allow-headers")
            .contains("authorization")
    );
    let evil = b.options("/oauth2/token", "https://evil.example").await;
    assert_eq!(evil.header("access-control-allow-origin"), "");
    let login = b.get_with("/login", &[("origin", CHESS_ORIGIN)]).await;
    assert_eq!(
        login.header("access-control-allow-origin"),
        "",
        "the sign-in page is not for other origins"
    );
    let jwks = b
        .get_with("/oauth2/jwks", &[("origin", "https://anywhere.example")])
        .await;
    assert_eq!(
        jwks.header("access-control-allow-origin"),
        "https://anywhere.example",
        "public keys are public"
    );
    // a disabled client stops being an allowed origin (after the cache, which is per process: use a fresh site)
    w.registry
        .set_client_status("chess-web", false)
        .await
        .unwrap();
    let mut fresh = Browser::new(&w.site());
    assert_eq!(
        fresh
            .options("/oauth2/token", CHESS_ORIGIN)
            .await
            .header("access-control-allow-origin"),
        ""
    );
}

#[tokio::test]
async fn token_endpoint_errors_are_standard_json_and_never_cached() {
    let w = world!();
    let site = w.site();
    let mut b = Browser::new(&site);
    let r = b
        .post_form(
            "/oauth2/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &"a".repeat(43)),
                ("redirect_uri", REDIRECT),
                ("client_id", "chess-web"),
                ("code_verifier", &"b".repeat(43)),
            ],
            &[],
        )
        .await;
    assert_eq!(r.status, 400);
    assert_eq!(json_of(&r)["error"], "invalid_grant");
    assert_eq!(r.header("cache-control"), "no-store");
    let r = b
        .post_form(
            "/oauth2/token",
            &[("grant_type", "password"), ("client_id", "chess-web")],
            &[],
        )
        .await;
    assert_eq!(json_of(&r)["error"], "unsupported_grant_type");
    let r = b
        .post_form(
            "/oauth2/token",
            &[
                ("grant_type", "client_credentials"),
                ("client_id", "chess-api"),
            ],
            &[],
        )
        .await;
    assert_eq!(r.status, 401);
    assert_eq!(json_of(&r)["error"], "invalid_client");
    assert!(r.header("www-authenticate").starts_with("Basic"));
    let ok = b
        .post_form(
            "/oauth2/token",
            &[("grant_type", "client_credentials")],
            &[("authorization", &basic("chess-api", &w.api_secret))],
        )
        .await;
    assert_eq!(ok.status, 200, "{}", ok.body);
    assert!(json_of(&ok)["refresh_token"].is_null());
}

#[tokio::test]
async fn the_adapter_api_answers_only_about_the_callers_own_application_and_needs_its_scopes() {
    let w = world!();
    let site = w.site();
    let (_, subject) = w.add_player("ada@example.com", "Ada Lovelace").await;
    w.authz
        .create_role("chess", "CHESS_PLAYER", "Player")
        .await
        .unwrap();
    w.authz
        .create_permission("chess", "chess.game.play")
        .await
        .unwrap();
    w.authz
        .map_permission("chess", "CHESS_PLAYER", "chess.game.play")
        .await
        .unwrap();
    w.authz
        .assign_role(None, &subject, "chess", "CHESS_PLAYER", 1)
        .await
        .unwrap();
    // a second application whose back end holds the resource-server scopes too
    w.registry
        .register_application("inventory", "Inventory", "inventory", true)
        .await
        .unwrap();
    w.registry
        .add_scope("inventory", "inventory.read", "")
        .await
        .unwrap();
    w.registry
        .register_client(&iam_server::oauth::registry::NewClient {
            app_key: "inventory".into(),
            client_id: "inventory-api".into(),
            name: "inv".into(),
            public: false,
            redirect_uris: vec![],
            post_logout_uris: vec![],
            scopes: vec![
                "inventory.read".into(),
                "iam.token.introspect".into(),
                "iam.authz.read".into(),
            ],
            access_ttl_seconds: 300,
            refresh_ttl_seconds: 3600,
            allow_client_credentials: false,
        })
        .await
        .unwrap();
    let inv_secret = w
        .registry
        .create_client_secret("inventory-api", "t")
        .await
        .unwrap();
    let (_, _, t) = w.full_login("ada@example.com").await;
    let mut b = Browser::new(&site);
    let chess = basic("chess-api", &w.api_secret);
    let inv = basic("inventory-api", &inv_secret);

    // context and bulk check, for chess, by chess
    let r = b
        .post_json(
            "/api/iam/v1/authorization/context",
            json!({"subject": subject, "application": "chess"}),
            &[("authorization", &chess)],
        )
        .await;
    let c = json_of(&r);
    assert_eq!(
        (
            c["roles"].clone(),
            c["permissions"].clone(),
            c["app_access"].clone(),
            c["cache_ttl_seconds"].clone()
        ),
        (
            json!(["CHESS_PLAYER"]),
            json!(["chess.game.play"]),
            json!(true),
            json!(30)
        )
    );
    let r = b.post_json("/api/iam/v1/authorization/check", json!({"subject": subject, "application": "chess", "checks": [{"permission": "chess.game.play"}, {"permission": "chess.game.delete"}]}), &[("authorization", &chess)]).await;
    assert_eq!(
        json_of(&r)["results"],
        json!([{"permission": "chess.game.play", "authorized": true}, {"permission": "chess.game.delete", "authorized": false}])
    );

    // the inventory back end may not ask about chess: a 403, not an empty answer
    for (path, body) in [
        (
            "/api/iam/v1/authorization/context",
            json!({"subject": subject, "application": "chess"}),
        ),
        (
            "/api/iam/v1/authorization/check",
            json!({"subject": subject, "application": "chess", "checks": [{"permission": "chess.game.play"}]}),
        ),
    ] {
        assert_eq!(
            b.post_json(path, body, &[("authorization", &inv)])
                .await
                .status,
            403,
            "{path}"
        );
    }
    // ...nor introspect a chess token for chess; asked about its own audience it simply says inactive
    assert_eq!(
        b.post_json(
            "/api/iam/v1/token/introspect",
            json!({"token": t.access_token, "expected_audience": "chess"}),
            &[("authorization", &inv)]
        )
        .await
        .status,
        403
    );
    let r = b
        .post_json(
            "/api/iam/v1/token/introspect",
            json!({"token": t.access_token}),
            &[("authorization", &inv)],
        )
        .await;
    assert_eq!(
        json_of(&r),
        json!({"active": false}),
        "a chess token is nothing to inventory"
    );

    // credentials: none / wrong / a public client / a client without the scope
    assert_eq!(
        b.post_json(
            "/api/iam/v1/authorization/context",
            json!({"subject": subject, "application": "chess"}),
            &[]
        )
        .await
        .status,
        401
    );
    let bad = b
        .post_json(
            "/api/iam/v1/authorization/context",
            json!({"subject": subject, "application": "chess"}),
            &[("authorization", &basic("chess-api", "wrong"))],
        )
        .await;
    assert_eq!(bad.status, 401);
    assert!(bad.header("www-authenticate").starts_with("Basic"));
    assert_eq!(
        b.post_json(
            "/api/iam/v1/authorization/context",
            json!({"subject": subject, "application": "chess"}),
            &[("authorization", &basic("chess-web", ""))]
        )
        .await
        .status,
        401
    );
    assert_eq!(
        b.post_json(
            "/api/iam/v1/token/introspect",
            json!({"token": "x"}),
            &[("authorization", &basic("chess-web", "x"))]
        )
        .await
        .status,
        401,
        "a browser client can never use the back-end API"
    );
    let no_scope_secret = {
        w.registry
            .register_client(&iam_server::oauth::registry::NewClient {
                app_key: "chess".into(),
                client_id: "chess-noscope".into(),
                name: "n".into(),
                public: false,
                redirect_uris: vec![],
                post_logout_uris: vec![],
                scopes: vec!["chess".into()],
                access_ttl_seconds: 300,
                refresh_ttl_seconds: 300,
                allow_client_credentials: true,
            })
            .await
            .unwrap();
        w.registry
            .create_client_secret("chess-noscope", "t")
            .await
            .unwrap()
    };
    assert_eq!(
        b.post_json(
            "/api/iam/v1/authorization/context",
            json!({"subject": subject, "application": "chess"}),
            &[("authorization", &basic("chess-noscope", &no_scope_secret))]
        )
        .await
        .status,
        403
    );
    let too_many: Vec<Value> = (0..101)
        .map(|_| json!({"permission": "chess.game.play"}))
        .collect();
    assert_eq!(
        b.post_json(
            "/api/iam/v1/authorization/check",
            json!({"subject": subject, "application": "chess", "checks": too_many}),
            &[("authorization", &chess)]
        )
        .await
        .status,
        400
    );
}

#[tokio::test]
async fn the_standard_introspection_endpoint_is_for_back_ends_only_and_scoped_to_their_application()
{
    let w = world!();
    let site = w.site();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (_, _, t) = w.full_login("ada@example.com").await;
    let mut b = Browser::new(&site);
    let auth = basic("chess-api", &w.api_secret);
    let r = b
        .post_form(
            "/oauth2/introspect",
            &[("token", &t.access_token)],
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(json_of(&r)["active"], true);
    assert_eq!(
        b.post_form("/oauth2/introspect", &[("token", &t.access_token)], &[])
            .await
            .status,
        401
    );
    let r = b
        .post_form(
            "/oauth2/introspect",
            &[("token", "garbage")],
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(json_of(&r), json!({"active": false}));
}

#[tokio::test]
async fn discovery_and_keys_are_published_with_cache_hints() {
    let w = world!();
    let site = w.site();
    let mut b = Browser::new(&site);
    for path in [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
    ] {
        let r = b.get(path).await;
        assert_eq!(
            json_of(&r)["jwks_uri"],
            "https://iam.test.example/oauth2/jwks",
            "{path}"
        );
    }
    let r = b.get("/oauth2/jwks").await;
    assert_eq!(r.header("content-type"), "application/json");
    assert!(r.header("cache-control").contains("max-age=300"));
    let keys = json_of(&r)["keys"].clone();
    assert_eq!(keys.as_array().unwrap().len(), 1);
    assert!(keys[0].get("d").is_none());
}

#[tokio::test]
async fn registration_verification_and_password_reset_work_through_the_pages_and_leak_nothing() {
    let w = world!();
    let site = w.site();
    let mut b = Browser::new(&site);
    let email = "newcomer@example.com";

    // register: the same page whether or not the address exists
    let csrf = b.csrf_from("/register").await;
    let first = register(&mut b, &csrf, email).await;
    assert_eq!(first.status, 200);
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let existing = register(&mut b, &csrf, "ada@example.com").await;
    let challenge = hidden_value(&first.body, "challenge").unwrap();
    assert_eq!(
        first.body.replace(&challenge, ""),
        existing
            .body
            .replace(&hidden_value(&existing.body, "challenge").unwrap(), ""),
        "a new and an existing address get the identical page"
    );
    site.accounts.outbox().dispatch_due().await.unwrap();
    let mail = site.mailer.to(email).pop().expect("a verification mail");
    assert_eq!(
        site.mailer.to("ada@example.com").pop().unwrap().subject,
        "You already have an account"
    );
    let code = mail.text.split("code is: ").nth(1).unwrap()[..6].to_string();
    let other_code = format!("{:06}", (code.parse::<u32>().unwrap() + 1) % 1_000_000);
    let submit = |code: String, csrf: String| {
        [
            ("challenge", challenge.clone()),
            ("code", code),
            ("csrf", csrf),
            ("return", "/account".to_string()),
        ]
    };
    let form = submit(other_code, csrf.clone());
    let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let bad = b.post_form("/verify-email", &form, &[]).await;
    assert_eq!(bad.status, 400);

    // signing in with the right password while unconfirmed leads to a code page, not into the account
    let mut elsewhere = Browser::new(&site);
    let their_csrf = elsewhere.csrf_from("/login").await;
    let r = elsewhere
        .post_form(
            "/login",
            &[
                ("email", email),
                ("password", PASSWORD),
                ("csrf", &their_csrf),
            ],
            &[],
        )
        .await;
    assert_eq!(r.status, 200);
    assert!(!elsewhere.jar.contains_key(HTTPS_SESSION));
    site.accounts.outbox().dispatch_due().await.unwrap();
    let newer = site.mailer.to(email).pop().unwrap();
    let challenge = hidden_value(&r.body, "challenge").unwrap();
    let code = newer.text.split("code is: ").nth(1).unwrap()[..6].to_string();

    // the right code confirms the address AND signs this browser in
    let good = elsewhere
        .post_form(
            "/verify-email",
            &[
                ("challenge", &challenge),
                ("code", &code),
                ("csrf", &their_csrf),
                ("return", "/account"),
            ],
            &[],
        )
        .await;
    assert_eq!(good.status, 303, "{}", good.body);
    assert_eq!(good.location(), "/account");
    assert!(elsewhere.jar.contains_key(HTTPS_SESSION));

    // forgot password: identical for known and unknown, and the link resets it and ends every sign-in
    let mut other = Browser::new(&site);
    let csrf = other.csrf_from("/forgot-password").await;
    let known = other
        .post_form(
            "/forgot-password",
            &[("email", email), ("csrf", &csrf)],
            &[],
        )
        .await;
    let unknown = other
        .post_form(
            "/forgot-password",
            &[("email", "ghost@example.com"), ("csrf", &csrf)],
            &[],
        )
        .await;
    assert_eq!((known.status, &known.body), (unknown.status, &unknown.body));
    site.accounts.outbox().dispatch_due().await.unwrap();
    assert!(site.mailer.to("ghost@example.com").is_empty());
    let reset_mail = site
        .mailer
        .to(email)
        .into_iter()
        .rev()
        .find(|m| m.subject == "Reset your password")
        .unwrap();
    let token = reset_mail
        .text
        .split("token=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    // time passes between the sign-in and the reset, as it does in life
    w.clock.advance(chrono::Duration::seconds(2));
    let csrf = other
        .csrf_from(&format!("/reset-password?token={token}"))
        .await;
    let weak = other
        .post_form(
            "/reset-password",
            &[("token", &token), ("password", "short"), ("csrf", &csrf)],
            &[],
        )
        .await;
    assert_eq!(weak.status, 400, "a weak password does not use up the link");
    let done = other
        .post_form(
            "/reset-password",
            &[
                ("token", &token),
                ("password", "a brand new long passphrase 1"),
                ("csrf", &csrf),
            ],
            &[],
        )
        .await;
    assert_eq!(done.status, 200);
    let again = other
        .post_form(
            "/reset-password",
            &[
                ("token", &token),
                ("password", "yet another long passphrase 2"),
                ("csrf", &csrf),
            ],
            &[],
        )
        .await;
    assert_eq!(again.status, 400, "a link works once");
    // the signed-in session of before the reset no longer works
    let r = b.get("/account").await;
    assert!(
        r.location().starts_with("/login"),
        "the reset ended every earlier session"
    );
}

#[tokio::test]
async fn mailed_links_ignore_the_host_header() {
    let w = world!();
    let site = w.site();
    let mut b = Browser::new(&site);
    let csrf = b.csrf_from("/register").await;
    let r = b
        .post_form(
            "/register",
            &[
                ("given_name", "Nia"),
                ("family_name", "Newcomer"),
                ("email", "host@example.com"),
                ("password", PASSWORD),
                ("csrf", &csrf),
            ],
            &[
                ("host", "evil.example"),
                ("x-forwarded-host", "evil.example"),
            ],
        )
        .await;
    assert_eq!(r.status, 200);
    site.accounts.outbox().dispatch_due().await.unwrap();
    let mail = site.mailer.to("host@example.com").pop().unwrap();
    assert!(!mail.text.contains("evil.example"));
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let csrf = b.csrf_from("/forgot-password").await;
    b.post_form(
        "/forgot-password",
        &[("email", "ada@example.com"), ("csrf", &csrf)],
        &[("host", "evil.example")],
    )
    .await;
    site.accounts.outbox().dispatch_due().await.unwrap();
    let link = site.mailer.to("ada@example.com").pop().unwrap();
    assert!(link.text.contains("https://iam.test.example/") && !link.text.contains("evil.example"));
}

#[tokio::test]
async fn the_account_page_lists_sessions_and_signing_out_everywhere_ends_all_tokens() {
    let w = world!();
    let site = w.site();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let mut b = signed_in(&site, "ada@example.com").await;
    let (_, _, t) = w.full_login("ada@example.com").await; // a second sign-in, e.g. on a phone
    let page = b.get("/account").await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains("Ada Lovelace") && page.body.contains("this browser"));
    let csrf = hidden_value(&page.body, "csrf").unwrap();
    assert!(w.oauth.introspect(&t.access_token, None).await.active);
    let r = b
        .post_form("/account/sign-out-everywhere", &[("csrf", &csrf)], &[])
        .await;
    assert_eq!(r.status, 200);
    assert!(!w.oauth.introspect(&t.access_token, None).await.active);
    assert!(b.get("/account").await.location().starts_with("/login"));
    // and one can sign in again afterwards
    let again = signed_in(&site, "ada@example.com").await;
    assert!(again.jar.contains_key(HTTPS_SESSION));
}

#[tokio::test]
async fn changing_the_password_ends_the_other_sessions_but_not_this_one() {
    let w = world!();
    let site = w.site();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let mut here = signed_in(&site, "ada@example.com").await;
    let mut there = signed_in(&site, "ada@example.com").await;
    let csrf = here.csrf_from("/account/password").await;
    let r = here
        .post_form(
            "/account/password",
            &[
                ("current", "wrong wrong wrong wrong"),
                ("new", "a brand new long passphrase 1"),
                ("csrf", &csrf),
            ],
            &[],
        )
        .await;
    assert_eq!(r.status, 401);
    let r = here
        .post_form(
            "/account/password",
            &[
                ("current", PASSWORD),
                ("new", "a brand new long passphrase 1"),
                ("csrf", &csrf),
            ],
            &[],
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(here.get("/account").await.status, 200, "this session stays");
    assert!(
        there.get("/account").await.location().starts_with("/login"),
        "the other one ended"
    );
}

#[tokio::test]
async fn suspending_an_account_ends_its_sessions_and_tokens_at_once() {
    let w = world!();
    let site = w.site();
    let (_, subject) = w.add_player("ada@example.com", "Ada Lovelace").await;
    let _listener = iam_server::http::spawn_event_listener(&site.accounts, w.sessions.clone());
    tokio::task::yield_now().await;
    let (cookie, _session, t) = w.full_login("ada@example.com").await;
    site.accounts
        .suspend(None, &subject, "testing", &Default::default())
        .await
        .unwrap();
    // the safeguard does not depend on the listener: every check looks at the person's state
    assert!(w.sessions.find(&cookie).await.unwrap().is_none());
    assert!(!w.oauth.introspect(&t.access_token, None).await.active);
    for _ in 0..40 {
        let live: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM iam_sessions WHERE status = 'ACTIVE'")
                .fetch_one(&w.db.pool)
                .await
                .unwrap();
        if live == 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the listener did not clean the sessions up");
}
