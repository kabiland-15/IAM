//! The OAuth/OIDC protocol, end to end through the services: sign in, authorize, exchange, refresh, revoke, introspect, log out.

mod common;

use common::*;
use iam_server::oauth::server::{AuthorizeOutcome, ClientAuth, OAuthError, TokenRequest};
use serde_json::{Value, json};

fn err(r: Result<impl std::fmt::Debug, OAuthError>) -> OAuthError {
    r.expect_err("expected the request to be refused")
}

#[tokio::test]
async fn a_full_sign_in_gives_tokens_made_for_chess_and_nothing_more() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (_cookie, session, t) = w.full_login("ada@example.com").await;

    assert_eq!(t.token_type, "Bearer");
    assert_eq!(t.expires_in, 300);
    assert_eq!(t.scope, "chess openid profile");
    let header = header_of(&t.access_token);
    assert_eq!(
        (header["alg"].as_str(), header["typ"].as_str()),
        (Some("ES256"), Some("at+jwt"))
    );
    assert!(header["kid"].as_str().is_some());

    let c = claims_of(&t.access_token);
    assert_eq!(c["iss"], "https://iam.test.example");
    assert_eq!(c["sub"], session.subject.as_str());
    assert_eq!(
        c["aud"], "chess",
        "audience is the application, as one string"
    );
    assert_eq!(c["client_id"], "chess-web");
    assert_eq!(c["sid"], session.sid.as_str());
    assert_eq!(c["tenant_id"], "1");
    assert_eq!(
        c["name"], "Ada Lovelace",
        "name is present because the profile scope was granted"
    );
    for forbidden in ["email", "roles", "permissions", "password"] {
        assert!(
            c.get(forbidden).is_none(),
            "the access token must not carry {forbidden}"
        );
    }
    assert!(c["exp"].as_i64().unwrap() - c["iat"].as_i64().unwrap() == 300);

    let id = claims_of(t.id_token.as_ref().unwrap());
    assert_eq!(id["aud"], "chess-web");
    assert_eq!(id["nonce"], "n0nce");
    assert_eq!(id["sid"], session.sid.as_str());
    assert_eq!(id["amr"], json!(["pwd"]));
    assert!(
        id.get("email").is_none(),
        "no e-mail without the email scope"
    );
    assert!(t.refresh_token.as_ref().is_some_and(|r| r.len() == 43));
}

#[tokio::test]
async fn pkce_is_mandatory_and_only_s256_is_accepted() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (_, session) = w.sign_in("ada@example.com", PASSWORD).await.unwrap();
    let (_, challenge) = pkce();
    type Edit = Box<dyn Fn(&mut iam_server::oauth::server::AuthorizeRequest)>;
    let cases: Vec<(&str, Edit)> = vec![
        ("no challenge", Box::new(|r| r.code_challenge = None)),
        (
            "plain method",
            Box::new(|r| r.code_challenge_method = Some("plain".into())),
        ),
        ("no method", Box::new(|r| r.code_challenge_method = None)),
        (
            "short challenge",
            Box::new(|r| r.code_challenge = Some("abc".into())),
        ),
    ];
    for (label, edit) in cases {
        let mut req = w.authorize_request(&challenge);
        edit(&mut req);
        match w.oauth.authorize(&req, Some(&session), None).await {
            AuthorizeOutcome::Redirect(url) => {
                assert_eq!(
                    query_param(&url, "error").as_deref(),
                    Some("invalid_request"),
                    "{label}"
                );
                assert_eq!(
                    query_param(&url, "state").as_deref(),
                    Some("st4te"),
                    "{label}: state is echoed"
                );
                assert!(query_param(&url, "code").is_none(), "{label}");
            }
            other => panic!("{label}: {other:?}"),
        }
    }
}

#[tokio::test]
async fn a_wrong_verifier_fails_and_burns_the_code() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (_, session) = w.sign_in("ada@example.com", PASSWORD).await.unwrap();
    let (verifier, challenge) = pkce();
    let code = w.get_code(&session, &challenge).await;
    let (other_verifier, _) = pkce();
    assert_eq!(
        err(w.exchange(&code, &other_verifier).await).error,
        "invalid_grant"
    );
    assert_eq!(
        err(w.exchange(&code, &verifier).await).error,
        "invalid_grant",
        "an attacker with the code gets one try, then the code is dead"
    );
}

#[tokio::test]
async fn redirect_uris_are_matched_exactly_and_an_unregistered_one_is_never_redirected_to() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (_, session) = w.sign_in("ada@example.com", PASSWORD).await.unwrap();
    let (_, challenge) = pkce();
    for uri in [
        "http://localhost:8080",
        "http://localhost:8080/x",
        "http://localhost:8080/?a=1",
        "HTTP://localhost:8080/",
        "http://localhost:8081/",
        "https://evil.example/",
        "http://localhost:8080/@evil.example",
        "",
    ] {
        let mut req = w.authorize_request(&challenge);
        req.redirect_uri = Some(uri.into());
        assert!(
            matches!(
                w.oauth.authorize(&req, Some(&session), None).await,
                AuthorizeOutcome::Error { .. }
            ),
            "{uri:?} must show an error page, not redirect"
        );
    }
    let mut req = w.authorize_request(&challenge);
    req.redirect_uri = None;
    assert!(matches!(
        w.oauth.authorize(&req, Some(&session), None).await,
        AuthorizeOutcome::Error { .. }
    ));
    for client in [None, Some("nobody"), Some("")] {
        let mut req = w.authorize_request(&challenge);
        req.client_id = client.map(String::from);
        assert!(
            matches!(
                w.oauth.authorize(&req, Some(&session), None).await,
                AuthorizeOutcome::Error { .. }
            ),
            "{client:?}"
        );
    }
}

#[tokio::test]
async fn state_scope_and_response_type_are_checked() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (_, session) = w.sign_in("ada@example.com", PASSWORD).await.unwrap();
    let (_, challenge) = pkce();
    let cases: Vec<(
        &str,
        Box<dyn Fn(&mut iam_server::oauth::server::AuthorizeRequest)>,
        &str,
    )> = vec![
        ("no state", Box::new(|r| r.state = None), "invalid_request"),
        (
            "implicit flow",
            Box::new(|r| r.response_type = Some("token".into())),
            "unsupported_response_type",
        ),
        (
            "hybrid",
            Box::new(|r| r.response_type = Some("code id_token".into())),
            "unsupported_response_type",
        ),
        (
            "a scope the client does not have",
            Box::new(|r| r.scope = Some("openid iam.admin".into())),
            "invalid_scope",
        ),
        (
            "an invented scope",
            Box::new(|r| r.scope = Some("openid chess.admin".into())),
            "invalid_scope",
        ),
        ("no scope", Box::new(|r| r.scope = None), "invalid_scope"),
        (
            "prompt none + login",
            Box::new(|r| r.prompt = Some("none login".into())),
            "invalid_request",
        ),
    ];
    for (label, edit, expected) in cases {
        let mut req = w.authorize_request(&challenge);
        edit(&mut req);
        match w.oauth.authorize(&req, Some(&session), None).await {
            AuthorizeOutcome::Redirect(url) => assert_eq!(
                query_param(&url, "error").as_deref(),
                Some(expected),
                "{label}"
            ),
            other => panic!("{label}: {other:?}"),
        }
    }
}

#[tokio::test]
async fn sso_a_live_session_skips_the_sign_in_for_a_second_application() {
    let w = world!();
    let (_, subject) = w.add_player("ada@example.com", "Ada Lovelace").await;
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
            client_id: "inventory-web".into(),
            name: "Inventory".into(),
            public: true,
            redirect_uris: vec!["http://localhost:8090/".into()],
            post_logout_uris: vec![],
            scopes: vec!["openid".into(), "profile".into(), "inventory.read".into()],
            access_ttl_seconds: 300,
            refresh_ttl_seconds: 3600,
            allow_client_credentials: false,
        })
        .await
        .unwrap();
    w.authz
        .grant_access(None, &subject, "inventory", 1)
        .await
        .unwrap();

    let (_, session) = w.sign_in("ada@example.com", PASSWORD).await.unwrap();
    let (v1, c1) = pkce();
    let chess_tokens = w
        .exchange(&w.get_code(&session, &c1).await, &v1)
        .await
        .unwrap();

    let (v2, c2) = pkce();
    let mut req = w.authorize_request(&c2);
    req.client_id = Some("inventory-web".into());
    req.redirect_uri = Some("http://localhost:8090/".into());
    req.scope = Some("openid inventory.read".into());
    let code = match w.oauth.authorize(&req, Some(&session), None).await {
        AuthorizeOutcome::Redirect(url) => {
            query_param(&url, "code").expect("no sign-in page: the session is reused")
        }
        other => panic!("{other:?}"),
    };
    let inv = w
        .oauth
        .token(
            &iam_server::oauth::server::TokenRequest {
                grant_type: Some("authorization_code".into()),
                code: Some(code),
                redirect_uri: Some("http://localhost:8090/".into()),
                client_id: Some("inventory-web".into()),
                code_verifier: Some(v2),
                ..Default::default()
            },
            &ClientAuth {
                client_id: Some("inventory-web".into()),
                secret: None,
            },
            None,
        )
        .await
        .unwrap();

    let (a, b) = (
        claims_of(&chess_tokens.access_token),
        claims_of(&inv.access_token),
    );
    assert_eq!(
        (a["aud"].as_str(), b["aud"].as_str()),
        (Some("chess"), Some("inventory")),
        "one token per application, each for its own audience"
    );
    assert_eq!(a["sid"], b["sid"], "both hang off the same IAM session");
    assert_eq!(a["sub"], b["sub"]);
    // a chess token is no good for inventory, in the live check
    assert!(
        !w.oauth
            .introspect(&chess_tokens.access_token, Some("inventory"))
            .await
            .active
    );
    assert!(
        w.oauth
            .introspect(&chess_tokens.access_token, Some("chess"))
            .await
            .active
    );
    assert!(
        w.oauth
            .introspect(&inv.access_token, Some("inventory"))
            .await
            .active
    );
}

#[tokio::test]
async fn without_a_session_the_person_must_sign_in_and_prompt_rules_apply() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (_, challenge) = pkce();
    let req = w.authorize_request(&challenge);
    assert_eq!(
        w.oauth.authorize(&req, None, None).await,
        AuthorizeOutcome::NeedsLogin { force: false }
    );

    let mut none = w.authorize_request(&challenge);
    none.prompt = Some("none".into());
    match w.oauth.authorize(&none, None, None).await {
        AuthorizeOutcome::Redirect(url) => assert_eq!(
            query_param(&url, "error").as_deref(),
            Some("login_required")
        ),
        other => panic!("{other:?}"),
    }
    let (_, session) = w.sign_in("ada@example.com", PASSWORD).await.unwrap();
    let mut login = w.authorize_request(&challenge);
    login.prompt = Some("login".into());
    assert_eq!(
        w.oauth.authorize(&login, Some(&session), None).await,
        AuthorizeOutcome::NeedsLogin { force: true }
    );
    // max_age: a sign-in older than that must be repeated
    w.clock.advance(chrono::Duration::minutes(10));
    let mut aged = w.authorize_request(&challenge);
    aged.max_age = Some("60".into());
    assert_eq!(
        w.oauth.authorize(&aged, Some(&session), None).await,
        AuthorizeOutcome::NeedsLogin { force: false }
    );
    aged.max_age = Some("3600".into());
    assert!(
        matches!(w.oauth.authorize(&aged, Some(&session), None).await, AuthorizeOutcome::Redirect(u) if query_param(&u, "code").is_some())
    );
}

#[tokio::test]
async fn a_person_without_access_to_the_application_gets_no_code() {
    let w = world!();
    let (_, subject) = w.add_user("bob@example.com", PASSWORD, "Bob Builder").await; // no access to chess
    let (_, session) = w.sign_in("bob@example.com", PASSWORD).await.unwrap();
    let (_, challenge) = pkce();
    match w
        .oauth
        .authorize(&w.authorize_request(&challenge), Some(&session), None)
        .await
    {
        AuthorizeOutcome::Redirect(url) => {
            assert_eq!(query_param(&url, "error").as_deref(), Some("access_denied"));
            assert!(query_param(&url, "code").is_none());
        }
        other => panic!("{other:?}"),
    }
    w.authz
        .grant_access(None, &subject, "chess", 1)
        .await
        .unwrap();
    assert!(
        matches!(w.oauth.authorize(&w.authorize_request(&challenge), Some(&session), None).await, AuthorizeOutcome::Redirect(u) if query_param(&u, "code").is_some())
    );
}

#[tokio::test]
async fn a_code_works_once_expires_in_a_minute_and_belongs_to_one_client_and_redirect_uri() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (_, session) = w.sign_in("ada@example.com", PASSWORD).await.unwrap();

    // expiry
    let (v, c) = pkce();
    let code = w.get_code(&session, &c).await;
    w.clock.advance(chrono::Duration::seconds(61));
    assert_eq!(err(w.exchange(&code, &v).await).error, "invalid_grant");

    // wrong redirect_uri at the token endpoint
    let (v, c) = pkce();
    let code = w.get_code(&session, &c).await;
    let mut req = w.code_request(&code, &v);
    req.redirect_uri = Some("http://localhost:8080/other".into());
    assert_eq!(
        err(w
            .oauth
            .token(
                &req,
                &ClientAuth {
                    client_id: Some("chess-web".into()),
                    secret: None
                },
                None
            )
            .await)
        .error,
        "invalid_grant"
    );

    // replay: the second use fails AND everything issued from the first is revoked
    let (v, c) = pkce();
    let code = w.get_code(&session, &c).await;
    let first = w.exchange(&code, &v).await.unwrap();
    assert!(w.oauth.introspect(&first.access_token, None).await.active);
    assert_eq!(err(w.exchange(&code, &v).await).error, "invalid_grant");
    assert!(
        !w.oauth.introspect(&first.access_token, None).await.active,
        "a replayed code revokes what it produced"
    );
    assert_eq!(
        err(w.refresh(first.refresh_token.as_ref().unwrap()).await).error,
        "invalid_grant"
    );
}

#[tokio::test]
async fn refresh_tokens_rotate_and_using_an_old_one_revokes_the_whole_family() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (_, _, t0) = w.full_login("ada@example.com").await;
    let rt0 = t0.refresh_token.clone().unwrap();

    let t1 = w.refresh(&rt0).await.unwrap();
    let rt1 = t1.refresh_token.clone().unwrap();
    assert_ne!(rt0, rt1, "every refresh hands out a new refresh token");
    assert_ne!(
        claims_of(&t0.access_token)["jti"],
        claims_of(&t1.access_token)["jti"]
    );
    assert!(
        w.oauth
            .introspect(&t1.access_token, Some("chess"))
            .await
            .active
    );

    // the thief (or a bug) presents the OLD token again
    assert_eq!(err(w.refresh(&rt0).await).error, "invalid_grant");
    // ...and now even the legitimate newest token is dead, and so are the access tokens
    assert_eq!(err(w.refresh(&rt1).await).error, "invalid_grant");
    assert!(!w.oauth.introspect(&t1.access_token, None).await.active);
    assert!(!w.oauth.introspect(&t0.access_token, None).await.active);
    let events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iam_authentication_events WHERE event_type = 'REFRESH_REUSE_DETECTED'").fetch_one(&w.db.pool).await.unwrap();
    assert_eq!(events, 1);
}

#[tokio::test]
async fn only_one_of_many_simultaneous_refreshes_wins() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (_, _, t) = w.full_login("ada@example.com").await;
    let rt = t.refresh_token.unwrap();
    let w = std::sync::Arc::new(w);
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let (w, rt) = (w.clone(), rt.clone());
        tasks.push(tokio::spawn(async move { w.refresh(&rt).await.is_ok() }));
    }
    let mut wins = 0;
    for t in tasks {
        wins += t.await.unwrap() as usize;
    }
    assert_eq!(
        wins, 1,
        "exactly one presentation of a refresh token can succeed"
    );
}

#[tokio::test]
async fn refresh_scope_can_only_narrow_and_the_family_ends_with_the_sign_in_session() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (_, _, t) = w.full_login("ada@example.com").await;
    let rt = t.refresh_token.unwrap();

    let mut widen = TokenRequest {
        grant_type: Some("refresh_token".into()),
        refresh_token: Some(rt.clone()),
        client_id: Some("chess-web".into()),
        scope: Some("openid profile chess email".into()),
        ..Default::default()
    };
    assert_eq!(
        err(w
            .oauth
            .token(
                &widen,
                &ClientAuth {
                    client_id: Some("chess-web".into()),
                    secret: None
                },
                None
            )
            .await)
        .error,
        "invalid_scope"
    );
    widen.scope = Some("chess".into());
    let narrowed = w
        .oauth
        .token(
            &widen,
            &ClientAuth {
                client_id: Some("chess-web".into()),
                secret: None,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(narrowed.scope, "chess");
    assert!(narrowed.id_token.is_none(), "no openid scope, no ID token");
    assert!(
        claims_of(&narrowed.access_token).get("name").is_none(),
        "no profile scope, no name"
    );

    // Refreshing counts as using the session, so it is not idled out (8 h idle limit, refreshed daily)...
    let mut current = narrowed.refresh_token.unwrap();
    for _ in 0..3 {
        w.clock.advance(chrono::Duration::days(2));
        current = w.refresh(&current).await.unwrap().refresh_token.unwrap();
    }
    // ...but the session's absolute limit (7 days) ends the family however busy it was
    w.clock.advance(chrono::Duration::days(2));
    assert_eq!(err(w.refresh(&current).await).error, "invalid_grant");
}

#[tokio::test]
async fn a_clients_own_refresh_lifetime_is_absolute_and_rotation_never_extends_it() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    w.registry
        .register_client(&iam_server::oauth::registry::NewClient {
            app_key: "chess".into(),
            client_id: "chess-short".into(),
            name: "short".into(),
            public: true,
            redirect_uris: vec![REDIRECT.into()],
            post_logout_uris: vec![],
            scopes: vec!["openid".into(), "chess".into()],
            access_ttl_seconds: 300,
            refresh_ttl_seconds: 2 * 24 * 3600,
            allow_client_credentials: false,
        })
        .await
        .unwrap();
    let (_, session) = w.sign_in("ada@example.com", PASSWORD).await.unwrap();
    let (v, c) = pkce();
    let mut req = w.authorize_request(&c);
    req.client_id = Some("chess-short".into());
    req.scope = Some("openid chess".into());
    let code = match w.oauth.authorize(&req, Some(&session), None).await {
        AuthorizeOutcome::Redirect(u) => query_param(&u, "code").unwrap(),
        o => panic!("{o:?}"),
    };
    let auth = ClientAuth {
        client_id: Some("chess-short".into()),
        secret: None,
    };
    let first = w
        .oauth
        .token(
            &TokenRequest {
                grant_type: Some("authorization_code".into()),
                code: Some(code),
                redirect_uri: Some(REDIRECT.into()),
                client_id: Some("chess-short".into()),
                code_verifier: Some(v),
                ..Default::default()
            },
            &auth,
            None,
        )
        .await
        .unwrap();
    let refresh = |t: String| {
        let auth = auth.clone();
        let oauth = w.oauth.clone();
        async move {
            oauth
                .token(
                    &TokenRequest {
                        grant_type: Some("refresh_token".into()),
                        refresh_token: Some(t),
                        client_id: Some("chess-short".into()),
                        ..Default::default()
                    },
                    &auth,
                    None,
                )
                .await
        }
    };
    w.clock.advance(chrono::Duration::days(1));
    let second = refresh(first.refresh_token.unwrap()).await.unwrap();
    w.clock.advance(chrono::Duration::hours(23));
    let third = refresh(second.refresh_token.unwrap()).await.unwrap(); // 47 hours in: still inside the 2 days
    w.clock.advance(chrono::Duration::hours(2)); // 49 hours: past the family's end, though the last token is 2 hours old
    assert_eq!(
        err(refresh(third.refresh_token.unwrap()).await).error,
        "invalid_grant"
    );
}

#[tokio::test]
async fn introspection_sees_what_local_verification_cannot() {
    let w = world!();
    let (_, subject) = w.add_player("ada@example.com", "Ada Lovelace").await;
    let (cookie, session, t) = w.full_login("ada@example.com").await;
    let at = &t.access_token;

    let live = w.oauth.introspect(at, Some("chess")).await;
    assert!(live.active);
    let claims = live.claims.unwrap();
    assert_eq!(claims["aud"], json!(["chess"]));
    assert_eq!(claims["sub"], subject.as_str());
    assert_eq!(claims["token_type"], "Bearer");
    assert_eq!(claims["name"], "Ada Lovelace");

    // wrong audience, an ID token, garbage, a tampered token
    assert!(!w.oauth.introspect(at, Some("inventory")).await.active);
    assert!(
        !w.oauth
            .introspect(t.id_token.as_ref().unwrap(), None)
            .await
            .active,
        "an ID token is not an access token"
    );
    assert!(!w.oauth.introspect("garbage", None).await.active);
    let mut parts: Vec<&str> = at.split('.').collect();
    let forged = serde_json::to_vec(&json!({"iss": "https://iam.test.example", "sub": "admin", "aud": "chess", "exp": 4102444800i64, "iat": 1, "nbf": 1, "jti": "x"})).unwrap();
    use base64::Engine;
    let forged_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(forged);
    parts[1] = &forged_payload;
    assert!(!w.oauth.introspect(&parts.join("."), None).await.active);
    let inactive = serde_json::to_value(w.oauth.introspect("garbage", None).await).unwrap();
    assert_eq!(
        inactive,
        json!({"active": false}),
        "an inactive answer says nothing else"
    );

    // expiry follows the service clock
    w.clock.advance(chrono::Duration::seconds(301));
    assert!(!w.oauth.introspect(at, None).await.active);
    w.clock.advance(-chrono::Duration::seconds(301));

    // a signed-out session
    assert!(w.oauth.introspect(at, None).await.active);
    assert!(
        w.sessions
            .end(&session.sid, "LOGGED_OUT", "USER_LOGOUT", None)
            .await
            .unwrap()
    );
    assert!(
        !w.oauth.introspect(at, None).await.active,
        "signing out ends the tokens at the next live check"
    );
    assert!(w.sessions.find(&cookie).await.unwrap().is_none());
}

#[tokio::test]
async fn suspension_withdrawn_access_and_revoked_tokens_end_a_live_token() {
    let w = world!();
    let (id, subject) = w.add_player("ada@example.com", "Ada Lovelace").await;

    // access withdrawn
    let (_, _, t) = w.full_login("ada@example.com").await;
    assert!(w.oauth.introspect(&t.access_token, None).await.active);
    assert!(
        w.authz
            .revoke_access(None, &subject, "chess", 1, "left the club")
            .await
            .unwrap()
    );
    assert!(!w.oauth.introspect(&t.access_token, None).await.active);
    assert_eq!(
        err(w.refresh(t.refresh_token.as_ref().unwrap()).await).error,
        "invalid_grant"
    );
    w.authz
        .grant_access(None, &subject, "chess", 1)
        .await
        .unwrap();

    // revoked by id
    let (_, _, t2) = w.full_login("ada@example.com").await;
    let revoke = w
        .oauth
        .revoke(
            &t2.access_token,
            &ClientAuth {
                client_id: Some("chess-web".into()),
                secret: None,
            },
        )
        .await;
    assert!(revoke.is_ok());
    assert!(!w.oauth.introspect(&t2.access_token, None).await.active);

    // suspension: status + watermark, as the accounts service does it
    let (_, _, t3) = w.full_login("ada@example.com").await;
    assert!(w.oauth.introspect(&t3.access_token, None).await.active);
    sqlx::query("UPDATE iam_users SET status = 'SUSPENDED', tokens_valid_after = ? WHERE id = ?")
        .bind(w.clock_now())
        .bind(id)
        .execute(&w.db.pool)
        .await
        .unwrap();
    assert!(!w.oauth.introspect(&t3.access_token, None).await.active);
    assert_eq!(
        err(w.refresh(t3.refresh_token.as_ref().unwrap()).await).error,
        "invalid_grant"
    );
    assert!(w.sign_in("ada@example.com", PASSWORD).await.is_err());
}

#[tokio::test]
async fn revocation_of_a_refresh_token_ends_its_family_and_a_client_cannot_revoke_anothers_tokens()
{
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (_, _, t) = w.full_login("ada@example.com").await;
    let rt = t.refresh_token.clone().unwrap();

    // the back-end client is another client: its attempt changes nothing
    let other = ClientAuth {
        client_id: Some("chess-api".into()),
        secret: Some(w.api_secret.clone()),
    };
    w.oauth.revoke(&rt, &other).await.unwrap();
    assert!(
        w.refresh(&rt).await.is_ok(),
        "chess-api cannot revoke chess-web's tokens"
    );
    let t = w.refresh(&rt).await;
    assert_eq!(
        err(t).error,
        "invalid_grant",
        "(and that was a reuse of the rotated token, which revoked the family; start again)"
    );

    let (_, _, t) = w.full_login("ada@example.com").await;
    let own = ClientAuth {
        client_id: Some("chess-web".into()),
        secret: None,
    };
    w.oauth
        .revoke(t.refresh_token.as_ref().unwrap(), &own)
        .await
        .unwrap();
    assert_eq!(
        err(w.refresh(t.refresh_token.as_ref().unwrap()).await).error,
        "invalid_grant"
    );
    assert!(!w.oauth.introspect(&t.access_token, None).await.active);
    // unknown tokens are accepted silently
    w.oauth.revoke("nonsense", &own).await.unwrap();
}

#[tokio::test]
async fn client_authentication_rules() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (_, session) = w.sign_in("ada@example.com", PASSWORD).await.unwrap();
    let (v, c) = pkce();
    let code = w.get_code(&session, &c).await;

    // a public client must not present a secret
    let req = w.code_request(&code, &v);
    assert_eq!(
        err(w
            .oauth
            .token(
                &req,
                &ClientAuth {
                    client_id: Some("chess-web".into()),
                    secret: Some("x".into())
                },
                None
            )
            .await)
        .status,
        401
    );
    // unknown client, mismatching ids
    assert_eq!(
        err(w
            .oauth
            .token(
                &req,
                &ClientAuth {
                    client_id: Some("nobody".into()),
                    secret: None
                },
                None
            )
            .await)
        .error,
        "invalid_client"
    );
    assert_eq!(
        err(w
            .oauth
            .token(
                &req,
                &ClientAuth {
                    client_id: Some("chess-api".into()),
                    secret: Some(w.api_secret.clone())
                },
                None
            )
            .await)
        .error,
        "invalid_client",
        "client_id in the body must agree with the credentials"
    );

    // a confidential client must authenticate, with the right secret
    let cc = TokenRequest {
        grant_type: Some("client_credentials".into()),
        ..Default::default()
    };
    assert_eq!(
        err(w
            .oauth
            .token(
                &cc,
                &ClientAuth {
                    client_id: Some("chess-api".into()),
                    secret: None
                },
                None
            )
            .await)
        .error,
        "invalid_client"
    );
    assert_eq!(
        err(w
            .oauth
            .token(
                &cc,
                &ClientAuth {
                    client_id: Some("chess-api".into()),
                    secret: Some("wrong".into())
                },
                None
            )
            .await)
        .error,
        "invalid_client"
    );
    let ok = w
        .oauth
        .token(
            &cc,
            &ClientAuth {
                client_id: Some("chess-api".into()),
                secret: Some(w.api_secret.clone()),
            },
            None,
        )
        .await
        .unwrap();
    let claims = claims_of(&ok.access_token);
    assert_eq!(
        (claims["sub"].as_str(), claims["aud"].as_str()),
        (Some("chess-api"), Some("chess"))
    );
    assert!(claims.get("sid").is_none() && ok.refresh_token.is_none() && ok.id_token.is_none());
    assert!(
        w.oauth
            .introspect(&ok.access_token, Some("chess"))
            .await
            .active
    );
    // a public client can never use client_credentials
    assert_eq!(
        err(w
            .oauth
            .token(
                &cc,
                &ClientAuth {
                    client_id: Some("chess-web".into()),
                    secret: None
                },
                None
            )
            .await)
        .error,
        "unauthorized_client"
    );
    // forbidden and unknown grants
    for g in ["password", "implicit"] {
        let r = TokenRequest {
            grant_type: Some(g.into()),
            ..Default::default()
        };
        assert_eq!(
            err(w
                .oauth
                .token(
                    &r,
                    &ClientAuth {
                        client_id: Some("chess-web".into()),
                        secret: None
                    },
                    None
                )
                .await)
            .error,
            "unsupported_grant_type",
            "{g}"
        );
    }
    assert_eq!(
        err(w
            .oauth
            .token(
                &TokenRequest::default(),
                &ClientAuth {
                    client_id: Some("chess-web".into()),
                    secret: None
                },
                None
            )
            .await)
        .error,
        "invalid_request"
    );
}

#[tokio::test]
async fn a_disabled_client_or_application_gets_no_new_tokens() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (_, session) = w.sign_in("ada@example.com", PASSWORD).await.unwrap();
    let (_, c) = pkce();
    w.registry
        .set_client_status("chess-web", false)
        .await
        .unwrap();
    assert!(matches!(
        w.oauth
            .authorize(&w.authorize_request(&c), Some(&session), None)
            .await,
        AuthorizeOutcome::Error { .. }
    ));
    w.registry
        .set_client_status("chess-web", true)
        .await
        .unwrap();
    sqlx::query("UPDATE iam_applications SET status = 'DISABLED' WHERE app_key = 'chess'")
        .execute(&w.db.pool)
        .await
        .unwrap();
    assert!(matches!(
        w.oauth
            .authorize(&w.authorize_request(&c), Some(&session), None)
            .await,
        AuthorizeOutcome::Error { .. }
    ));
}

#[tokio::test]
async fn userinfo_gives_only_what_the_scopes_allow() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (_, session) = w.sign_in("ada@example.com", PASSWORD).await.unwrap();
    let (v, c) = pkce();
    let mut req = w.authorize_request(&c);
    req.scope = Some("openid profile email chess".into());
    let code = match w.oauth.authorize(&req, Some(&session), None).await {
        AuthorizeOutcome::Redirect(u) => query_param(&u, "code").unwrap(),
        o => panic!("{o:?}"),
    };
    let t = w.exchange(&code, &v).await.unwrap();
    let info = w.oauth.userinfo(&t.access_token).await.unwrap();
    assert_eq!(
        (
            info["name"].as_str(),
            info["email"].as_str(),
            info["email_verified"].as_bool()
        ),
        (Some("Ada Lovelace"), Some("ada@example.com"), Some(true))
    );
    assert_eq!(
        claims_of(t.id_token.as_ref().unwrap())["email"],
        "ada@example.com"
    );

    let (_, _, narrow) = w.full_login("ada@example.com").await; // openid profile chess: no email
    let info = w.oauth.userinfo(&narrow.access_token).await.unwrap();
    assert!(info.get("email").is_none() && info["name"] == "Ada Lovelace");
    assert_eq!(w.oauth.userinfo("garbage").await.unwrap_err().status, 401);
}

#[tokio::test]
async fn logout_ends_the_session_and_its_tokens_and_only_redirects_to_registered_addresses() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (cookie, session, t) = w.full_login("ada@example.com").await;
    let id_token = t.id_token.clone().unwrap();

    // not a registered destination
    let bad = w
        .oauth
        .end_session(
            Some("chess-web"),
            Some(&id_token),
            Some("https://evil.example/"),
            Some("s"),
            Some(&session),
        )
        .await;
    assert_eq!(bad.unwrap_err().error, "invalid_request");
    assert!(
        w.sessions.find(&cookie).await.unwrap().is_some(),
        "a refused logout request changes nothing"
    );
    // a hint for another client
    assert!(
        w.oauth
            .end_session(
                Some("chess-api"),
                Some(&id_token),
                None,
                None,
                Some(&session)
            )
            .await
            .is_err()
    );
    // a forged hint
    assert!(
        w.oauth
            .end_session(Some("chess-web"), Some("a.b.c"), None, None, Some(&session))
            .await
            .is_err()
    );

    let to = w
        .oauth
        .end_session(
            Some("chess-web"),
            Some(&id_token),
            Some(POST_LOGOUT),
            Some("bye"),
            Some(&session),
        )
        .await
        .unwrap();
    assert_eq!(to.as_deref(), Some("http://localhost:8080/?state=bye"));
    assert!(w.sessions.find(&cookie).await.unwrap().is_none());
    assert!(!w.oauth.introspect(&t.access_token, None).await.active);
    assert_eq!(
        err(w.refresh(t.refresh_token.as_ref().unwrap()).await).error,
        "invalid_grant"
    );
    // idempotent, and an expired hint is fine
    w.clock.advance(chrono::Duration::hours(2));
    assert!(
        w.oauth
            .end_session(None, Some(&id_token), None, None, None)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn discovery_and_jwks_describe_the_service() {
    let w = world!();
    let d: Value = w.oauth.discovery();
    assert_eq!(d["issuer"], "https://iam.test.example");
    assert_eq!(d["jwks_uri"], "https://iam.test.example/oauth2/jwks");
    assert_eq!(d["id_token_signing_alg_values_supported"], json!(["ES256"]));
    assert_eq!(d["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(d["response_types_supported"], json!(["code"]));
    assert!(!d["grant_types_supported"].to_string().contains("password"));
}
