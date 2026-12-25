//! The calls that go to the IAM service while the application runs: introspection, the circuit breaker, and the two
//! authorization calls.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use iam_client::testing::*;
use iam_client::{
    CallError, IamClient, IamClientConfig, IntrospectMode, IntrospectionAuth, PermissionCheck,
    VerifyError,
};
use serde_json::json;

const AUD: &str = "chess";

fn always(iam: &FakeIam) -> IamClientConfig {
    let mut config = iam.config(AUD);
    config.introspect = IntrospectMode::Always;
    config
}

async fn setup() -> (FakeIam, IamClient) {
    let iam = FakeIam::start().await;
    let client = IamClient::new(always(&iam)).unwrap();
    (iam, client)
}

async fn pause(millis: u64) {
    tokio::time::sleep(Duration::from_millis(millis)).await;
}

fn is_unavailable(result: &Result<iam_client::VerifiedToken, VerifyError>) -> bool {
    matches!(result, Err(VerifyError::Unavailable(_)))
}

// ------------------------------------------------------------------------------------------------ introspection

#[tokio::test]
async fn an_active_token_passes_and_the_call_is_made_as_the_contract_says() {
    let (iam, client) = setup().await;
    let token = iam.token_for(AUD, "alice", None);
    client.verify(&token).await.unwrap();

    assert_eq!(iam.introspect_requests(), 1);
    let call = iam.last_introspect().unwrap();
    let expected = format!(
        "Basic {}",
        STANDARD.encode(format!("{API_CLIENT_ID}:{API_CLIENT_SECRET}"))
    );
    assert_eq!(call.authorization.as_deref(), Some(expected.as_str()));
    assert_eq!(call.body, json!({"token": token, "expected_audience": AUD}));
}

#[tokio::test]
async fn a_revoked_token_is_refused_with_a_message_a_person_can_read() {
    let (iam, client) = setup().await;
    let mut claims = iam.claims(AUD);
    claims["jti"] = json!("revoked-one");
    let token = iam.token(&claims);
    iam.revoke("revoked-one");
    assert_eq!(
        client.verify(&token).await.unwrap_err(),
        VerifyError::Invalid("the token was revoked or the session has ended".into())
    );
}

#[tokio::test]
async fn without_introspection_nothing_is_asked() {
    let iam = FakeIam::start().await;
    let client = IamClient::new(iam.config(AUD)).unwrap();
    iam.set_introspect_mode(LiveMode::Status(500));
    client
        .verify(&iam.token_for(AUD, "alice", None))
        .await
        .unwrap();
    assert_eq!(iam.introspect_requests(), 0);
}

#[tokio::test]
async fn checking_every_token_needs_credentials() {
    let iam = FakeIam::start().await;
    let mut config = iam.config(AUD);
    config.introspect = IntrospectMode::Always;
    config.introspection = None;
    assert!(IamClient::new(config).is_err());
}

#[tokio::test]
async fn a_failed_local_check_never_reaches_the_iam_service() {
    let (iam, client) = setup().await;
    let expired = {
        let mut claims = iam.claims(AUD);
        claims["exp"] = json!(now() - 3600);
        iam.token(&claims)
    };
    assert!(client.verify(&expired).await.is_err());
    let wrong_audience = iam.token_for("billing", "alice", None);
    assert!(client.verify(&wrong_audience).await.is_err());
    assert_eq!(
        iam.introspect_requests(),
        0,
        "the token would have been sent for nothing"
    );
}

#[tokio::test]
async fn an_active_answer_is_remembered_briefly_and_then_asked_again() {
    let (iam, client) = setup().await;
    let token = iam.token_for(AUD, "alice", None);
    for _ in 0..5 {
        client.verify(&token).await.unwrap();
    }
    assert_eq!(iam.introspect_requests(), 1);

    // a revocation is seen as soon as the remembered answer runs out (400 ms in these tests, 30 s at most for real)
    iam.revoke(payload_of(&token)["jti"].as_str().unwrap());
    client.verify(&token).await.unwrap();
    pause(450).await;
    assert!(matches!(
        client.verify(&token).await,
        Err(VerifyError::Invalid(_))
    ));
    assert_eq!(iam.introspect_requests(), 2);
}

#[tokio::test]
async fn each_token_is_remembered_on_its_own() {
    let (iam, client) = setup().await;
    let first = iam.token_for(AUD, "alice", None);
    let second = iam.token_for(AUD, "alice", None);
    client.verify(&first).await.unwrap();
    client.verify(&second).await.unwrap();
    client.verify(&first).await.unwrap();
    assert_eq!(iam.introspect_requests(), 2);
}

#[tokio::test]
async fn a_no_is_remembered_for_seconds_at_most_and_a_yes_can_follow() {
    let (iam, client) = setup().await;
    let mut claims = iam.claims(AUD);
    claims["jti"] = json!("flip");
    let token = iam.token(&claims);
    iam.revoke("flip");
    for _ in 0..4 {
        assert!(client.verify(&token).await.is_err());
    }
    assert_eq!(iam.introspect_requests(), 1, "the no is remembered");
    iam.unrevoke("flip");
    pause(450).await;
    client.verify(&token).await.unwrap();
    assert_eq!(iam.introspect_requests(), 2);
}

#[tokio::test]
async fn a_remembered_answer_is_capped_whatever_the_configuration_says() {
    // Asking for an hour gets 30 seconds (checked in the unit tests of the configuration); here: a zero turns it off.
    let iam = FakeIam::start().await;
    let mut config = always(&iam);
    config.live_cache_ttl = Duration::ZERO;
    let client = IamClient::new(config).unwrap();
    let token = iam.token_for(AUD, "alice", None);
    client.verify(&token).await.unwrap();
    client.verify(&token).await.unwrap();
    assert_eq!(iam.introspect_requests(), 2);
}

// ------------------------------------------------------------------------------------------------ introspection fails

#[tokio::test]
async fn when_the_live_check_fails_the_token_is_not_accepted() {
    let (iam, client) = setup().await;
    for mode in [
        LiveMode::Status(500),
        LiveMode::Status(503),
        LiveMode::Status(429),
        LiveMode::Garbage,
    ] {
        iam.set_introspect_mode(mode);
        let result = client.verify(&iam.token_for(AUD, "alice", None)).await;
        assert!(is_unavailable(&result), "{mode:?}: {result:?}");
    }
}

#[tokio::test]
async fn a_live_check_that_hangs_is_cut_off_and_refuses() {
    let iam = FakeIam::start().await;
    let mut config = always(&iam);
    config.request_timeout = Duration::from_millis(300);
    let client = IamClient::new(config).unwrap();
    iam.set_introspect_mode(LiveMode::Hang);
    let started = std::time::Instant::now();
    let result = client.verify(&iam.token_for(AUD, "alice", None)).await;
    assert!(is_unavailable(&result), "{result:?}");
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn an_outage_after_the_keys_were_cached_refuses_instead_of_trusting_local_checks() {
    let (iam, client) = setup().await;
    client
        .verify(&iam.token_for(AUD, "alice", None))
        .await
        .unwrap();
    iam.stop();
    pause(50).await;
    let result = client.verify(&iam.token_for(AUD, "alice", None)).await;
    assert!(is_unavailable(&result), "{result:?}");
}

#[tokio::test]
async fn a_rejection_of_our_own_credentials_refuses_everyone_rather_than_letting_everyone_in() {
    let iam = FakeIam::start().await;
    let mut config = always(&iam);
    config.introspection = Some(IntrospectionAuth::new(API_CLIENT_ID, "the-wrong-secret"));
    let client = IamClient::new(config).unwrap();
    let result = client.verify(&iam.token_for(AUD, "alice", None)).await;
    assert!(is_unavailable(&result), "{result:?}");
}

#[tokio::test]
async fn errors_are_not_remembered() {
    let (iam, client) = setup().await;
    let token = iam.token_for(AUD, "alice", None);
    iam.set_introspect_mode(LiveMode::Status(500));
    assert!(is_unavailable(&client.verify(&token).await));
    iam.set_introspect_mode(LiveMode::Normal);
    client.verify(&token).await.unwrap();
}

// ------------------------------------------------------------------------------------------------ the breaker

#[tokio::test]
async fn the_breaker_opens_after_repeated_failures_and_closes_when_the_service_is_back() {
    let iam = FakeIam::start().await;
    let mut config = always(&iam);
    config.breaker_threshold = 3;
    config.breaker_open_for = Duration::from_millis(400);
    let client = IamClient::new(config).unwrap();
    let token = iam.token_for(AUD, "alice", None);
    iam.set_introspect_mode(LiveMode::Status(500));

    // three failures reach the service ...
    for _ in 0..3 {
        assert!(is_unavailable(&client.verify(&token).await));
    }
    assert_eq!(iam.introspect_requests(), 3);
    // ... then the breaker is open: refused at once, nothing is sent
    for _ in 0..10 {
        assert!(is_unavailable(&client.verify(&token).await));
    }
    assert_eq!(iam.introspect_requests(), 3);

    // after the pause one trial goes through; it fails and the breaker opens again
    pause(450).await;
    assert!(is_unavailable(&client.verify(&token).await));
    assert_eq!(iam.introspect_requests(), 4);
    for _ in 0..5 {
        assert!(is_unavailable(&client.verify(&token).await));
    }
    assert_eq!(iam.introspect_requests(), 4);

    // the service recovers: the next trial works and the breaker closes
    iam.set_introspect_mode(LiveMode::Normal);
    pause(450).await;
    client.verify(&token).await.unwrap();
    assert_eq!(iam.introspect_requests(), 5);
    let other = iam.token_for(AUD, "bob", None);
    client.verify(&other).await.unwrap();
    assert_eq!(iam.introspect_requests(), 6);
}

#[tokio::test]
async fn a_no_from_the_service_is_not_a_failure_for_the_breaker() {
    let iam = FakeIam::start().await;
    let mut config = always(&iam);
    config.breaker_threshold = 2;
    let client = IamClient::new(config).unwrap();
    for i in 0..6 {
        let mut claims = iam.claims(AUD);
        claims["jti"] = json!(format!("revoked-{i}"));
        iam.revoke(&format!("revoked-{i}"));
        assert!(matches!(
            client.verify(&iam.token(&claims)).await,
            Err(VerifyError::Invalid(_))
        ));
    }
    assert_eq!(
        iam.introspect_requests(),
        6,
        "every one was asked; the breaker never opened"
    );
}

#[tokio::test]
async fn the_breaker_is_shared_by_all_the_calls_to_the_service() {
    let iam = FakeIam::start().await;
    let mut config = always(&iam);
    config.breaker_threshold = 2;
    config.breaker_open_for = Duration::from_secs(5);
    let client = IamClient::new(config).unwrap();
    iam.set_context_mode(LiveMode::Status(500));
    for _ in 0..2 {
        assert!(matches!(
            client.authorization_context("alice", None).await,
            Err(CallError::Unavailable(_))
        ));
    }
    // introspection is held off too: the service has just been failing
    let result = client.verify(&iam.token_for(AUD, "alice", None)).await;
    assert!(is_unavailable(&result));
    assert_eq!(iam.introspect_requests(), 0);
}

// ------------------------------------------------------------------------------------------------ authorization calls

#[tokio::test]
async fn the_authorization_context_is_asked_as_the_contract_says_and_read() {
    let (iam, client) = setup().await;
    let context = client
        .authorization_context("alice", Some("7"))
        .await
        .unwrap();
    assert!(context.active && context.app_access);
    assert_eq!(context.status, "ACTIVE");
    assert_eq!(context.roles, ["CHESS_PLAYER"]);
    assert_eq!(context.permissions, ["chess.game.play"]);
    assert_eq!(context.authz_version, 3);
    assert_eq!(context.policy_epoch, 1);
    assert_eq!(context.cache_ttl_seconds, 30);
    assert_eq!(context.name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(context.tenant_id.as_deref(), Some("7"));
    assert!(context.allows("chess.game.play"));
    assert!(!context.allows("chess.game.delete"));

    let call = iam.last_context().unwrap();
    assert!(call.authorization.unwrap().starts_with("Basic "));
    assert_eq!(
        call.body,
        json!({"subject": "alice", "application": "chess", "tenant_id": "7"})
    );
    // without a tenant, no tenant is sent
    client.authorization_context("bob", None).await.unwrap();
    assert_eq!(
        iam.last_context().unwrap().body,
        json!({"subject": "bob", "application": "chess"})
    );
}

#[tokio::test]
async fn the_application_name_can_differ_from_the_audience() {
    let iam = FakeIam::start().await;
    let mut config = iam.config(AUD);
    config.application = Some("chess-app".into());
    let client = IamClient::new(config).unwrap();
    client.authorization_context("alice", None).await.unwrap();
    assert_eq!(iam.last_context().unwrap().body["application"], "chess-app");
}

#[tokio::test]
async fn a_context_is_remembered_for_the_time_the_service_names() {
    let (iam, client) = setup().await;
    iam.set_context_ttl(1);
    client.authorization_context("alice", None).await.unwrap();
    client.authorization_context("alice", None).await.unwrap();
    assert_eq!(iam.context_requests(), 1);
    // another person, or the same person in another tenant, is another question
    client.authorization_context("bob", None).await.unwrap();
    client
        .authorization_context("alice", Some("2"))
        .await
        .unwrap();
    assert_eq!(iam.context_requests(), 3);
    pause(1100).await;
    client.authorization_context("alice", None).await.unwrap();
    assert_eq!(iam.context_requests(), 4);
}

#[tokio::test]
async fn a_context_with_no_time_to_live_is_never_remembered() {
    let (iam, client) = setup().await;
    iam.set_context_ttl(0);
    client.authorization_context("alice", None).await.unwrap();
    client.authorization_context("alice", None).await.unwrap();
    assert_eq!(iam.context_requests(), 2);
}

#[tokio::test]
async fn permission_checks_come_back_in_order_in_one_call() {
    let (iam, client) = setup().await;
    let checks = [
        PermissionCheck::new("chess.game.play"),
        PermissionCheck::new("chess.game.delete").on("game", "g-17"),
        PermissionCheck::new("chess.admin"),
    ];
    let results = client.check("alice", &checks).await.unwrap();
    assert_eq!(iam.check_requests(), 1);
    let answers: Vec<(&str, bool)> = results
        .iter()
        .map(|r| (r.permission.as_str(), r.authorized))
        .collect();
    assert_eq!(
        answers,
        [
            ("chess.game.play", true),
            ("chess.game.delete", false),
            ("chess.admin", false)
        ]
    );
    let call = iam.last_check().unwrap();
    assert_eq!(
        call.body,
        json!({"subject": "alice", "application": "chess", "checks": [
            {"permission": "chess.game.play"},
            {"permission": "chess.game.delete", "resource_type": "game", "resource_id": "g-17"},
            {"permission": "chess.admin"},
        ]})
    );
    assert!(call.authorization.unwrap().starts_with("Basic "));
    // asking nothing sends nothing
    assert!(client.check("alice", &[]).await.unwrap().is_empty());
    assert_eq!(iam.check_requests(), 1);
}

#[tokio::test]
async fn the_authorization_calls_fail_closed_too() {
    let (iam, client) = setup().await;
    iam.set_context_mode(LiveMode::Status(503));
    iam.set_check_mode(LiveMode::Garbage);
    assert!(matches!(
        client.authorization_context("alice", None).await,
        Err(CallError::Unavailable(_))
    ));
    assert!(matches!(
        client.check("alice", &[PermissionCheck::new("x")]).await,
        Err(CallError::Unavailable(_))
    ));
    // 403 from the service (a person of another application) is a refusal of the call, not an outage
    iam.set_context_mode(LiveMode::Status(403));
    assert!(matches!(
        client.authorization_context("alice", None).await,
        Err(CallError::Refused(_))
    ));
    // a hang is cut off
    let mut config = always(&iam);
    config.request_timeout = Duration::from_millis(300);
    let quick = IamClient::new(config).unwrap();
    iam.set_context_mode(LiveMode::Hang);
    assert!(matches!(
        quick.authorization_context("carol", None).await,
        Err(CallError::Unavailable(_))
    ));
}

#[tokio::test]
async fn wrong_credentials_are_a_refusal_and_do_not_trip_the_breaker() {
    let iam = FakeIam::start().await;
    let mut config = iam.config(AUD);
    config.introspection = Some(IntrospectionAuth::new(API_CLIENT_ID, "nope"));
    config.breaker_threshold = 2;
    let client = IamClient::new(config).unwrap();
    for _ in 0..4 {
        assert!(matches!(
            client.authorization_context("alice", None).await,
            Err(CallError::Refused(_))
        ));
    }
    assert_eq!(iam.context_requests(), 4);
}

#[tokio::test]
async fn without_credentials_the_calls_say_so_and_make_no_request() {
    let iam = FakeIam::start().await;
    let mut config = iam.config(AUD);
    config.introspection = None;
    let client = IamClient::new(config).unwrap();
    assert_eq!(
        client
            .authorization_context("alice", None)
            .await
            .unwrap_err(),
        CallError::NotConfigured
    );
    assert_eq!(
        client
            .check("alice", &[PermissionCheck::new("x")])
            .await
            .unwrap_err(),
        CallError::NotConfigured
    );
    assert_eq!(iam.context_requests() + iam.check_requests(), 0);
}

#[tokio::test]
async fn the_secret_never_appears_in_debug_output() {
    let (_iam, client) = setup().await;
    assert!(!format!("{client:?}").contains(API_CLIENT_SECRET));
    let mut config = IamClientConfig::new("https://a.example", "chess");
    config.introspection = Some(IntrospectionAuth::new("id", "hunter2"));
    assert!(!format!("{config:?}").contains("hunter2"));
}
