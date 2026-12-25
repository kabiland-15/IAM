//! How the key set is fetched, kept and refreshed, and what happens when it cannot be had.
//!
//! These tests use short real times (a few hundred milliseconds) rather than a paused clock: a paused Tokio clock jumps
//! ahead whenever the runtime waits for network input, which would make the HTTP timeouts fire by themselves.

use std::time::Duration;

use iam_client::testing::*;
use iam_client::{IamClient, IamClientConfig, VerifyError};
use serde_json::json;

const AUD: &str = "chess";

async fn setup() -> (FakeIam, IamClient) {
    let iam = FakeIam::start().await;
    let client = IamClient::new(iam.config(AUD)).unwrap();
    (iam, client)
}

async fn pause(millis: u64) {
    tokio::time::sleep(Duration::from_millis(millis)).await;
}

/// A token for this fake signed by `key`, with its `kid`.
fn token_by(iam: &FakeIam, key: &TestKey) -> String {
    sign_es256(key, &standard_header(&key.kid), &iam.claims(AUD))
}

fn assert_unavailable(result: Result<iam_client::VerifiedToken, VerifyError>) {
    match result {
        Err(VerifyError::Unavailable(_)) => {}
        other => panic!("expected Unavailable, got {other:?}"),
    }
}

// ------------------------------------------------------------------------------------------------ fetching and caching

#[tokio::test]
async fn the_key_set_is_fetched_once_and_kept() {
    let (iam, client) = setup().await;
    for _ in 0..5 {
        client
            .verify(&iam.token_for(AUD, "alice", None))
            .await
            .unwrap();
    }
    assert_eq!(iam.jwks_requests(), 1);
}

#[tokio::test]
async fn a_burst_of_requests_with_nothing_cached_is_one_fetch() {
    let (iam, client) = setup().await;
    let mut tasks = Vec::new();
    for i in 0..30 {
        let client = client.clone();
        let token = iam.token_for(AUD, &format!("user-{i}"), None);
        tasks.push(tokio::spawn(async move { client.verify(&token).await }));
    }
    for task in tasks {
        task.await.unwrap().unwrap();
    }
    assert_eq!(iam.jwks_requests(), 1);
}

#[tokio::test]
async fn no_credentials_are_sent_to_the_key_set_address() {
    // The fake's own credentials are configured (for the live calls) and must not leak to the key endpoint.
    let (iam, client) = setup().await;
    client
        .verify(&iam.token_for(AUD, "alice", None))
        .await
        .unwrap();
    assert_eq!(iam.jwks_requests(), 1);
    assert!(!iam.jwks_saw_credentials());
}

#[tokio::test]
async fn max_age_is_honoured() {
    let iam = FakeIam::start().await;
    iam.set_cache_control(Some("public, max-age=1"));
    let mut config = iam.config(AUD);
    config.jwks_min_refetch = Duration::from_millis(100);
    let client = IamClient::new(config).unwrap();

    client.verify(&iam.token_for(AUD, "a", None)).await.unwrap();
    pause(400).await;
    client.verify(&iam.token_for(AUD, "a", None)).await.unwrap();
    assert_eq!(iam.jwks_requests(), 1, "still fresh after 400 ms");

    pause(900).await;
    client.verify(&iam.token_for(AUD, "a", None)).await.unwrap();
    assert_eq!(iam.jwks_requests(), 2, "refetched once max-age ran out");
}

#[tokio::test]
async fn without_cache_control_the_default_time_is_used() {
    let iam = FakeIam::start().await;
    iam.set_cache_control(None);
    let mut config = iam.config(AUD);
    config.jwks_default_ttl = Duration::from_millis(300);
    config.jwks_min_refetch = Duration::from_millis(100);
    let client = IamClient::new(config).unwrap();

    client.verify(&iam.token_for(AUD, "a", None)).await.unwrap();
    client.verify(&iam.token_for(AUD, "a", None)).await.unwrap();
    assert_eq!(iam.jwks_requests(), 1);
    pause(450).await;
    client.verify(&iam.token_for(AUD, "a", None)).await.unwrap();
    assert_eq!(iam.jwks_requests(), 2);
}

#[tokio::test]
async fn a_long_max_age_is_kept_and_a_garbage_one_means_the_default() {
    let iam = FakeIam::start().await;
    iam.set_cache_control(Some("max-age=soon"));
    let mut config = iam.config(AUD);
    config.jwks_default_ttl = Duration::from_secs(300);
    let client = IamClient::new(config).unwrap();
    client.verify(&iam.token_for(AUD, "a", None)).await.unwrap();
    client.verify(&iam.token_for(AUD, "a", None)).await.unwrap();
    assert_eq!(iam.jwks_requests(), 1);
}

// ------------------------------------------------------------------------------------------------ unknown key ids

#[tokio::test]
async fn an_unknown_key_id_refetches_once_and_garbage_cannot_make_it_hammer() {
    let (iam, client) = setup().await;
    client
        .verify(&iam.token_for(AUD, "alice", None))
        .await
        .unwrap();
    assert_eq!(iam.jwks_requests(), 1);

    let stranger = TestKey::generate("nobody-knows-me");
    // Inside the minimum refetch window nothing is fetched. It is a plain refusal, not an outage.
    for _ in 0..20 {
        let why = match client.verify(&token_by(&iam, &stranger)).await {
            Err(VerifyError::Invalid(why)) => why,
            other => panic!("{other:?}"),
        };
        assert!(why.contains("key this application does not know"), "{why}");
    }
    assert_eq!(
        iam.jwks_requests(),
        1,
        "the window protects the IAM service"
    );

    // After the window one unknown key id makes one fetch, and the next ones are held off again.
    pause(300).await;
    for _ in 0..20 {
        assert!(client.verify(&token_by(&iam, &stranger)).await.is_err());
    }
    assert_eq!(iam.jwks_requests(), 2);
}

#[tokio::test]
async fn random_key_ids_in_a_flood_cost_one_fetch_per_window() {
    let (iam, client) = setup().await;
    let started = std::time::Instant::now();
    for i in 0..300 {
        let key = TestKey::generate(format!("random-{i}"));
        assert!(client.verify(&token_by(&iam, &key)).await.is_err());
    }
    let windows = 1 + started.elapsed().as_millis() / 250;
    assert!(
        (iam.jwks_requests() as u128) <= windows,
        "{} fetches in {windows} windows",
        iam.jwks_requests()
    );
}

#[tokio::test]
async fn a_new_key_is_picked_up_after_the_window_so_rotation_reaches_the_client() {
    let (iam, client) = setup().await;
    client
        .verify(&iam.token_for(AUD, "alice", None))
        .await
        .unwrap();

    let next = iam.publish_new_key();
    let with_new_key = token_by(&iam, &next);
    // Right away the cached set does not know the new key, and the window forbids a fetch.
    assert!(client.verify(&with_new_key).await.is_err());
    assert_eq!(iam.jwks_requests(), 1);

    // Once the window has passed, the unknown key id triggers the fetch and the token is accepted.
    pause(300).await;
    client.verify(&with_new_key).await.unwrap();
    assert_eq!(iam.jwks_requests(), 2);
    // The old key still works, and now nothing more is fetched.
    client
        .verify(&iam.token_for(AUD, "alice", None))
        .await
        .unwrap();
    client.verify(&with_new_key).await.unwrap();
    assert_eq!(iam.jwks_requests(), 2);
}

#[tokio::test]
async fn a_key_that_was_taken_out_of_the_set_stops_working_after_the_next_fetch() {
    let iam = FakeIam::start().await;
    iam.set_cache_control(Some("max-age=1"));
    let mut config = iam.config(AUD);
    config.jwks_min_refetch = Duration::from_millis(100);
    let client = IamClient::new(config).unwrap();

    let next = iam.publish_new_key();
    let old = iam.key();
    client.verify(&token_by(&iam, &old)).await.unwrap();
    client.verify(&token_by(&iam, &next)).await.unwrap();
    iam.unpublish(&old.kid);
    pause(1150).await;
    // fresh set: the old key is gone, so its tokens are refused (a plain refusal, the set was fetched fine)
    assert!(matches!(
        client.verify(&token_by(&iam, &old)).await,
        Err(VerifyError::Invalid(_))
    ));
    client.verify(&token_by(&iam, &next)).await.unwrap();
}

#[tokio::test]
async fn an_unknown_key_id_as_the_very_first_token_fetches_the_set_once() {
    let (iam, client) = setup().await;
    let stranger = TestKey::generate("stranger");
    assert!(matches!(
        client.verify(&token_by(&iam, &stranger)).await,
        Err(VerifyError::Invalid(_))
    ));
    assert_eq!(iam.jwks_requests(), 1);
}

// ------------------------------------------------------------------------------------------------ the IAM is down

#[tokio::test]
async fn with_the_key_set_cached_an_outage_changes_nothing() {
    let iam = FakeIam::start().await;
    iam.set_cache_control(Some("max-age=1"));
    let mut config = iam.config(AUD);
    config.jwks_min_refetch = Duration::from_millis(100);
    let client = IamClient::new(config).unwrap();
    client
        .verify(&iam.token_for(AUD, "alice", None))
        .await
        .unwrap();

    iam.set_jwks_mode(JwksMode::Status(500));
    pause(1150).await; // the cache is stale now and a refresh is due
    for _ in 0..3 {
        // stale-if-error: the cached keys keep working
        client
            .verify(&iam.token_for(AUD, "alice", None))
            .await
            .unwrap();
    }
    assert_eq!(
        iam.jwks_requests(),
        2,
        "one failed refresh, and the window held off the rest"
    );
    // a token with a key we do not know: we cannot say it is bad, only that we cannot tell
    let stranger = TestKey::generate("stranger");
    assert_unavailable(client.verify(&token_by(&iam, &stranger)).await);

    // The IAM service comes back: the next refresh succeeds and everything is normal.
    iam.set_jwks_mode(JwksMode::Normal);
    pause(150).await;
    client
        .verify(&iam.token_for(AUD, "alice", None))
        .await
        .unwrap();
    assert!(matches!(
        client.verify(&token_by(&iam, &stranger)).await,
        Err(VerifyError::Invalid(_))
    ));
}

#[tokio::test]
async fn stopped_server_with_keys_cached_still_verifies() {
    let iam = FakeIam::start().await;
    iam.set_cache_control(Some("max-age=1"));
    let mut config = iam.config(AUD);
    config.jwks_min_refetch = Duration::from_millis(100);
    let client = IamClient::new(config).unwrap();
    let token = iam.token_for(AUD, "alice", None);
    client.verify(&token).await.unwrap();
    iam.stop();
    pause(1150).await;
    client.verify(&token).await.unwrap();
}

#[tokio::test]
async fn with_nothing_cached_and_the_iam_down_the_answer_is_unavailable_never_yes() {
    let iam = FakeIam::start().await;
    let token = iam.token_for(AUD, "alice", None);
    // 1. the server answers with errors
    iam.set_jwks_mode(JwksMode::Status(503));
    let client = IamClient::new(iam.config(AUD)).unwrap();
    assert_unavailable(client.verify(&token).await);
    // within the window it is not asked again, and the answer stays "unavailable", not "invalid"
    for _ in 0..5 {
        assert_unavailable(client.verify(&token).await);
    }
    assert_eq!(iam.jwks_requests(), 1);
    // 2. a bad token is not "invalid" either when we cannot even tell
    let stranger = TestKey::generate("stranger");
    assert_unavailable(client.verify(&token_by(&iam, &stranger)).await);
    // 3. it recovers by itself after the window
    iam.set_jwks_mode(JwksMode::Normal);
    pause(300).await;
    client.verify(&token).await.unwrap();
}

#[tokio::test]
async fn nothing_listening_at_all_is_unavailable() {
    let iam = FakeIam::start().await;
    let token = iam.token_for(AUD, "alice", None);
    let mut config = IamClientConfig::new(FakeIam::closed_url().await, AUD);
    config.connect_timeout = Duration::from_millis(300);
    let client = IamClient::new(config).unwrap();
    // The token's issuer is the fake's, not this address, but the key set cannot even be had: unavailable comes first.
    assert_unavailable(client.verify(&token).await);
}

#[tokio::test]
async fn a_stopped_fake_with_nothing_cached_is_unavailable() {
    let iam = FakeIam::start().await;
    let token = iam.token_for(AUD, "alice", None);
    let client = IamClient::new(iam.config(AUD)).unwrap();
    iam.stop();
    pause(50).await;
    assert_unavailable(client.verify(&token).await);
}

#[tokio::test]
async fn a_server_that_never_answers_is_cut_off_by_the_timeout() {
    // The key set is not scriptable to hang, so use a listener that accepts and says nothing.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let _silent = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    let mut config = IamClientConfig::new(url, AUD);
    config.request_timeout = Duration::from_millis(300);
    let client = IamClient::new(config).unwrap();
    let iam = FakeIam::start().await;
    let started = std::time::Instant::now();
    assert_unavailable(client.verify(&iam.token_for(AUD, "alice", None)).await);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    let iam = FakeIam::start().await;
    iam.set_jwks_mode(JwksMode::Redirect);
    let client = IamClient::new(iam.config(AUD)).unwrap();
    assert_unavailable(client.verify(&iam.token_for(AUD, "alice", None)).await);
    assert_eq!(iam.jwks_requests(), 1);
}

#[tokio::test]
async fn an_oversized_key_set_is_refused() {
    let iam = FakeIam::start().await;
    iam.set_jwks_mode(JwksMode::Oversized);
    let client = IamClient::new(iam.config(AUD)).unwrap();
    // the set does contain the good key, but at over 64 KiB it is not read
    assert_unavailable(client.verify(&iam.token_for(AUD, "alice", None)).await);
}

#[tokio::test]
async fn a_bad_reply_leaves_the_cached_keys_alone() {
    let iam = FakeIam::start().await;
    iam.set_cache_control(Some("max-age=1"));
    let mut config = iam.config(AUD);
    config.jwks_min_refetch = Duration::from_millis(100);
    let client = IamClient::new(config).unwrap();
    client
        .verify(&iam.token_for(AUD, "alice", None))
        .await
        .unwrap();
    iam.set_jwks_mode(JwksMode::Oversized);
    pause(1150).await;
    client
        .verify(&iam.token_for(AUD, "alice", None))
        .await
        .unwrap();
    assert_eq!(iam.jwks_requests(), 2);
}

// ------------------------------------------------------------------------------------------------ which keys count

#[tokio::test]
async fn keys_that_are_not_es256_signing_keys_in_the_set_are_ignored() {
    let iam = FakeIam::start().await;
    // A real key we can sign with, published in forms that must not be accepted.
    let imposter = TestKey::generate("imposter");
    let jwk = imposter.jwk();
    let variant = |kid: &str, change: &dyn Fn(&mut serde_json::Value)| {
        let mut entry = jwk.clone();
        entry["kid"] = json!(kid);
        change(&mut entry);
        entry
    };
    iam.add_jwks_entries(vec![
        variant("wrong-alg", &|e| e["alg"] = json!("ES384")),
        variant("hs-alg", &|e| e["alg"] = json!("HS256")),
        variant("encryption", &|e| e["use"] = json!("enc")),
        variant("wrong-curve", &|e| e["crv"] = json!("P-384")),
        variant("wrong-type", &|e| e["kty"] = json!("OKP")),
        json!({"kty": "oct", "kid": "secret", "k": "c2VjcmV0"}),
        json!({"kty": "RSA", "kid": "rsa", "n": "AQAB", "e": "AQAB", "alg": "RS256"}),
        // fine, for contrast: no alg and no use is allowed
        variant("plain-ok", &|e| {
            e.as_object_mut().unwrap().remove("alg");
            e.as_object_mut().unwrap().remove("use");
        }),
    ]);
    let client = IamClient::new(iam.config(AUD)).unwrap();
    client
        .verify(&iam.token_for(AUD, "alice", None))
        .await
        .unwrap();

    for kid in [
        "wrong-alg",
        "hs-alg",
        "encryption",
        "wrong-curve",
        "wrong-type",
        "secret",
        "rsa",
    ] {
        let token = sign_es256(&imposter, &standard_header(kid), &iam.claims(AUD));
        assert!(
            matches!(client.verify(&token).await, Err(VerifyError::Invalid(_))),
            "{kid}"
        );
    }
    // wait out the window so these would have been looked up in a fresh set, if they were in it
    let token = sign_es256(&imposter, &standard_header("plain-ok"), &iam.claims(AUD));
    pause(300).await;
    client.verify(&token).await.unwrap();
}

#[tokio::test]
async fn a_set_with_no_usable_key_is_an_outage_not_a_verdict() {
    let iam = FakeIam::start().await;
    let token = iam.token_for(AUD, "alice", None);
    // unpublish the real key: the set then holds nothing but an unusable entry
    iam.unpublish(&iam.key().kid);
    iam.add_jwks_entries(vec![json!({"kty": "oct", "kid": "x", "k": "AAAA"})]);
    let client = IamClient::new(iam.config(AUD)).unwrap();
    assert_unavailable(client.verify(&token).await);
}
