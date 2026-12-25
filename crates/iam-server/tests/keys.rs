use std::sync::Arc;

use chrono::Duration;
use iam_server::oauth::keys::{KeyError, SigningKeys};
use iam_server::testkit::TestDb;
use serde_json::{Value, json};

macro_rules! db {
    () => {
        match TestDb::try_new().await {
            Some(db) => db,
            None => return,
        }
    };
}

fn keys(
    db: &TestDb,
) -> (
    SigningKeys,
    Arc<iam_core::ManualClock>,
    iam_server::Platform,
) {
    let (platform, clock) = db.platform();
    (
        SigningKeys::new(
            db.pool.clone(),
            platform.clock.clone(),
            platform.keyring.clone(),
        ),
        clock,
        platform,
    )
}

fn claims(exp_in: i64) -> Value {
    let now = chrono::Utc::now().timestamp();
    json!({"iss": "https://iam.test.example", "sub": "u1", "aud": "chess", "iat": now, "nbf": now, "exp": now + exp_in, "jti": "j1"})
}

async fn status_of(db: &TestDb, kid: &str) -> String {
    sqlx::query_scalar("SELECT status FROM iam_signing_keys WHERE kid = ?")
        .bind(kid)
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn the_first_start_creates_one_active_es256_key_and_publishes_it() {
    let db = db!();
    let (k, _, _) = keys(&db);
    k.ensure_active().await.unwrap();
    k.ensure_active().await.unwrap();
    let jwks = k.jwks().await.unwrap();
    let list = jwks["keys"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    let key = &list[0];
    assert_eq!(
        (
            key["kty"].as_str(),
            key["crv"].as_str(),
            key["alg"].as_str(),
            key["use"].as_str()
        ),
        (Some("EC"), Some("P-256"), Some("ES256"), Some("sig"))
    );
    assert_eq!(key["x"].as_str().unwrap().len(), 43);
    assert!(
        key.get("d").is_none(),
        "the private part must never be published"
    );
}

#[tokio::test]
async fn a_signed_token_verifies_carries_typ_and_kid_and_a_tampered_one_does_not() {
    let db = db!();
    let (k, _, _) = keys(&db);
    k.ensure_active().await.unwrap();
    let token = k.sign("at+jwt", &claims(300)).await.unwrap();
    let header = jsonwebtoken::decode_header(&token).unwrap();
    assert_eq!(header.typ.as_deref(), Some("at+jwt"));
    assert_eq!(header.alg, jsonwebtoken::Algorithm::ES256);
    let (c, _): (Value, _) = k
        .verify(&token, "https://iam.test.example", false)
        .await
        .unwrap();
    assert_eq!(c["sub"], "u1");
    assert!(
        k.verify::<Value>(&token, "https://other.example", false)
            .await
            .is_err(),
        "wrong issuer"
    );
    let mut parts: Vec<String> = token.split('.').map(String::from).collect();
    parts[1] = base64_url(
        &json!({"iss": "https://iam.test.example", "sub": "admin", "exp": 4102444800i64})
            .to_string(),
    );
    assert!(
        k.verify::<Value>(&parts.join("."), "https://iam.test.example", false)
            .await
            .is_err(),
        "tampered payload"
    );
    assert!(
        k.verify::<Value>(&claims_token_none(), "https://iam.test.example", false)
            .await
            .is_err(),
        "alg none"
    );
}

fn base64_url(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
}

fn claims_token_none() -> String {
    format!(
        "{}.{}.",
        base64_url(r#"{"alg":"none","typ":"at+jwt"}"#),
        base64_url(
            &json!({"iss": "https://iam.test.example", "sub": "x", "exp": 4102444800i64})
                .to_string()
        )
    )
}

#[tokio::test]
async fn expired_tokens_are_refused_unless_the_caller_says_an_old_id_token_hint_is_fine() {
    let db = db!();
    let (k, _, _) = keys(&db);
    k.ensure_active().await.unwrap();
    let token = k.sign("JWT", &claims(-120)).await.unwrap();
    assert!(
        k.verify::<Value>(&token, "https://iam.test.example", false)
            .await
            .is_err()
    );
    assert!(
        k.verify::<Value>(&token, "https://iam.test.example", true)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn the_private_key_is_only_ever_stored_encrypted_and_bound_to_its_kid() {
    let db = db!();
    let (k, _, platform) = keys(&db);
    k.ensure_active().await.unwrap();
    let (kid, cipher, kek): (String, Vec<u8>, String) = sqlx::query_as(
        "SELECT CAST(kid AS CHAR), private_key_ciphertext, kek_id FROM iam_signing_keys",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(kek, "test-kek");
    assert!(
        platform
            .keyring
            .open(&kek, &cipher, format!("signing-key:{kid}").as_bytes())
            .is_ok()
    );
    assert!(
        platform
            .keyring
            .open(&kek, &cipher, b"signing-key:another")
            .is_err(),
        "a ciphertext copied to another key row must not open"
    );
    assert!(
        !String::from_utf8_lossy(&cipher).contains("PRIVATE"),
        "no PEM text"
    );
    // a service with a different KEK (a stolen database without the KEK) cannot sign
    let other = SigningKeys::new(
        db.pool.clone(),
        platform.clock.clone(),
        Arc::new(iam_core::Keyring::generated("test-kek")),
    );
    assert!(matches!(
        other.sign("JWT", &claims(60)).await,
        Err(KeyError::Crypto(_))
    ));
}

#[tokio::test]
async fn rotation_publishes_first_then_signs_with_the_new_key_and_keeps_the_old_one_verifiable() {
    let db = db!();
    let (k, clock, _) = keys(&db);
    k.ensure_active().await.unwrap();
    let old_token = k.sign("at+jwt", &claims(300)).await.unwrap();
    let old_kid = jsonwebtoken::decode_header(&old_token)
        .unwrap()
        .kid
        .unwrap();

    let pending = k
        .begin_rotation("test")
        .await
        .unwrap()
        .expect("a pending key");
    assert!(
        k.begin_rotation("test").await.unwrap().is_none(),
        "only one pending key at a time"
    );
    assert_eq!(
        k.jwks().await.unwrap()["keys"].as_array().unwrap().len(),
        2,
        "published before it signs"
    );
    let still_old = k.sign("at+jwt", &claims(300)).await.unwrap();
    assert_eq!(
        jsonwebtoken::decode_header(&still_old)
            .unwrap()
            .kid
            .unwrap(),
        old_kid,
        "still signing with the old key"
    );
    assert!(
        k.promote_pending(Duration::minutes(10))
            .await
            .unwrap()
            .is_none(),
        "not published long enough yet"
    );

    clock.advance(Duration::minutes(11));
    assert_eq!(
        k.promote_pending(Duration::minutes(10)).await.unwrap(),
        Some(pending.clone())
    );
    let new_token = k.sign("at+jwt", &claims(300)).await.unwrap();
    assert_eq!(
        jsonwebtoken::decode_header(&new_token)
            .unwrap()
            .kid
            .unwrap(),
        pending
    );
    assert_eq!(status_of(&db, &old_kid).await, "RETIRED");
    assert!(
        k.verify::<Value>(&old_token, "https://iam.test.example", false)
            .await
            .is_ok(),
        "tokens signed before the rotation stay valid"
    );
    assert_eq!(k.jwks().await.unwrap()["keys"].as_array().unwrap().len(), 2);

    clock.advance(Duration::minutes(70));
    assert_eq!(k.purge_retired().await.unwrap(), 1);
    assert_eq!(status_of(&db, &old_kid).await, "DESTROYED");
    let left: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT private_key_ciphertext FROM iam_signing_keys WHERE kid = ?")
            .bind(&old_kid)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(left.is_none(), "the destroyed key's private part is wiped");
    assert_eq!(k.jwks().await.unwrap()["keys"].as_array().unwrap().len(), 1);
    assert!(
        k.verify::<Value>(&old_token, "https://iam.test.example", false)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn the_scheduled_job_rotates_only_when_the_active_key_is_old_enough() {
    let db = db!();
    let (k, clock, _) = keys(&db);
    k.ensure_active().await.unwrap();
    assert!(
        k.rotate_if_due(Duration::days(90), Duration::minutes(10))
            .await
            .unwrap()
            .is_empty()
    );
    clock.advance(Duration::days(91));
    let a = k
        .rotate_if_due(Duration::days(90), Duration::minutes(10))
        .await
        .unwrap();
    assert!(a.iter().any(|s| s.starts_with("published")), "{a:?}");
    clock.advance(Duration::minutes(11));
    let b = k
        .rotate_if_due(Duration::days(90), Duration::minutes(10))
        .await
        .unwrap();
    assert!(b.iter().any(|s| s.starts_with("promoted")), "{b:?}");
    let active: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM iam_signing_keys WHERE status='ACTIVE'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(active, 1);
}

#[tokio::test]
async fn revoking_a_key_removes_it_at_once_kills_its_tokens_and_a_replacement_appears() {
    let db = db!();
    let (k, _, _) = keys(&db);
    k.ensure_active().await.unwrap();
    let token = k.sign("at+jwt", &claims(300)).await.unwrap();
    let kid = jsonwebtoken::decode_header(&token).unwrap().kid.unwrap();
    assert!(k.revoke(&kid, "suspected leak").await.unwrap());
    assert!(
        k.verify::<Value>(&token, "https://iam.test.example", false)
            .await
            .is_err()
    );
    let jwks = k.jwks().await.unwrap();
    assert!(
        jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .all(|key| key["kid"] != kid.as_str())
    );
    assert_eq!(
        jwks["keys"].as_array().unwrap().len(),
        1,
        "service keeps working with a fresh key"
    );
    assert!(k.sign("at+jwt", &claims(60)).await.is_ok());
}

#[tokio::test]
async fn instances_starting_at_once_end_up_with_exactly_one_active_key() {
    let db = db!();
    let mut handles = Vec::new();
    let (_, _, platform) = keys(&db);
    for _ in 0..6 {
        let k = SigningKeys::new(
            db.pool.clone(),
            platform.clock.clone(),
            platform.keyring.clone(),
        );
        handles.push(tokio::spawn(async move { k.ensure_active().await }));
    }
    for h in handles {
        h.await.unwrap().unwrap();
    }
    let active: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM iam_signing_keys WHERE status='ACTIVE'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(active, 1);
}

#[tokio::test]
async fn a_second_instance_sees_the_rotation_made_by_the_first() {
    let db = db!();
    let (a, clock, platform) = keys(&db);
    // a real second instance shares the key-encryption key (and the database) with the first
    let b = SigningKeys::new(
        db.pool.clone(),
        platform.clock.clone(),
        platform.keyring.clone(),
    );
    a.ensure_active().await.unwrap();
    let t1 = b.sign("at+jwt", &claims(300)).await.unwrap();
    a.begin_rotation("t").await.unwrap();
    clock.advance(Duration::minutes(11));
    a.promote_pending(Duration::minutes(10)).await.unwrap();
    let t2 = a.sign("at+jwt", &claims(300)).await.unwrap();
    // b learns within its refresh window; force it here instead of sleeping 15 s
    b.invalidate().await;
    assert!(
        b.verify::<Value>(&t2, "https://iam.test.example", false)
            .await
            .is_ok()
    );
    assert!(
        b.verify::<Value>(&t1, "https://iam.test.example", false)
            .await
            .is_ok()
    );
}
