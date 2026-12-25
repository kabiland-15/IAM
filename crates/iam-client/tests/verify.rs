//! What makes a token acceptable, and every way it can fail to be. Runs against the fake IAM service in
//! `iam_client::testing`, which signs real ES256 tokens.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use iam_client::testing::*;
use iam_client::{IamClient, VerifiedToken, VerifyError};
use serde_json::{Value, json};

const AUD: &str = "chess";

async fn setup() -> (FakeIam, IamClient) {
    let iam = FakeIam::start().await;
    let client = IamClient::new(iam.config(AUD)).unwrap();
    (iam, client)
}

/// The text of a refusal, which must be `Invalid`.
fn refusal(result: Result<VerifiedToken, VerifyError>) -> String {
    match result {
        Err(VerifyError::Invalid(why)) => why,
        other => panic!("expected Invalid, got {other:?}"),
    }
}

/// A good token with `change` applied to its claims.
fn token_with(iam: &FakeIam, change: impl FnOnce(&mut Value)) -> String {
    let mut claims = iam.claims(AUD);
    change(&mut claims);
    iam.token(&claims)
}

fn without(claim: &'static str) -> impl FnOnce(&mut Value) {
    move |claims| {
        claims.as_object_mut().unwrap().remove(claim);
    }
}

// ------------------------------------------------------------------------------------------------ the good token

#[tokio::test]
async fn a_good_token_is_accepted_and_its_claims_are_read() {
    let (iam, client) = setup().await;
    let mut claims = iam.claims(AUD);
    claims["sub"] = json!("11111111-2222-3333-4444-555555555555");
    claims["scope"] = json!("openid  profile chess");
    let token = iam.token(&claims);
    let verified = client.verify(&token).await.unwrap();
    assert_eq!(verified.subject, "11111111-2222-3333-4444-555555555555");
    assert_eq!(verified.name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(verified.scopes, ["openid", "profile", "chess"]);
    assert_eq!(verified.client_id, "chess-web");
    assert_eq!(verified.tenant_id.as_deref(), Some("1"));
    assert_eq!(verified.audience, [AUD]);
    assert_eq!(verified.jti, claims["jti"].as_str().unwrap());
    assert_eq!(verified.session_id.as_deref(), claims["sid"].as_str());
    assert_eq!(verified.issued_at, claims["iat"].as_i64().unwrap());
    assert_eq!(verified.expires_at, claims["exp"].as_i64().unwrap());
}

#[tokio::test]
async fn a_token_made_by_the_jsonwebtoken_crate_verifies_too() {
    // Interoperability: the verifier does not depend on how the fake builds tokens.
    let (iam, client) = setup().await;
    let key = iam.key();
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.typ = Some("at+jwt".into());
    header.kid = Some(key.kid.clone());
    let token = jsonwebtoken::encode(
        &header,
        &iam.claims(AUD),
        &jsonwebtoken::EncodingKey::from_ec_der(key.pkcs8()),
    )
    .unwrap();
    assert!(client.verify(&token).await.is_ok());
}

#[tokio::test]
async fn no_name_without_the_profile_scope_and_a_number_tenant_is_read() {
    let (iam, client) = setup().await;
    let token = token_with(&iam, |c| {
        c.as_object_mut().unwrap().remove("name");
        c.as_object_mut().unwrap().remove("sid");
        c["tenant_id"] = json!(7);
    });
    let verified = client.verify(&token).await.unwrap();
    assert_eq!(verified.name, None);
    assert_eq!(verified.session_id, None);
    assert_eq!(verified.tenant_id.as_deref(), Some("7"));
    // a blank name is no name
    let blank = token_with(&iam, |c| c["name"] = json!("   "));
    assert_eq!(client.verify(&blank).await.unwrap().name, None);
}

// ------------------------------------------------------------------------------------------------ time

#[tokio::test]
async fn an_expired_token_is_expired_and_a_few_seconds_over_is_forgiven() {
    let (iam, client) = setup().await;
    let old = token_with(&iam, |c| c["exp"] = json!(now() - 3600));
    assert_eq!(client.verify(&old).await.unwrap_err(), VerifyError::Expired);
    // 30 seconds of clock skew are allowed, 10 seconds late is fine, 120 is not
    let late = token_with(&iam, |c| c["exp"] = json!(now() - 10));
    assert!(client.verify(&late).await.is_ok());
    let later = token_with(&iam, |c| c["exp"] = json!(now() - 120));
    assert_eq!(
        client.verify(&later).await.unwrap_err(),
        VerifyError::Expired
    );
}

#[tokio::test]
async fn a_token_that_is_not_valid_yet_is_refused() {
    let (iam, client) = setup().await;
    let future = token_with(&iam, |c| c["nbf"] = json!(now() + 3600));
    assert!(refusal(client.verify(&future).await).contains("not valid yet"));
    let skew = token_with(&iam, |c| c["nbf"] = json!(now() + 10));
    assert!(
        client.verify(&skew).await.is_ok(),
        "within the allowed skew"
    );
    let beyond = token_with(&iam, |c| c["nbf"] = json!(now() + 120));
    assert!(client.verify(&beyond).await.is_err());
}

#[tokio::test]
async fn the_allowed_skew_is_configurable() {
    let iam = FakeIam::start().await;
    let mut config = iam.config(AUD);
    config.leeway_seconds = 0;
    let client = IamClient::new(config).unwrap();
    let late = token_with(&iam, |c| c["exp"] = json!(now() - 5));
    assert_eq!(
        client.verify(&late).await.unwrap_err(),
        VerifyError::Expired
    );
}

// ------------------------------------------------------------------------------------------------ issuer and audience

#[tokio::test]
async fn the_issuer_must_match_exactly() {
    let (iam, client) = setup().await;
    for other in [
        "https://evil.example.com",
        // the same address with a trailing slash is a different issuer string
        &format!("{}/", iam.url()),
        &iam.url().to_uppercase(),
        "",
    ] {
        let token = token_with(&iam, |c| c["iss"] = json!(other));
        assert!(
            refusal(client.verify(&token).await).contains("not issued by"),
            "iss {other:?}"
        );
    }
    let none = token_with(&iam, without("iss"));
    assert!(client.verify(&none).await.is_err());
}

#[tokio::test]
async fn the_audience_must_be_this_application() {
    let (iam, client) = setup().await;
    let other = token_with(&iam, |c| c["aud"] = json!("billing"));
    assert!(refusal(client.verify(&other).await).contains("another application"));
    let empty = token_with(&iam, |c| c["aud"] = json!(""));
    assert!(client.verify(&empty).await.is_err());
    let none = token_with(&iam, without("aud"));
    assert!(client.verify(&none).await.is_err());
    // a near miss is not a match
    for near in ["Chess", "chess ", "chess2", "ches"] {
        let token = token_with(&iam, |c| c["aud"] = json!(near));
        assert!(client.verify(&token).await.is_err(), "{near:?}");
    }
}

#[tokio::test]
async fn the_audience_may_be_a_one_element_array_or_a_list_that_holds_it() {
    let (iam, client) = setup().await;
    let one = token_with(&iam, |c| c["aud"] = json!([AUD]));
    assert_eq!(client.verify(&one).await.unwrap().audience, [AUD]);
    let several = token_with(&iam, |c| c["aud"] = json!(["billing", AUD]));
    assert_eq!(
        client.verify(&several).await.unwrap().audience,
        ["billing", AUD]
    );
    let missing = token_with(&iam, |c| c["aud"] = json!(["billing", "mail"]));
    assert!(client.verify(&missing).await.is_err());
    let empty = token_with(&iam, |c| c["aud"] = json!([]));
    assert!(client.verify(&empty).await.is_err());
}

// ------------------------------------------------------------------------------------------------ required claims

#[tokio::test]
async fn a_token_without_a_subject_is_refused() {
    let (iam, client) = setup().await;
    let none = token_with(&iam, without("sub"));
    assert!(refusal(client.verify(&none).await).contains("'sub'"));
    for bad in [json!(""), json!("   "), json!(12), json!(null)] {
        let token = token_with(&iam, |c| c["sub"] = bad.clone());
        assert!(client.verify(&token).await.is_err(), "sub {bad}");
    }
    let huge = token_with(&iam, |c| c["sub"] = json!("x".repeat(300)));
    assert!(client.verify(&huge).await.is_err());
    let control = token_with(&iam, |c| c["sub"] = json!("a\nb"));
    assert!(client.verify(&control).await.is_err());
}

#[tokio::test]
async fn the_other_claims_the_application_relies_on_are_required() {
    let (iam, client) = setup().await;
    for claim in ["exp", "iat", "jti", "client_id"] {
        let token = token_with(&iam, without(claim));
        assert!(
            refusal(client.verify(&token).await).contains(claim),
            "missing {claim}"
        );
    }
    let empty_jti = token_with(&iam, |c| c["jti"] = json!(""));
    assert!(client.verify(&empty_jti).await.is_err());
}

// ------------------------------------------------------------------------------------------------ the header

#[tokio::test]
async fn the_token_type_must_be_an_access_token() {
    let (iam, client) = setup().await;
    let key = iam.key();
    let claims = iam.claims(AUD);
    for typ in [json!("JWT"), json!("id+jwt"), json!(""), Value::Null] {
        let mut header = standard_header(&key.kid);
        header["typ"] = typ.clone();
        let token = sign_es256(&key, &header, &claims);
        assert!(
            refusal(client.verify(&token).await).contains("not an access token"),
            "typ {typ}"
        );
    }
    let mut no_typ = standard_header(&key.kid);
    no_typ.as_object_mut().unwrap().remove("typ");
    assert!(
        client
            .verify(&sign_es256(&key, &no_typ, &claims))
            .await
            .is_err()
    );
    // case does not matter for the type
    let mut shouted = standard_header(&key.kid);
    shouted["typ"] = json!("AT+JWT");
    assert!(
        client
            .verify(&sign_es256(&key, &shouted, &claims))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn a_header_without_a_key_id_or_with_a_critical_extension_is_refused() {
    let (iam, client) = setup().await;
    let key = iam.key();
    let claims = iam.claims(AUD);
    let mut no_kid = standard_header(&key.kid);
    no_kid.as_object_mut().unwrap().remove("kid");
    assert!(
        refusal(client.verify(&sign_es256(&key, &no_kid, &claims)).await)
            .contains("no signing key")
    );
    let mut crit = standard_header(&key.kid);
    crit["crit"] = json!(["exp"]);
    assert!(
        client
            .verify(&sign_es256(&key, &crit, &claims))
            .await
            .is_err()
    );
    // a header that points at a key of its own is simply not used
    let mut jwk = standard_header(&key.kid);
    jwk["jwk"] = key.jwk();
    jwk["jku"] = json!("https://evil.example.com/jwks");
    assert!(
        client
            .verify(&sign_es256(&key, &jwk, &claims))
            .await
            .is_ok(),
        "the extras are ignored, the real key set is used"
    );
}

// ------------------------------------------------------------------------------------------------ algorithm confusion

/// The SPKI PEM text of the key, which is what people paste into an HMAC secret in the classic attack.
fn public_key_pem(key: &TestKey) -> String {
    let mut der = vec![
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    der.extend_from_slice(&key.public_point());
    let body = STANDARD.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        lines.join("\n")
    )
}

/// An algorithm other than ES256 must be refused because of the algorithm, before any key is fetched or used.
async fn assert_refused_by_the_algorithm(
    client: &IamClient,
    iam: &FakeIam,
    token: &str,
    what: &str,
) {
    let why = refusal(client.verify(token).await);
    assert!(why.contains("only ES256"), "{what}: {why}");
    assert_eq!(
        iam.jwks_requests(),
        0,
        "{what}: no key set was fetched, so no key could have been used"
    );
}

#[tokio::test]
async fn alg_none_is_refused_before_any_key_is_used() {
    let (iam, client) = setup().await;
    let claims = iam.claims(AUD);
    for alg in ["none", "None", "NONE", "nOnE"] {
        let header = json!({"alg": alg, "typ": "at+jwt", "kid": "key-1"});
        assert_refused_by_the_algorithm(&client, &iam, &sign_none(&header, &claims), alg).await;
        // and with a signature part that is not empty
        assert_refused_by_the_algorithm(&client, &iam, &sign_garbage(&header, &claims), alg).await;
    }
    // no alg at all
    let header = json!({"typ": "at+jwt", "kid": "key-1"});
    assert_refused_by_the_algorithm(&client, &iam, &sign_garbage(&header, &claims), "missing")
        .await;
    // an empty signature on a proper header is refused as unsigned
    let proper = standard_header("key-1");
    assert!(refusal(client.verify(&sign_none(&proper, &claims)).await).contains("not signed"));
}

#[tokio::test]
async fn the_hs256_public_key_as_secret_attack_fails() {
    let (iam, client) = setup().await;
    let key = iam.key();
    let claims = iam.claims(AUD);
    let header = json!({"alg": "HS256", "typ": "at+jwt", "kid": key.kid});
    let point = key.public_point();
    let secrets: Vec<(&str, Vec<u8>)> = vec![
        ("the raw public point", point.clone()),
        ("the x coordinate", point[1..33].to_vec()),
        ("the PEM text", public_key_pem(&key).into_bytes()),
        ("the JWK text", key.jwk().to_string().into_bytes()),
        (
            "x and y as text",
            format!(
                "{}{}",
                URL_SAFE_NO_PAD.encode(&point[1..33]),
                URL_SAFE_NO_PAD.encode(&point[33..])
            )
            .into_bytes(),
        ),
    ];
    for (what, secret) in secrets {
        let token = sign_hs256(&secret, &header, &claims);
        assert_refused_by_the_algorithm(&client, &iam, &token, what).await;
    }
    // HS384 / HS512 are no better
    for alg in ["HS384", "HS512"] {
        let header = json!({"alg": alg, "typ": "at+jwt", "kid": key.kid});
        let token = sign_hs256(&point, &header, &claims);
        assert_refused_by_the_algorithm(&client, &iam, &token, alg).await;
    }
}

#[tokio::test]
async fn other_algorithms_are_refused_too() {
    let (iam, client) = setup().await;
    let claims = iam.claims(AUD);
    for alg in [
        "RS256", "PS256", "ES384", "ES512", "EdDSA", "es256", "ES256 ", "",
    ] {
        let header = json!({"alg": alg, "typ": "at+jwt", "kid": "key-1"});
        assert_refused_by_the_algorithm(&client, &iam, &sign_garbage(&header, &claims), alg).await;
    }
    // an alg that is not even text
    let header = json!({"alg": ["ES256"], "typ": "at+jwt", "kid": "key-1"});
    assert!(
        client
            .verify(&sign_garbage(&header, &claims))
            .await
            .is_err()
    );
    assert_eq!(iam.jwks_requests(), 0);
}

// ------------------------------------------------------------------------------------------------ tampering

fn replace_part(token: &str, index: usize, with: &str) -> String {
    let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
    parts[index] = with.to_string();
    parts.join(".")
}

#[tokio::test]
async fn a_changed_payload_fails_the_signature() {
    let (iam, client) = setup().await;
    let token = iam.token_for(AUD, "alice", None);
    assert!(client.verify(&token).await.is_ok());
    let mut claims = payload_of(&token);
    claims["sub"] = json!("admin");
    let forged = replace_part(&token, 1, &URL_SAFE_NO_PAD.encode(claims.to_string()));
    assert!(refusal(client.verify(&forged).await).contains("signature"));
    // a longer lifetime does not survive either
    let mut claims = payload_of(&token);
    claims["exp"] = json!(now() + 86_400 * 365);
    let forged = replace_part(&token, 1, &URL_SAFE_NO_PAD.encode(claims.to_string()));
    assert!(refusal(client.verify(&forged).await).contains("signature"));
}

#[tokio::test]
async fn a_changed_signature_fails() {
    let (iam, client) = setup().await;
    let token = iam.token_for(AUD, "alice", None);
    let signature = token.rsplit('.').next().unwrap();
    let mut bytes = URL_SAFE_NO_PAD.decode(signature).unwrap();
    bytes[10] ^= 0x01;
    let flipped = replace_part(&token, 2, &URL_SAFE_NO_PAD.encode(&bytes));
    assert!(refusal(client.verify(&flipped).await).contains("signature"));
    // too short, too long, empty, not base64
    for bad in [
        URL_SAFE_NO_PAD.encode(&bytes[..32]),
        URL_SAFE_NO_PAD.encode([bytes.clone(), vec![0]].concat()),
        "!!!".to_string(),
    ] {
        assert!(client.verify(&replace_part(&token, 2, &bad)).await.is_err());
    }
    assert!(client.verify(&replace_part(&token, 2, "")).await.is_err());
}

#[tokio::test]
async fn a_token_signed_by_another_key_under_a_known_key_id_fails() {
    let (iam, client) = setup().await;
    let intruder = TestKey::generate("key-1");
    let token = sign_es256(&intruder, &standard_header("key-1"), &iam.claims(AUD));
    assert!(refusal(client.verify(&token).await).contains("signature"));
}

#[tokio::test]
async fn things_that_are_not_tokens_are_refused_without_a_fetch() {
    let (iam, client) = setup().await;
    let good = iam.token_for(AUD, "alice", None);
    let too_big = format!("{good}{}", "a".repeat(9000));
    for bad in [
        "",
        " ",
        "abc",
        "a.b",
        "a.b.c",
        "a.b.c.d",
        "..",
        "e30.e30.e30",
        "!!.!!.!!",
        &good[..good.len() - 90],
        &too_big,
        &format!("{good}."),
        &format!(" {good}"),
    ] {
        assert!(
            matches!(client.verify(bad).await, Err(VerifyError::Invalid(_))),
            "{:?}",
            &bad[..bad.len().min(30)]
        );
    }
    assert_eq!(iam.jwks_requests(), 0);
}

#[tokio::test]
async fn a_refusal_never_repeats_anything_from_the_token() {
    let (iam, client) = setup().await;
    let secret_looking = "sub-with-secret-looking-text";
    let wrong_audience = token_with(&iam, |c| {
        c["aud"] = json!("other-secret-audience");
        c["sub"] = json!(secret_looking);
    });
    let expired = token_with(&iam, |c| {
        c["exp"] = json!(now() - 3600);
        c["sub"] = json!(secret_looking);
    });
    for token in [wrong_audience, expired] {
        let shown = match client.verify(&token).await {
            Err(error) => error.to_string(),
            Ok(_) => panic!("should be refused"),
        };
        assert!(
            !shown.contains(secret_looking) && !shown.contains("other-secret-audience"),
            "{shown}"
        );
        assert!(!shown.contains(token.split('.').nth(1).unwrap()), "{shown}");
    }
}
