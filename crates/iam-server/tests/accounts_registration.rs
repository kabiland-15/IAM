//! Ported from the Java `RegistrationServiceTest`, plus the cases the Rust edition added (retry on races, event after commit).

mod accounts_common;

use accounts_common::*;
use iam_core::tokens::sha256_hex;
use iam_server::accounts::{AccountError, AccountEvent, RegistrationRequest, UserStatus};

macro_rules! env {
    () => {
        match Env::new().await {
            Some(e) => e,
            None => return,
        }
    };
}

fn code(e: AccountError) -> String {
    e.code()
        .map(str::to_string)
        .unwrap_or_else(|| format!("not a validation error: {e:?}"))
}

#[tokio::test]
async fn registration_creates_a_pending_account_and_mails_a_verification_link() {
    let env = env!();
    let email = unique_email();
    let mut req = env.request(&email, PW);
    req.phone_number = Some("+44 7700 900123".into());
    env.accounts.register(req, &env.ctx()).await.unwrap();

    let u = env.user(&email).await;
    assert_eq!(u.status, "PENDING_VERIFICATION");
    assert!(!u.email_verified);
    assert!(iam_core::tokens::is_well_formed_subject(&u.subject));
    assert_eq!(u.phone_number.as_deref(), Some("+447700900123"));
    assert!(!u.phone_verified);
    assert_eq!(
        env.accounts
            .get_profile(&u.subject)
            .await
            .unwrap()
            .given_name
            .as_deref(),
        Some("Ada")
    );

    let mail = env.latest_mail(&email).await;
    assert_eq!(mail.subject, "Confirm your e-mail address");
    assert!(
        mail.text
            .contains("https://iam.test.example/verify-email?token="),
        "{}",
        mail.text
    );
    assert!(mail.text.contains("Hello Ada"));
    assert!(
        mail.text.contains("24 hours"),
        "the lifetime comes from configuration"
    );
}

#[tokio::test]
async fn the_password_is_stored_only_as_argon2id_and_tokens_only_as_digests_and_nothing_secret_rests_anywhere()
 {
    let env = env!();
    let email = unique_email();
    env.accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap();
    let uid = env.user(&email).await.id;

    let stored = env.password_hash(uid).await;
    assert!(stored.starts_with("$argon2id$v=19$") && !stored.contains(PW));
    assert!(env.platform.hasher.verify(PW, &stored).await.unwrap());

    let token = token_in(&env.latest_mail(&email).await);
    let token_hash: String = env
        .text(
            "SELECT token_hash FROM iam_email_verifications WHERE user_id = ?",
            &[&uid.to_string()],
        )
        .await;
    assert_eq!(token_hash.len(), 64);
    assert_ne!(token_hash, token);
    assert_eq!(token_hash, sha256_hex(&token));
    // the raw token must not rest anywhere in the database - not even in the (now delivered) outbox row
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_outbox_messages WHERE destination = ? AND payload_ciphertext IS NOT NULL", &[&email]).await, 0);
    env.assert_nowhere_in_database(&[&token, PW]).await;
}

#[tokio::test]
async fn an_undelivered_outbox_payload_is_ciphertext_bound_to_its_destination() {
    let env = env!();
    let email = unique_email();
    env.accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap(); // not dispatched yet
    let payload: Vec<u8> = sqlx::query_scalar(
        "SELECT payload_ciphertext FROM iam_outbox_messages WHERE destination = ?",
    )
    .bind(&email)
    .fetch_one(&env.db.pool)
    .await
    .unwrap();
    let as_text = String::from_utf8_lossy(&payload);
    for visible in ["verify-email", "token=", "Confirm your e-mail", "Lovelace"] {
        assert!(
            !as_text.contains(visible),
            "{visible} is readable in the ciphertext"
        );
    }
    assert_eq!(
        env.text(
            "SELECT kek_id FROM iam_outbox_messages WHERE destination = ?",
            &[&email]
        )
        .await,
        "test-kek"
    );
    // it opens with the right destination in the AAD, and only then
    let plain = env
        .platform
        .keyring
        .open("test-kek", &payload, format!("EMAIL:{email}").as_bytes())
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!(json["subject"], "Confirm your e-mail address");
    assert!(
        json["text"]
            .as_str()
            .unwrap()
            .contains("verify-email?token=")
    );
    assert!(
        env.platform
            .keyring
            .open("test-kek", &payload, b"EMAIL:attacker@example.com")
            .is_err()
    );
}

#[tokio::test]
async fn registering_an_existing_active_address_looks_identical_but_only_the_owner_is_told_and_nothing_changes()
 {
    let mut env = env!();
    let email = unique_email();
    env.active_user(&email, PW).await;
    let uid = env.user(&email).await.id;
    let hash_before = env.password_hash(uid).await;
    env.drain_events();

    let mallory = RegistrationRequest {
        given_name: "Mallory".into(),
        family_name: "Attacker".into(),
        email: email.to_uppercase(),
        password: "some chosen long passphrase!".into(),
        phone_number: None,
        custom_attributes: None,
    };
    env.accounts
        .register(mallory, &env.ctx())
        .await
        .expect("the same result as for a new address: it returns normally");

    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_users WHERE email_normalized = ?",
            &[&email]
        )
        .await,
        1
    );
    assert_eq!(
        env.latest_mail(&email).await.subject,
        "You already have an account"
    );
    assert_eq!(
        env.password_hash(uid).await,
        hash_before,
        "credentials of an existing account are untouched"
    );
    let subject = env.user(&email).await.subject;
    assert_eq!(
        env.accounts
            .get_profile(&subject)
            .await
            .unwrap()
            .given_name
            .as_deref(),
        Some("Ada")
    );
    assert!(
        env.drain_events().is_empty(),
        "no registration event for an existing account"
    );
}

#[tokio::test]
async fn validation_failures_do_not_depend_on_whether_the_address_exists() {
    let env = env!();
    let email = unique_email();
    env.active_user(&email, PW).await;
    // a weak password is reported for an existing address exactly as for a new one: the existence check never comes first
    let e = env
        .accounts
        .register(env.request(&email, "short"), &env.ctx())
        .await
        .unwrap_err();
    assert_eq!(code(e), "weak_password");
    let e = env
        .accounts
        .register(env.request(&unique_email(), "short"), &env.ctx())
        .await
        .unwrap_err();
    assert_eq!(code(e), "weak_password");
}

#[tokio::test]
async fn re_registering_a_pending_address_replaces_the_earlier_credential_and_kills_the_old_link() {
    let env = env!();
    let email = unique_email();
    env.accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap();
    let old_token = token_in(&env.latest_mail(&email).await);

    env.accounts
        .register(env.request(&email, PW2), &env.ctx())
        .await
        .unwrap();
    let new_token = token_in(&env.latest_mail(&email).await);

    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_users WHERE email_normalized = ?",
            &[&email]
        )
        .await,
        1
    );
    assert_ne!(new_token, old_token);
    assert!(matches!(
        env.accounts.verify_email(&old_token, PW2, &env.ctx()).await,
        Err(AccountError::InvalidToken)
    ));
    assert!(
        matches!(
            env.accounts.verify_email(&new_token, PW, &env.ctx()).await,
            Err(AccountError::InvalidToken)
        ),
        "the earlier password no longer works"
    );
    assert_eq!(
        env.accounts
            .verify_email(&new_token, PW2, &env.ctx())
            .await
            .unwrap(),
        env.user(&email).await.subject
    );
}

#[tokio::test]
async fn suspended_and_deactivated_addresses_are_suppressed_silently() {
    let env = env!();
    for (n, status) in ["suspended", "deactivated"].iter().enumerate() {
        let email = unique_email();
        let subject = env.active_user(&email, PW).await;
        match n {
            0 => env
                .accounts
                .suspend(None, &subject, "test", &env.ctx())
                .await
                .unwrap(),
            _ => env
                .accounts
                .deactivate(None, &subject, "test", &env.ctx())
                .await
                .unwrap(),
        }
        let mails_before = env.mailer.count_to(&email);
        let hash_before = env.password_hash(env.user(&email).await.id).await;
        env.accounts
            .register(env.request(&email, PW2), &env.ctx())
            .await
            .unwrap();
        env.deliver().await;
        assert_eq!(
            env.mailer.count_to(&email),
            mails_before,
            "no mail, no hint that the account is {status}"
        );
        assert_eq!(env.user(&email).await.status, status.to_uppercase());
        assert_eq!(
            env.password_hash(env.user(&email).await.id).await,
            hash_before
        );
    }
}

#[tokio::test]
async fn case_and_unicode_variants_of_the_same_address_are_the_same_account() {
    let env = env!();
    let local = format!("mixed{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    env.accounts
        .register(env.request(&format!("{local}@Example.COM"), PW), &env.ctx())
        .await
        .unwrap();
    env.accounts
        .register(
            env.request(&format!("{}@example.com", local.to_uppercase()), PW),
            &env.ctx(),
        )
        .await
        .unwrap();
    // full-width letters fold to ASCII under NFKC: no second account through look-alikes
    let fullwidth: String = local
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                char::from_u32(c as u32 - 'a' as u32 + 'ａ' as u32).unwrap()
            } else {
                c
            }
        })
        .collect();
    env.accounts
        .register(
            env.request(&format!("{fullwidth}@example.com"), PW),
            &env.ctx(),
        )
        .await
        .unwrap();
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_users WHERE email_normalized = ?",
            &[&format!("{local}@example.com")]
        )
        .await,
        1
    );
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_users", &[]).await, 1);
}

#[tokio::test]
async fn invalid_input_is_rejected_and_nothing_is_created() {
    let env = env!();
    let email = unique_email();
    let c = env.ctx();
    let cases: Vec<(RegistrationRequest, &str)> = vec![
        (env.request("not-an-email", PW), "invalid_email"),
        (env.request(&email, "short"), "weak_password"),
        (env.request(&email, "password1234"), "weak_password"),
        (
            RegistrationRequest {
                given_name: "".into(),
                ..env.request(&email, PW)
            },
            "invalid_given_name",
        ),
        (
            RegistrationRequest {
                family_name: "  ".into(),
                ..env.request(&email, PW)
            },
            "invalid_family_name",
        ),
        (
            RegistrationRequest {
                given_name: "x".repeat(101),
                ..env.request(&email, PW)
            },
            "invalid_given_name",
        ),
        (
            RegistrationRequest {
                given_name: "Ad\u{7}a".into(),
                ..env.request(&email, PW)
            },
            "invalid_given_name",
        ),
        (
            RegistrationRequest {
                phone_number: Some("12345".into()),
                ..env.request(&email, PW)
            },
            "invalid_phone",
        ),
        (env.request(&email, "my-ada-lovelace-1815"), "weak_password"),
    ];
    for (req, expected) in cases {
        let e = env.accounts.register(req, &c).await.unwrap_err();
        assert_eq!(code(e), expected);
    }
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_users", &[]).await, 0);
    assert_eq!(
        env.count("SELECT COUNT(*) FROM iam_outbox_messages", &[])
            .await,
        0
    );
}

#[tokio::test]
async fn the_password_cannot_contain_the_users_own_email_local_part() {
    let env = env!();
    let local = format!("ada{}", &uuid::Uuid::new_v4().simple().to_string()[..6]);
    let e = env
        .accounts
        .register(
            env.request(
                &format!("{local}@example.com"),
                &format!("xx-{local}-yy-zz"),
            ),
            &env.ctx(),
        )
        .await
        .unwrap_err();
    assert_eq!(code(e), "weak_password");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_registrations_of_the_same_address_create_exactly_one_account_and_none_fails() {
    let env = env!();
    let email = unique_email();
    let n = 8;
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(n));
    let mut tasks = Vec::new();
    for _ in 0..n {
        let (accounts, req, ctx, barrier) = (
            env.accounts.clone(),
            env.request(&email, PW),
            env.ctx(),
            barrier.clone(),
        );
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            accounts.register(req, &ctx).await
        }));
    }
    for t in tasks {
        t.await.unwrap().expect(
            "the loser of the race takes the 'exists' or 'resent' path; nobody sees an error",
        );
    }
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_users WHERE email_normalized = ?",
            &[&email]
        )
        .await,
        1
    );
    let uid = env.user(&email).await.id;
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_user_credentials WHERE user_id = ?",
            &[&uid.to_string()]
        )
        .await,
        1
    );
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_email_verifications WHERE user_id = ? AND consumed_at IS NULL AND expires_at > NOW(6)", &[&uid.to_string()]).await, 1, "exactly one live link remains");
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_authentication_events WHERE event_type = 'REGISTRATION'",
            &[]
        )
        .await,
        n as i64,
        "every attempt is audited"
    );
    // whichever submission won, the newest link works with the (identical) password
    let token = token_in(&env.latest_mail(&email).await);
    env.accounts
        .verify_email(&token, PW, &env.ctx())
        .await
        .unwrap();
}

#[tokio::test]
async fn the_outcome_path_is_visible_only_in_the_audit_trail_which_holds_no_raw_address() {
    let mut env = env!();
    let email = unique_email();
    env.accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap();
    assert_eq!(
        env.count("SELECT COUNT(*) FROM iam_authentication_events WHERE event_type='REGISTRATION' AND JSON_EXTRACT(details,'$.path') = 'created' AND login_identifier_hmac = ?", &[&env.platform.ident.hash(&email)]).await,
        1
    );
    env.accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap(); // pending, self-registered
    env.active_user(&unique_email(), PW).await;
    let active = unique_email();
    env.active_user(&active, PW).await;
    env.accounts
        .register(env.request(&active, PW), &env.ctx())
        .await
        .unwrap();
    let paths: Vec<String> = sqlx::query_scalar("SELECT CAST(JSON_UNQUOTE(JSON_EXTRACT(details,'$.path')) AS CHAR) FROM iam_authentication_events WHERE event_type='REGISTRATION' ORDER BY id").fetch_all(&env.db.pool).await.unwrap();
    for p in ["created", "pending_resent", "exists_notified"] {
        assert!(paths.iter().any(|x| x == p), "{p} missing in {paths:?}");
    }
    for needle in [email.as_str(), active.as_str()] {
        assert_eq!(env.count("SELECT COUNT(*) FROM iam_authentication_events WHERE CAST(details AS CHAR) LIKE ? OR login_identifier_hmac LIKE ?", &[&format!("%{needle}%"), &format!("%{needle}%")]).await, 0, "no raw e-mail in the event");
    }
    let row = sqlx::query("SELECT ip_address, user_agent, request_id, auth_method FROM iam_authentication_events WHERE event_type='REGISTRATION' LIMIT 1").fetch_one(&env.db.pool).await.unwrap();
    use sqlx::Row;
    assert_eq!(
        row.get::<Option<String>, _>("ip_address").as_deref(),
        Some("203.0.113.9")
    );
    assert_eq!(
        row.get::<Option<String>, _>("request_id").as_deref(),
        Some("req-test")
    );
    assert_eq!(
        row.get::<Option<String>, _>("auth_method").as_deref(),
        Some("PASSWORD")
    );
    env.drain_events();
}

#[tokio::test]
async fn a_registration_event_is_published_once_and_only_for_a_new_account() {
    let mut env = env!();
    let email = unique_email();
    env.accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap();
    env.accounts
        .register(env.request(&email, PW2), &env.ctx())
        .await
        .unwrap();
    let u = env.user(&email).await;
    assert_eq!(
        env.drain_events(),
        vec![AccountEvent::UserRegistered {
            user_id: u.id,
            subject: u.subject
        }]
    );
    // a rejected registration publishes nothing
    let _ = env
        .accounts
        .register(env.request(&unique_email(), "short"), &env.ctx())
        .await;
    assert!(env.drain_events().is_empty());
}

#[tokio::test]
async fn required_custom_attributes_are_enforced_and_stored_at_registration() {
    let env = env!();
    env.exec("INSERT INTO iam_profile_attribute_definitions (tenant_id, attribute_key, label, data_type, required, validation_regex) VALUES (1, 'employee_no', 'Employee', 'STRING', 1, 'E-[0-9]{1,6}')", &[]).await;
    let email = unique_email();
    let e = env
        .accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap_err();
    assert_eq!(code(e), "attribute_required");
    let mut bad = env.request(&email, PW);
    bad.custom_attributes =
        serde_json::from_value(serde_json::json!({"employee_no": "X-1"})).unwrap();
    assert_eq!(
        code(env.accounts.register(bad, &env.ctx()).await.unwrap_err()),
        "invalid_attribute"
    );
    let mut unknown = env.request(&email, PW);
    unknown.custom_attributes =
        serde_json::from_value(serde_json::json!({"employee_no": "E-1", "shoe_size": 42})).unwrap();
    assert_eq!(
        code(
            env.accounts
                .register(unknown, &env.ctx())
                .await
                .unwrap_err()
        ),
        "unknown_attribute"
    );
    let mut ok = env.request(&email, PW);
    ok.custom_attributes =
        serde_json::from_value(serde_json::json!({"employee_no": "E-42"})).unwrap();
    env.accounts.register(ok, &env.ctx()).await.unwrap();
    let subject = env.user(&email).await.subject;
    assert_eq!(
        env.accounts
            .get_profile(&subject)
            .await
            .unwrap()
            .custom_attributes["employee_no"],
        "E-42"
    );
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_users", &[]).await, 1);
}

#[tokio::test]
async fn the_request_debug_output_never_contains_the_password() {
    let env = env!();
    let shown = format!("{:?}", env.request("a@example.com", PW));
    assert!(!shown.contains(PW) && shown.contains("a@example.com"));
}

#[tokio::test]
async fn a_status_enum_round_trip_matches_the_database_values() {
    for (s, text) in [
        (UserStatus::PendingVerification, "PENDING_VERIFICATION"),
        (UserStatus::Active, "ACTIVE"),
        (UserStatus::Suspended, "SUSPENDED"),
        (UserStatus::Deactivated, "DEACTIVATED"),
        (UserStatus::Deleted, "DELETED"),
    ] {
        assert_eq!(s.as_str(), text);
        assert_eq!(UserStatus::parse(text), Some(s));
        assert_eq!(serde_json::to_string(&s).unwrap(), format!("\"{text}\""));
    }
    assert!(UserStatus::Deleted.allowed_targets().is_empty());
    assert!(UserStatus::PendingVerification.can_transition_to(UserStatus::Active));
    assert!(!UserStatus::PendingVerification.can_transition_to(UserStatus::Suspended));
    assert!(!UserStatus::Active.can_transition_to(UserStatus::PendingVerification));
}
