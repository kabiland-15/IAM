//! Ported from the Java `AdminUserServiceTest` (administrator-created accounts and the user queries).

mod accounts_common;

use accounts_common::*;
use chrono::Duration;
use iam_server::accounts::{AccountError, AdminCreateUserRequest, UserStatus};

macro_rules! env {
    () => {
        match Env::new().await {
            Some(e) => e,
            None => return,
        }
    };
}

fn req(email: &str) -> AdminCreateUserRequest {
    AdminCreateUserRequest {
        given_name: "Grace".into(),
        family_name: "Hopper".into(),
        email: email.into(),
        phone_number: Some("+12025550123".into()),
        mfa_required: true,
        custom_attributes: None,
    }
}

fn code<T: std::fmt::Debug>(r: Result<T, AccountError>) -> String {
    r.unwrap_err()
        .code()
        .unwrap_or("(not a validation error)")
        .to_string()
}

#[tokio::test]
async fn an_admin_created_user_has_no_password_and_receives_an_invitation() {
    let env = env!();
    let email = unique_email();
    let admin = env.active_user(&unique_email(), PW).await;
    let v = env
        .accounts
        .admin_create_user(&admin, req(&email), &env.ctx())
        .await
        .unwrap();

    assert_eq!(v.status, UserStatus::PendingVerification);
    assert!(v.mfa_required && !v.email_verified && !v.phone_verified);
    assert_eq!(
        (
            v.given_name.as_deref(),
            v.family_name.as_deref(),
            v.display_name.as_deref()
        ),
        (Some("Grace"), Some("Hopper"), Some("Grace Hopper"))
    );
    assert_eq!(v.phone_number.as_deref(), Some("+12025550123"));
    let u = env.user(&email).await;
    assert_eq!(v.subject, u.subject);
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_user_credentials WHERE user_id = ?",
            &[&u.id.to_string()]
        )
        .await,
        0,
        "an admin never chooses a password"
    );
    let mail = env.latest_mail(&email).await;
    assert_eq!(mail.subject, "You have been invited");
    assert!(
        mail.text.contains("72 hours")
            && mail
                .text
                .contains("https://iam.test.example/reset-password?token=")
    );
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_audit_logs WHERE action='user.create' AND actor_subject = ? AND target_id = ?", &[&admin, &v.subject]).await, 1);
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_audit_logs WHERE action='user.create' AND JSON_EXTRACT(details, '$.mfa_required') = true", &[]).await, 1);
}

#[tokio::test]
async fn the_invitee_activates_the_account_by_choosing_a_password() {
    let env = env!();
    let email = unique_email();
    env.accounts
        .admin_create_user(
            &env.active_user(&unique_email(), PW).await,
            req(&email),
            &env.ctx(),
        )
        .await
        .unwrap();
    let token = token_in(&env.latest_mail(&email).await);
    env.accounts
        .complete_password_reset(&token, PW, &env.ctx())
        .await
        .unwrap();
    let u = env.user(&email).await;
    assert_eq!(u.status, "ACTIVE");
    assert!(u.email_verified);
    assert!(env.password_matches(u.id, PW).await);
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_authentication_events WHERE event_type='PASSWORD_RESET' AND JSON_EXTRACT(details,'$.activated') = true", &[]).await, 1);
}

#[tokio::test]
async fn an_invitation_cannot_be_completed_through_the_registration_verification_endpoint() {
    let env = env!();
    let email = unique_email();
    env.accounts
        .admin_create_user(
            &env.active_user(&unique_email(), PW).await,
            req(&email),
            &env.ctx(),
        )
        .await
        .unwrap();
    env.deliver().await;
    let mails = env.mailer.count_to(&email);
    env.accounts
        .restart_verification(env.user(&email).await.id, &env.ctx())
        .await
        .unwrap();
    env.deliver().await;
    assert_eq!(
        env.mailer.count_to(&email),
        mails,
        "no code for an invitation"
    );
    assert_eq!(env.user(&email).await.status, "PENDING_VERIFICATION");
}

#[tokio::test]
async fn an_invitation_expires_after_its_ttl() {
    let env = env!();
    let email = unique_email();
    env.accounts
        .admin_create_user(
            &env.active_user(&unique_email(), PW).await,
            req(&email),
            &env.ctx(),
        )
        .await
        .unwrap();
    let token = token_in(&env.latest_mail(&email).await);
    env.clock.advance(Duration::hours(71));
    // still fine just inside the lifetime: re-issue is not needed, so check the boundary without consuming
    env.clock.advance(Duration::hours(2));
    assert!(matches!(
        env.accounts
            .complete_password_reset(&token, PW, &env.ctx())
            .await,
        Err(AccountError::InvalidToken)
    ));
    assert_eq!(env.user(&email).await.status, "PENDING_VERIFICATION");
}

#[tokio::test]
async fn an_invitation_is_valid_for_the_whole_of_its_ttl() {
    let env = env!();
    let email = unique_email();
    env.accounts
        .admin_create_user(
            &env.active_user(&unique_email(), PW).await,
            req(&email),
            &env.ctx(),
        )
        .await
        .unwrap();
    let token = token_in(&env.latest_mail(&email).await);
    env.clock
        .advance(Duration::hours(71) + Duration::minutes(59));
    env.accounts
        .complete_password_reset(&token, PW, &env.ctx())
        .await
        .unwrap();
}

#[tokio::test]
async fn registering_an_invited_address_does_not_hijack_the_invitation() {
    let env = env!();
    let email = unique_email();
    env.accounts
        .admin_create_user(
            &env.active_user(&unique_email(), PW).await,
            req(&email),
            &env.ctx(),
        )
        .await
        .unwrap();
    env.deliver().await;
    let mails = env.mailer.count_to(&email);
    env.accounts
        .register(
            env.request(&email, "someone elses chosen passphrase"),
            &env.ctx(),
        )
        .await
        .unwrap();
    env.deliver().await;
    let uid = env.user(&email).await.id.to_string();
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_user_credentials WHERE user_id = ?",
            &[&uid]
        )
        .await,
        0,
        "still no credential on the invited account"
    );
    assert_eq!(env.mailer.count_to(&email), mails, "and nothing is mailed");
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_authentication_events WHERE JSON_EXTRACT(details,'$.path') = 'suppressed'", &[]).await, 1);
    // asking for a confirmation code does not reach an invited account either
    env.accounts
        .restart_verification(env.user(&email).await.id, &env.ctx())
        .await
        .unwrap();
    env.deliver().await;
    assert_eq!(env.mailer.count_to(&email), mails);
    // the invitation still works for the invitee
    let token = env
        .mailer
        .to(&email)
        .iter()
        .rev()
        .find_map(|m| m.text.contains("token=").then(|| token_in(m)))
        .unwrap();
    env.accounts
        .complete_password_reset(&token, PW, &env.ctx())
        .await
        .unwrap();
}

#[tokio::test]
async fn duplicate_addresses_and_invalid_input_are_rejected_for_administrators() {
    let env = env!();
    let email = unique_email();
    env.active_user(&email, PW).await;
    let c = env.ctx();
    assert_eq!(
        code(env.accounts.admin_create_user("x", req(&email), &c).await),
        "email_in_use"
    );
    assert_eq!(
        code(
            env.accounts
                .admin_create_user("x", req(&email.to_uppercase()), &c)
                .await
        ),
        "email_in_use"
    );
    assert_eq!(
        code(env.accounts.admin_create_user("x", req("bad"), &c).await),
        "invalid_email"
    );
    let nameless = AdminCreateUserRequest {
        given_name: "".into(),
        family_name: "".into(),
        ..req(&unique_email())
    };
    assert_eq!(
        code(env.accounts.admin_create_user("x", nameless, &c).await),
        "invalid_name"
    );
    let bad_phone = AdminCreateUserRequest {
        phone_number: Some("12".into()),
        ..req(&unique_email())
    };
    assert_eq!(
        code(env.accounts.admin_create_user("x", bad_phone, &c).await),
        "invalid_phone"
    );
    let unknown_attr = AdminCreateUserRequest {
        custom_attributes: serde_json::from_value(serde_json::json!({"nope": 1})).unwrap(),
        ..req(&unique_email())
    };
    assert_eq!(
        code(env.accounts.admin_create_user("x", unknown_attr, &c).await),
        "unknown_attribute"
    );
    assert_eq!(
        env.count("SELECT COUNT(*) FROM iam_users", &[]).await,
        1,
        "nothing was created by the refused requests"
    );
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_audit_logs WHERE action='user.create'",
            &[]
        )
        .await,
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_administrators_creating_the_same_address_at_once_produce_one_account() {
    let env = env!();
    let email = unique_email();
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (accounts, email, ctx, barrier) = (
            env.accounts.clone(),
            email.clone(),
            env.ctx(),
            barrier.clone(),
        );
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            accounts.admin_create_user("admin", req(&email), &ctx).await
        }));
    }
    let mut results = Vec::new();
    for t in tasks {
        results.push(t.await.unwrap());
    }
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    let loser = results.into_iter().find_map(Result::err).unwrap();
    assert_eq!(loser.code(), Some("email_in_use"));
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_users", &[]).await, 1);
    assert_eq!(
        env.count("SELECT COUNT(*) FROM iam_outbox_messages", &[])
            .await,
        1,
        "only the winner's invitation exists"
    );
}

#[tokio::test]
async fn a_deleted_users_address_can_be_given_to_a_new_invitee() {
    let env = env!();
    let email = unique_email();
    let admin = env.active_user(&unique_email(), PW).await;
    let old = env.active_user(&email, PW).await;
    env.accounts
        .delete(Some(&admin), &old, &env.ctx())
        .await
        .unwrap();
    let v = env
        .accounts
        .admin_create_user(&admin, req(&email), &env.ctx())
        .await
        .unwrap();
    assert_ne!(v.subject, old);
}

#[tokio::test]
async fn the_query_service_shows_no_secrets_and_listing_escapes_wildcards() {
    let env = env!();
    let email = unique_email();
    let subject = env.active_user(&email, PW).await;
    let v = env.accounts.get_user(&subject).await.unwrap();
    assert_eq!(v.email, email);
    assert_eq!(v.status, UserStatus::Active);
    assert!(v.email_verified);
    let shown = format!("{v:?}");
    let json = serde_json::to_string(&v).unwrap();
    for text in [&shown, &json] {
        assert!(
            !text.contains("argon2") && !text.contains(PW) && !text.contains("password"),
            "{text}"
        );
    }
    let keys: Vec<String> =
        serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&json)
            .unwrap()
            .keys()
            .cloned()
            .collect();
    assert!(
        !keys
            .iter()
            .any(|k| k == "id" || k == "user_id" || k.contains("hash") || k.contains("token")),
        "{keys:?}"
    );
    assert!(matches!(
        env.accounts
            .get_user("00000000-0000-4000-8000-000000000000")
            .await,
        Err(AccountError::NotFound)
    ));

    let by_prefix = env
        .accounts
        .list_users(Some(UserStatus::Active), Some(&email[..10]), 0, 50)
        .await
        .unwrap();
    assert!(by_prefix.items.iter().any(|u| u.subject == subject));
    assert_eq!(
        env.accounts
            .list_users(None, Some("%"), 0, 50)
            .await
            .unwrap()
            .total,
        0,
        "'%' is a literal, not a wildcard"
    );
    assert_eq!(
        env.accounts
            .list_users(None, Some("_"), 0, 50)
            .await
            .unwrap()
            .total,
        0
    );
    assert_eq!(
        env.accounts
            .list_users(None, Some("\\"), 0, 50)
            .await
            .unwrap()
            .total,
        0
    );
    assert_eq!(
        env.accounts
            .list_users(None, Some(&email.to_uppercase()), 0, 50)
            .await
            .unwrap()
            .total,
        1,
        "prefix search ignores case like the address itself does"
    );
    assert_eq!(
        env.accounts
            .list_users(Some(UserStatus::Suspended), Some(&email), 0, 50)
            .await
            .unwrap()
            .total,
        0
    );
    assert_eq!(
        env.accounts
            .list_users(None, None, 0, 100_000)
            .await
            .unwrap()
            .size,
        200,
        "page size is capped"
    );
    assert_eq!(
        env.accounts
            .list_users(None, None, -5, 0)
            .await
            .unwrap()
            .size,
        1
    );
}

#[tokio::test]
async fn listing_pages_through_users_in_creation_order_with_a_stable_total() {
    let env = env!();
    let mut subjects = Vec::new();
    for _ in 0..5 {
        subjects.push(env.active_user(&unique_email(), PW).await);
    }
    let mut seen = Vec::new();
    for page in 0..3 {
        let p = env.accounts.list_users(None, None, page, 2).await.unwrap();
        assert_eq!((p.total, p.page, p.size), (5, page, 2));
        seen.extend(p.items.into_iter().map(|u| u.subject));
    }
    assert_eq!(seen, subjects);
    assert!(
        env.accounts
            .list_users(None, None, 3, 2)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    // a special-character prefix matches literally
    let odd = "a_b%c@example.com";
    env.exec("INSERT INTO iam_users (subject, email, email_normalized, status) VALUES (?, ?, ?, 'ACTIVE')", &[&iam_core::tokens::new_subject(), odd, odd]).await;
    assert_eq!(
        env.accounts
            .list_users(None, Some("a_b%"), 0, 10)
            .await
            .unwrap()
            .total,
        1
    );
    assert_eq!(
        env.accounts
            .list_users(None, Some("axb"), 0, 10)
            .await
            .unwrap()
            .total,
        0
    );
}
