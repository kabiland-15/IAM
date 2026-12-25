//! Ported from the Java `EmailVerificationServiceTest`.

mod accounts_common;

use accounts_common::*;
use chrono::Duration;
use iam_server::accounts::AccountError;

macro_rules! env {
    () => {
        match Env::new().await {
            Some(e) => e,
            None => return,
        }
    };
}

fn is_invalid(r: Result<String, AccountError>) -> bool {
    matches!(r, Err(AccountError::InvalidToken))
}

#[tokio::test]
async fn the_correct_link_and_password_activate_the_account() {
    let env = env!();
    let email = unique_email();
    env.accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap();
    let token = token_in(&env.latest_mail(&email).await);

    let subject = env
        .accounts
        .verify_email(&token, PW, &env.ctx())
        .await
        .unwrap();

    let u = env.user(&email).await;
    assert_eq!(subject, u.subject);
    assert_eq!(u.status, "ACTIVE");
    assert!(u.email_verified);
    assert_eq!(
        u.authz_version, 1,
        "the status change bumps the authorization version"
    );
    assert!(
        u.tokens_valid_after.is_none(),
        "activation must not invalidate anything"
    );
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_authentication_events WHERE event_type='EMAIL_VERIFICATION' AND outcome='SUCCESS' AND subject = ?", &[&u.subject]).await, 1);
}

#[tokio::test]
async fn a_wrong_password_neither_activates_nor_burns_the_link() {
    let env = env!();
    let email = unique_email();
    env.accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap();
    let token = token_in(&env.latest_mail(&email).await);
    assert!(is_invalid(
        env.accounts
            .verify_email(&token, "wrong wrong wrong wrong", &env.ctx())
            .await
    ));
    assert!(is_invalid(
        env.accounts.verify_email(&token, "", &env.ctx()).await
    ));
    assert_eq!(env.user(&email).await.status, "PENDING_VERIFICATION");
    assert!(
        env.accounts
            .verify_email(&token, PW, &env.ctx())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn a_link_works_exactly_once() {
    let env = env!();
    let email = unique_email();
    env.accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap();
    let token = token_in(&env.latest_mail(&email).await);
    env.accounts
        .verify_email(&token, PW, &env.ctx())
        .await
        .unwrap();
    assert!(is_invalid(
        env.accounts.verify_email(&token, PW, &env.ctx()).await
    ));
}

#[tokio::test]
async fn an_expired_link_is_rejected() {
    let env = env!();
    let email = unique_email();
    env.accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap();
    let token = token_in(&env.latest_mail(&email).await);
    env.clock.advance(Duration::hours(25));
    assert!(is_invalid(
        env.accounts.verify_email(&token, PW, &env.ctx()).await
    ));
    assert_eq!(env.user(&email).await.status, "PENDING_VERIFICATION");
}

#[tokio::test]
async fn a_link_is_still_valid_just_inside_its_lifetime() {
    let env = env!();
    let email = unique_email();
    env.accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap();
    let token = token_in(&env.latest_mail(&email).await);
    env.clock
        .advance(Duration::hours(23) + Duration::minutes(59));
    assert!(
        env.accounts
            .verify_email(&token, PW, &env.ctx())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn every_kind_of_bad_token_gives_the_same_generic_failure() {
    let env = env!();
    let email = unique_email();
    env.accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap();
    let traversal = format!("../../etc/passwd{}", "x".repeat(28));
    for bad in [
        "",
        "short",
        &"x".repeat(43),
        &"A".repeat(44),
        &traversal,
        "' OR '1'='1' --xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    ] {
        let err = env
            .accounts
            .verify_email(bad, PW, &env.ctx())
            .await
            .unwrap_err();
        assert!(matches!(err, AccountError::InvalidToken), "{bad:?}");
        assert_eq!(err.to_string(), "The link is invalid or has expired.");
    }
    assert!(is_invalid(
        env.accounts
            .verify_email(&token_in(&env.latest_mail(&email).await), "", &env.ctx())
            .await
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_clicks_on_the_same_link_activate_once_and_the_rest_fail_cleanly() {
    let env = env!();
    let email = unique_email();
    env.accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap();
    let token = token_in(&env.latest_mail(&email).await);
    let n = 6;
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(n));
    let mut tasks = Vec::new();
    for _ in 0..n {
        let (accounts, token, ctx, barrier) = (
            env.accounts.clone(),
            token.clone(),
            env.ctx(),
            barrier.clone(),
        );
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            accounts.verify_email(&token, PW, &ctx).await
        }));
    }
    let (mut ok, mut invalid) = (0, 0);
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => ok += 1,
            Err(AccountError::InvalidToken) => invalid += 1,
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }
    assert_eq!((ok, invalid), (1, n - 1));
    assert_eq!(
        env.user(&email).await.authz_version,
        1,
        "activated exactly once"
    );
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_authentication_events WHERE event_type='EMAIL_VERIFICATION' AND outcome='SUCCESS'", &[]).await, 1);
}

#[tokio::test]
async fn pre_registration_takeover_is_blocked() {
    let env = env!();
    // 1. the attacker registers the VICTIM's address with the attacker's password
    let victim = unique_email();
    let attacker_password = "attacker controlled passphrase";
    env.accounts
        .register(env.request(&victim, attacker_password), &env.ctx())
        .await
        .unwrap();
    // 2. the victim owns the mailbox and clicks the link, but does not know the attacker's password
    let mailed = token_in(&env.latest_mail(&victim).await);
    assert!(is_invalid(
        env.accounts
            .verify_email(&mailed, "my own guess at it 1234", &env.ctx())
            .await
    ));
    assert_eq!(
        env.user(&victim).await.status,
        "PENDING_VERIFICATION",
        "still pending: the attacker has no usable account"
    );
    // 3. the victim recovers through "forgot password": proves mailbox ownership and REPLACES the credential
    env.accounts
        .request_password_reset(&victim, &env.ctx())
        .await
        .unwrap();
    let reset_token = token_in(&env.latest_mail(&victim).await);
    env.accounts
        .complete_password_reset(&reset_token, "the victims brand new passphrase", &env.ctx())
        .await
        .unwrap();
    let u = env.user(&victim).await;
    assert_eq!(u.status, "ACTIVE");
    assert!(u.email_verified);
    assert!(
        !env.password_matches(u.id, attacker_password).await,
        "the attacker's password is gone"
    );
    assert!(
        env.password_matches(u.id, "the victims brand new passphrase")
            .await
    );
    // and the attacker cannot use the old verification link any more either (the account is no longer pending)
    assert!(is_invalid(
        env.accounts
            .verify_email(&mailed, attacker_password, &env.ctx())
            .await
    ));
}

#[tokio::test]
async fn resend_is_generic_and_only_reaches_pending_self_registered_accounts() {
    let env = env!();
    let unknown = unique_email();
    env.accounts
        .resend_verification(&unknown, &env.ctx())
        .await
        .unwrap();
    env.deliver().await;
    assert_eq!(env.mailer.count_to(&unknown), 0);

    let active = unique_email();
    env.active_user(&active, PW).await;
    let before = env.mailer.count_to(&active);
    env.accounts
        .resend_verification(&active, &env.ctx())
        .await
        .unwrap();
    env.deliver().await;
    assert_eq!(env.mailer.count_to(&active), before);

    let pending = unique_email();
    env.accounts
        .register(env.request(&pending, PW), &env.ctx())
        .await
        .unwrap();
    let first = token_in(&env.latest_mail(&pending).await);
    env.accounts
        .resend_verification(&pending, &env.ctx())
        .await
        .unwrap();
    let second = token_in(&env.latest_mail(&pending).await);
    assert_ne!(second, first);
    assert!(
        is_invalid(env.accounts.verify_email(&first, PW, &env.ctx()).await),
        "the older link is superseded"
    );
    assert!(
        env.accounts
            .verify_email(&second, PW, &env.ctx())
            .await
            .is_ok()
    );

    // a syntactically invalid address is a validation error (it says nothing about accounts)
    assert_eq!(
        env.accounts
            .resend_verification("nope", &env.ctx())
            .await
            .unwrap_err()
            .code(),
        Some("invalid_email")
    );
}

#[tokio::test]
async fn failures_are_audited_without_leaking_the_token() {
    let env = env!();
    let email = unique_email();
    env.accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap();
    let token = token_in(&env.latest_mail(&email).await);
    assert!(is_invalid(
        env.accounts
            .verify_email(&token, "nope nope nope nope nope", &env.ctx())
            .await
    ));
    let uid = env.user(&email).await.id.to_string();
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_authentication_events WHERE event_type='EMAIL_VERIFICATION' AND outcome='FAILURE' AND user_id = ?", &[&uid]).await, 1);
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_authentication_events WHERE event_type='EMAIL_VERIFICATION' AND outcome='FAILURE' AND failure_reason = 'invalid_token'", &[]).await, 1);
    // and a garbage token is audited too, without a user
    assert!(is_invalid(
        env.accounts
            .verify_email("not even close", PW, &env.ctx())
            .await
    ));
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_authentication_events WHERE event_type='EMAIL_VERIFICATION' AND outcome='FAILURE' AND user_id IS NULL", &[]).await, 1);
    env.assert_nowhere_in_database(&[&token, "nope nope nope nope nope", "not even close"])
        .await;
}

#[tokio::test]
async fn a_link_of_another_purpose_or_for_another_address_or_state_is_refused() {
    let env = env!();
    // purpose EMAIL_CHANGE must not activate a pending account
    let email = unique_email();
    env.accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap();
    env.exec(
        "UPDATE iam_email_verifications SET purpose = 'EMAIL_CHANGE'",
        &[],
    )
    .await;
    let token = token_in(&env.latest_mail(&email).await);
    assert!(is_invalid(
        env.accounts.verify_email(&token, PW, &env.ctx()).await
    ));
    env.exec(
        "UPDATE iam_email_verifications SET purpose = 'REGISTRATION'",
        &[],
    )
    .await;
    // the address on the link must still be the account's address
    env.exec(
        "UPDATE iam_email_verifications SET email = 'someone.else@example.com'",
        &[],
    )
    .await;
    assert!(is_invalid(
        env.accounts.verify_email(&token, PW, &env.ctx()).await
    ));
    env.exec(
        "UPDATE iam_email_verifications SET email = ?",
        &[&env.user(&email).await.email],
    )
    .await;
    // a deleted account cannot be activated by a link that was already out there
    let subject = env.user(&email).await.subject;
    env.accounts
        .delete(None, &subject, &env.ctx())
        .await
        .unwrap();
    assert!(is_invalid(
        env.accounts.verify_email(&token, PW, &env.ctx()).await
    ));
    assert_eq!(env.user_by_subject(&subject).await.status, "DELETED");
}
