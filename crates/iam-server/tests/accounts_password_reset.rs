//! Ported from the Java `PasswordResetServiceTest`.

mod accounts_common;

use accounts_common::*;
use chrono::Duration;
use iam_server::accounts::{AccountError, AccountEvent, PasswordChangeReason};

macro_rules! env {
    () => {
        match Env::new().await {
            Some(e) => e,
            None => return,
        }
    };
}

fn is_invalid(r: Result<(), AccountError>) -> bool {
    matches!(r, Err(AccountError::InvalidToken))
}

fn code(r: Result<(), AccountError>) -> String {
    r.unwrap_err()
        .code()
        .unwrap_or("(not a validation error)")
        .to_string()
}

#[tokio::test]
async fn a_request_is_generic_an_unknown_address_gets_nothing_a_known_one_gets_a_link() {
    let env = env!();
    let unknown = unique_email();
    env.accounts
        .request_password_reset(&unknown, &env.ctx())
        .await
        .unwrap();
    env.deliver().await;
    assert_eq!(env.mailer.count_to(&unknown), 0);
    // the request is audited with a keyed hash of the typed address, never the address
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_authentication_events WHERE event_type='PASSWORD_RESET_REQUEST' AND outcome='SUCCESS' AND user_id IS NULL AND login_identifier_hmac = ?", &[&env.platform.ident.hash(&unknown)]).await, 1);
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_authentication_events WHERE login_identifier_hmac LIKE ? OR CAST(details AS CHAR) LIKE ?", &[&format!("%{unknown}%"), &format!("%{unknown}%")]).await, 0);

    let email = unique_email();
    env.active_user(&email, PW).await;
    env.accounts
        .request_password_reset(&email, &env.ctx())
        .await
        .unwrap();
    let mail = env.latest_mail(&email).await;
    assert_eq!(mail.subject, "Reset your password");
    assert!(
        mail.text
            .contains("https://iam.test.example/reset-password?token=")
    );
    assert!(mail.text.contains("30 minutes"));
}

#[tokio::test]
async fn completing_a_reset_replaces_the_password_revokes_tokens_and_notifies_the_owner() {
    let mut env = env!();
    let email = unique_email();
    env.active_user(&email, PW).await;
    env.accounts
        .request_password_reset(&email, &env.ctx())
        .await
        .unwrap();
    let token = token_in(&env.latest_mail(&email).await);
    env.drain_events();

    env.accounts
        .complete_password_reset(&token, PW2, &env.ctx())
        .await
        .unwrap();

    let u = env.user(&email).await;
    assert!(env.password_matches(u.id, PW2).await);
    assert!(!env.password_matches(u.id, PW).await);
    assert!(
        u.tokens_valid_after.is_some(),
        "every previously issued token / session is invalid after a recovery"
    );
    assert_eq!(
        env.latest_mail(&email).await.subject,
        "Your password was changed"
    );
    assert_eq!(
        env.drain_events(),
        vec![AccountEvent::PasswordChanged {
            user_id: u.id,
            subject: u.subject.clone(),
            reason: PasswordChangeReason::Reset,
            revoke_all_tokens: true
        }]
    );
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_authentication_events WHERE event_type='PASSWORD_RESET' AND outcome='SUCCESS' AND subject = ?", &[&u.subject]).await, 1);
    env.assert_nowhere_in_database(&[&token, PW2, PW]).await;
}

#[tokio::test]
async fn a_link_works_once_and_new_requests_supersede_older_links() {
    let env = env!();
    let email = unique_email();
    env.active_user(&email, PW).await;
    env.accounts
        .request_password_reset(&email, &env.ctx())
        .await
        .unwrap();
    let first = token_in(&env.latest_mail(&email).await);
    env.accounts
        .request_password_reset(&email, &env.ctx())
        .await
        .unwrap();
    let second = token_in(&env.latest_mail(&email).await);
    assert_ne!(second, first);
    assert!(is_invalid(
        env.accounts
            .complete_password_reset(&first, PW2, &env.ctx())
            .await
    ));
    env.accounts
        .complete_password_reset(&second, PW2, &env.ctx())
        .await
        .unwrap();
    assert!(is_invalid(
        env.accounts
            .complete_password_reset(&second, "yet another long passphrase", &env.ctx())
            .await
    ));
}

#[tokio::test]
async fn a_weak_password_is_refused_without_burning_the_link() {
    let env = env!();
    let email = unique_email();
    env.active_user(&email, PW).await;
    env.accounts
        .request_password_reset(&email, &env.ctx())
        .await
        .unwrap();
    let token = token_in(&env.latest_mail(&email).await);
    assert_eq!(
        code(
            env.accounts
                .complete_password_reset(&token, "short", &env.ctx())
                .await
        ),
        "weak_password"
    );
    env.accounts
        .complete_password_reset(&token, PW2, &env.ctx())
        .await
        .unwrap();
    assert!(env.password_matches(env.user(&email).await.id, PW2).await);
}

#[tokio::test]
async fn the_current_and_recent_passwords_cannot_be_reused() {
    let env = env!();
    let email = unique_email();
    env.active_user(&email, PW).await;
    env.accounts
        .request_password_reset(&email, &env.ctx())
        .await
        .unwrap();
    let t1 = token_in(&env.latest_mail(&email).await);
    assert_eq!(
        code(
            env.accounts
                .complete_password_reset(&t1, PW, &env.ctx())
                .await
        ),
        "password_reused"
    );
    env.accounts
        .complete_password_reset(&t1, PW2, &env.ctx())
        .await
        .unwrap();
    env.accounts
        .request_password_reset(&email, &env.ctx())
        .await
        .unwrap();
    let t2 = token_in(&env.latest_mail(&email).await);
    assert_eq!(
        code(
            env.accounts
                .complete_password_reset(&t2, PW, &env.ctx())
                .await
        ),
        "password_reused",
        "the one before last"
    );
    assert_eq!(
        code(
            env.accounts
                .complete_password_reset(&t2, PW2, &env.ctx())
                .await
        ),
        "password_reused"
    );
}

#[tokio::test]
async fn expired_links_are_rejected() {
    let env = env!();
    let email = unique_email();
    env.active_user(&email, PW).await;
    env.accounts
        .request_password_reset(&email, &env.ctx())
        .await
        .unwrap();
    let token = token_in(&env.latest_mail(&email).await);
    env.clock.advance(Duration::minutes(31));
    assert!(is_invalid(
        env.accounts
            .complete_password_reset(&token, PW2, &env.ctx())
            .await
    ));
    assert!(env.password_matches(env.user(&email).await.id, PW).await);
}

#[tokio::test]
async fn suspended_accounts_get_no_mail_and_earlier_links_stop_working() {
    let env = env!();
    let email = unique_email();
    let subject = env.active_user(&email, PW).await;
    env.accounts
        .request_password_reset(&email, &env.ctx())
        .await
        .unwrap();
    let token = token_in(&env.latest_mail(&email).await);
    env.accounts
        .suspend(None, &subject, "investigation", &env.ctx())
        .await
        .unwrap();
    assert!(is_invalid(
        env.accounts
            .complete_password_reset(&token, PW2, &env.ctx())
            .await
    ));
    let before = env.mailer.count_to(&email);
    env.accounts
        .request_password_reset(&email, &env.ctx())
        .await
        .unwrap();
    env.deliver().await;
    assert_eq!(env.mailer.count_to(&email), before);
}

#[tokio::test]
async fn a_reset_clears_the_lockout_state() {
    let env = env!();
    let email = unique_email();
    env.active_user(&email, PW).await;
    let uid = env.user(&email).await.id.to_string();
    env.exec("UPDATE iam_user_credentials SET failed_attempts = 9, last_failed_at = NOW(6), locked_until = NOW(6) + INTERVAL 1 HOUR, lockout_count = 3, must_change_password = 1 WHERE user_id = ?", &[&uid]).await;
    env.accounts
        .request_password_reset(&email, &env.ctx())
        .await
        .unwrap();
    env.accounts
        .complete_password_reset(&token_in(&env.latest_mail(&email).await), PW2, &env.ctx())
        .await
        .unwrap();
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_user_credentials WHERE user_id = ? AND failed_attempts = 0 AND locked_until IS NULL AND last_failed_at IS NULL AND lockout_count = 0 AND must_change_password = 0", &[&uid]).await, 1);
}

#[tokio::test]
async fn an_account_without_a_password_can_set_one_through_the_reset_flow() {
    let env = env!();
    let email = unique_email();
    // e.g. a social-only account: ACTIVE, no credential
    env.exec("INSERT INTO iam_users (subject, email, email_normalized, status, email_verified) VALUES (?, ?, ?, 'ACTIVE', 1)", &[&iam_core::tokens::new_subject(), &email, &email]).await;
    let uid = env.user(&email).await.id;
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_user_credentials WHERE user_id = ?",
            &[&uid.to_string()]
        )
        .await,
        0
    );
    env.accounts
        .request_password_reset(&email, &env.ctx())
        .await
        .unwrap();
    env.accounts
        .complete_password_reset(&token_in(&env.latest_mail(&email).await), PW, &env.ctx())
        .await
        .unwrap();
    assert!(env.password_matches(uid, PW).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_completion_of_the_same_link_succeeds_once() {
    let env = env!();
    let email = unique_email();
    env.active_user(&email, PW).await;
    env.accounts
        .request_password_reset(&email, &env.ctx())
        .await
        .unwrap();
    let token = token_in(&env.latest_mail(&email).await);
    let n = 6;
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(n));
    let mut tasks = Vec::new();
    for i in 0..n {
        let (accounts, token, ctx, barrier) = (
            env.accounts.clone(),
            token.clone(),
            env.ctx(),
            barrier.clone(),
        );
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            accounts
                .complete_password_reset(&token, &format!("concurrent passphrase number {i}"), &ctx)
                .await
        }));
    }
    let (mut ok, mut rejected) = (0, 0);
    for t in tasks {
        match t.await.unwrap() {
            Ok(()) => ok += 1,
            Err(AccountError::InvalidToken) => rejected += 1,
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }
    assert_eq!((ok, rejected), (1, n - 1));
    let uid = env.user(&email).await.id.to_string();
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_password_history WHERE user_id = ?",
            &[&uid]
        )
        .await,
        2,
        "registration + exactly one reset"
    );
    env.deliver().await;
    let notices = env
        .mailer
        .to(&email)
        .iter()
        .filter(|m| m.subject == "Your password was changed")
        .count();
    assert_eq!(notices, 1, "one change, one notice");
}

#[tokio::test]
async fn malformed_tokens_are_all_the_same_generic_failure_and_a_bad_address_is_rejected_at_the_boundary()
 {
    let env = env!();
    for bad in ["", "abc", &"x".repeat(43), &"x".repeat(200)] {
        assert!(
            is_invalid(
                env.accounts
                    .complete_password_reset(bad, PW, &env.ctx())
                    .await
            ),
            "{bad:?}"
        );
    }
    assert_eq!(
        env.accounts
            .request_password_reset("nope", &env.ctx())
            .await
            .unwrap_err()
            .code(),
        Some("invalid_email")
    );
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_authentication_events WHERE event_type='PASSWORD_RESET' AND outcome='FAILURE' AND failure_reason='invalid_token'", &[]).await, 4);
}

#[tokio::test]
async fn a_reset_for_a_pending_self_registered_account_activates_and_verifies_it() {
    let env = env!();
    let email = unique_email();
    env.accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap();
    env.accounts
        .request_password_reset(&email, &env.ctx())
        .await
        .unwrap();
    let token = token_in(&env.latest_mail(&email).await);
    env.accounts
        .complete_password_reset(&token, PW2, &env.ctx())
        .await
        .unwrap();
    let u = env.user(&email).await;
    assert_eq!(
        (u.status.as_str(), u.email_verified, u.authz_version),
        ("ACTIVE", true, 1)
    );
    assert!(u.tokens_valid_after.is_some());
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_authentication_events WHERE event_type='PASSWORD_RESET' AND JSON_EXTRACT(details,'$.activated') = true", &[]).await, 1);
}
