//! Ported from the Java `PasswordServiceTest`.

mod accounts_common;

use accounts_common::*;
use iam_server::accounts::{AccountError, AccountEvent, PasswordChangeReason};

macro_rules! env {
    () => {
        match Env::new().await {
            Some(e) => e,
            None => return,
        }
    };
}

fn code(r: Result<(), AccountError>) -> String {
    r.unwrap_err()
        .code()
        .unwrap_or("(not a validation error)")
        .to_string()
}

#[tokio::test]
async fn changing_the_password_needs_the_current_one_and_stores_a_new_hash() {
    let mut env = env!();
    let email = unique_email();
    let subject = env.active_user(&email, PW).await;
    let u = env.user(&email).await;
    let before = env.password_hash(u.id).await;
    env.drain_events();

    env.accounts
        .change_password(&subject, PW, PW2, &env.ctx())
        .await
        .unwrap();

    let after = env.password_hash(u.id).await;
    assert_ne!(after, before);
    assert!(env.password_matches(u.id, PW2).await);
    assert_eq!(
        env.latest_mail(&email).await.subject,
        "Your password was changed"
    );
    assert_eq!(
        env.drain_events(),
        vec![AccountEvent::PasswordChanged {
            user_id: u.id,
            subject: subject.clone(),
            reason: PasswordChangeReason::Change,
            revoke_all_tokens: false
        }],
        "a voluntary change keeps the current session"
    );
    assert!(env.user(&email).await.tokens_valid_after.is_none());
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_authentication_events WHERE event_type='PASSWORD_CHANGE' AND outcome='SUCCESS' AND subject = ?", &[&subject]).await, 1);
    env.assert_nowhere_in_database(&[PW, PW2]).await;
}

#[tokio::test]
async fn a_wrong_current_password_is_refused_and_recorded() {
    let mut env = env!();
    let email = unique_email();
    let subject = env.active_user(&email, PW).await;
    env.drain_events();
    let r = env
        .accounts
        .change_password(&subject, "not the password at all", PW2, &env.ctx())
        .await;
    assert!(matches!(r, Err(AccountError::InvalidCredentials)));
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_authentication_events WHERE event_type='PASSWORD_CHANGE' AND outcome='FAILURE' AND failure_reason='wrong_current_password' AND subject = ?", &[&subject]).await, 1);
    assert!(env.password_matches(env.user(&email).await.id, PW).await);
    assert!(env.drain_events().is_empty());
    env.deliver().await;
    assert!(
        env.mailer
            .to(&email)
            .iter()
            .all(|m| m.subject != "Your password was changed")
    );
}

#[tokio::test]
async fn policy_and_history_apply_to_changes() {
    let env = env!();
    let subject = env.active_user(&unique_email(), PW).await;
    assert_eq!(
        code(
            env.accounts
                .change_password(&subject, PW, "tiny", &env.ctx())
                .await
        ),
        "weak_password"
    );
    assert_eq!(
        code(
            env.accounts
                .change_password(&subject, PW, PW, &env.ctx())
                .await
        ),
        "password_reused"
    );
}

#[tokio::test]
async fn history_is_pruned_to_the_configured_size() {
    let env = env!();
    let email = unique_email();
    let subject = env.active_user(&email, PW).await;
    let mut current = PW.to_string();
    for i in 0..8 {
        let next = format!("rotating passphrase generation {i}");
        env.accounts
            .change_password(&subject, &current, &next, &env.ctx())
            .await
            .unwrap();
        current = next;
    }
    let uid = env.user(&email).await.id.to_string();
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_password_history WHERE user_id = ?",
            &[&uid]
        )
        .await,
        5
    );
    // a recent password is still refused ...
    assert_eq!(
        code(
            env.accounts
                .change_password(
                    &subject,
                    &current,
                    "rotating passphrase generation 5",
                    &env.ctx()
                )
                .await
        ),
        "password_reused"
    );
    // ... but the very first one has aged out of the history and may be used again
    env.accounts
        .change_password(&subject, &current, PW, &env.ctx())
        .await
        .unwrap();
}

#[tokio::test]
async fn a_smaller_configured_history_is_honoured() {
    let Some(env) = Env::with_config(&[("IAM_PASSWORD_HISTORY", "2")]).await else {
        return;
    };
    let email = unique_email();
    let subject = env.active_user(&email, PW).await;
    env.accounts
        .change_password(&subject, PW, "second long passphrase here", &env.ctx())
        .await
        .unwrap();
    env.accounts
        .change_password(
            &subject,
            "second long passphrase here",
            "third long passphrase here",
            &env.ctx(),
        )
        .await
        .unwrap();
    assert_eq!(
        env.count("SELECT COUNT(*) FROM iam_password_history", &[])
            .await,
        2
    );
    env.accounts
        .change_password(&subject, "third long passphrase here", PW, &env.ctx())
        .await
        .unwrap();
}

#[tokio::test]
async fn inactive_accounts_unknown_subjects_and_accounts_without_a_password_cannot_change() {
    let env = env!();
    let subject = env.active_user(&unique_email(), PW).await;
    env.accounts
        .deactivate(None, &subject, "x", &env.ctx())
        .await
        .unwrap();
    assert!(matches!(
        env.accounts
            .change_password(&subject, PW, PW2, &env.ctx())
            .await,
        Err(AccountError::InvalidCredentials)
    ));
    assert!(matches!(
        env.accounts
            .change_password("00000000-0000-4000-8000-000000000000", PW, PW2, &env.ctx())
            .await,
        Err(AccountError::NotFound)
    ));
    let email = unique_email();
    let other = iam_core::tokens::new_subject();
    env.exec("INSERT INTO iam_users (subject, email, email_normalized, status, email_verified) VALUES (?, ?, ?, 'ACTIVE', 1)", &[&other, &email, &email]).await;
    assert!(matches!(
        env.accounts
            .change_password(&other, PW, PW2, &env.ctx())
            .await,
        Err(AccountError::InvalidCredentials)
    ));
}

#[tokio::test]
async fn an_administrator_can_force_a_reset_which_flags_the_credential_and_mails_a_link() {
    let env = env!();
    let email = unique_email();
    let subject = env.active_user(&email, PW).await;
    let admin = env.active_user(&unique_email(), PW).await;
    let uid = env.user(&email).await.id.to_string();

    env.accounts
        .force_password_reset(&admin, &subject, &env.ctx())
        .await
        .unwrap();

    assert_eq!(env.count("SELECT COUNT(*) FROM iam_user_credentials WHERE user_id = ? AND must_change_password = 1", &[&uid]).await, 1);
    assert_eq!(env.latest_mail(&email).await.subject, "Reset your password");
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_audit_logs WHERE action='user.password.force_reset' AND actor_subject = ? AND target_id = ?", &[&admin, &subject]).await, 1);
    // completing the reset clears the flag
    env.accounts
        .complete_password_reset(&token_in(&env.latest_mail(&email).await), PW2, &env.ctx())
        .await
        .unwrap();
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_user_credentials WHERE user_id = ? AND must_change_password = 0", &[&uid]).await, 1);
}

#[tokio::test]
async fn a_forced_reset_needs_an_active_known_account_and_leaves_no_trace_when_refused() {
    let env = env!();
    let admin = env.active_user(&unique_email(), PW).await;
    let subject = env.active_user(&unique_email(), PW).await;
    env.accounts
        .suspend(Some(&admin), &subject, "x", &env.ctx())
        .await
        .unwrap();
    assert_eq!(
        code(
            env.accounts
                .force_password_reset(&admin, &subject, &env.ctx())
                .await
        ),
        "account_not_active"
    );
    assert!(matches!(
        env.accounts
            .force_password_reset(&admin, "00000000-0000-4000-8000-000000000000", &env.ctx())
            .await,
        Err(AccountError::NotFound)
    ));
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_audit_logs WHERE action='user.password.force_reset'",
            &[]
        )
        .await,
        0
    );
}
