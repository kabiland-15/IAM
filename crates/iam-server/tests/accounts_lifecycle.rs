//! Ported from the Java `UserLifecycleServiceTest`.

mod accounts_common;

use accounts_common::*;
use iam_server::accounts::{AccountError, AccountEvent, UserStatus};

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
async fn suspending_invalidates_tokens_bumps_the_authorization_version_and_leaves_an_audit_trail() {
    let mut env = env!();
    let email = unique_email();
    let subject = env.active_user(&email, PW).await;
    let admin = env.active_user(&unique_email(), PW).await;
    let before = env.user(&email).await;
    env.drain_events();

    env.accounts
        .suspend(Some(&admin), &subject, "fraud review", &env.ctx())
        .await
        .unwrap();

    let u = env.user(&email).await;
    assert_eq!(u.status, "SUSPENDED");
    assert_eq!(u.status_reason.as_deref(), Some("fraud review"));
    assert!(u.tokens_valid_after.is_some());
    assert_eq!(u.authz_version, before.authz_version + 1);
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_audit_logs WHERE action='user.status.suspended' AND actor_subject = ? AND target_id = ? AND ip_address = '203.0.113.9' AND tenant_id = 1", &[&admin, &subject]).await, 1);
    let details = env
        .text(
            "SELECT CAST(details AS CHAR) FROM iam_audit_logs WHERE action='user.status.suspended'",
            &[],
        )
        .await;
    let v: serde_json::Value = serde_json::from_str(&details).unwrap();
    assert_eq!(
        (v["from"].as_str(), v["to"].as_str(), v["reason"].as_str()),
        (Some("ACTIVE"), Some("SUSPENDED"), Some("fraud review"))
    );
    assert_eq!(
        env.drain_events(),
        vec![AccountEvent::UserStatusChanged {
            user_id: u.id,
            subject: subject.clone(),
            from: UserStatus::Active,
            to: UserStatus::Suspended,
            reason: "fraud review".into(),
            actor: Some(admin.clone())
        }]
    );
}

#[tokio::test]
async fn reactivation_restores_access_but_does_not_revalidate_older_tokens() {
    let env = env!();
    let email = unique_email();
    let subject = env.active_user(&email, PW).await;
    let admin = env.active_user(&unique_email(), PW).await;
    env.accounts
        .suspend(Some(&admin), &subject, "x", &env.ctx())
        .await
        .unwrap();
    let suspended = env.user(&email).await;
    env.clock.advance(chrono::Duration::minutes(5));
    env.accounts
        .reactivate(Some(&admin), &subject, &env.ctx())
        .await
        .unwrap();
    let u = env.user(&email).await;
    assert_eq!(u.status, "ACTIVE");
    assert_eq!(u.status_reason.as_deref(), Some("reactivated"));
    assert_eq!(
        u.tokens_valid_after, suspended.tokens_valid_after,
        "the watermark stays where the suspension put it"
    );
    assert_eq!(u.authz_version, suspended.authz_version + 1);
}

#[tokio::test]
async fn administrators_cannot_lock_themselves_out() {
    let env = env!();
    let me = env.active_user(&unique_email(), PW).await;
    assert_eq!(
        code(
            env.accounts
                .suspend(Some(&me), &me, "oops", &env.ctx())
                .await
        ),
        "cannot_modify_self"
    );
    assert_eq!(
        code(
            env.accounts
                .deactivate(Some(&me), &me, "oops", &env.ctx())
                .await
        ),
        "cannot_modify_self"
    );
    assert_eq!(
        code(env.accounts.delete(Some(&me), &me, &env.ctx()).await),
        "cannot_modify_self"
    );
    assert_eq!(env.user_by_subject(&me).await.status, "ACTIVE");
    // the self-service operations are the way
    env.accounts.deactivate_self(&me, &env.ctx()).await.unwrap();
    assert_eq!(env.user_by_subject(&me).await.status, "DEACTIVATED");
}

#[tokio::test]
async fn illegal_transitions_are_rejected() {
    let env = env!();
    let admin = env.active_user(&unique_email(), PW).await;
    let email = unique_email();
    env.accounts
        .register(env.request(&email, PW), &env.ctx())
        .await
        .unwrap();
    let pending = env.user(&email).await.subject;
    assert_eq!(
        code(
            env.accounts
                .reactivate(Some(&admin), &pending, &env.ctx())
                .await
        ),
        "verification_required"
    );
    assert_eq!(
        code(
            env.accounts
                .suspend(Some(&admin), &pending, "x", &env.ctx())
                .await
        ),
        "illegal_transition"
    );
    let subject = env.active_user(&unique_email(), PW).await;
    assert_eq!(
        code(
            env.accounts
                .reactivate(Some(&admin), &subject, &env.ctx())
                .await
        ),
        "illegal_transition",
        "ACTIVE -> ACTIVE"
    );
    env.accounts
        .delete(Some(&admin), &subject, &env.ctx())
        .await
        .unwrap();
    assert_eq!(
        code(
            env.accounts
                .reactivate(Some(&admin), &subject, &env.ctx())
                .await
        ),
        "illegal_transition",
        "DELETED is terminal"
    );
    assert_eq!(
        code(
            env.accounts
                .suspend(Some(&admin), &subject, "x", &env.ctx())
                .await
        ),
        "illegal_transition"
    );
    assert!(matches!(
        env.accounts
            .suspend(
                Some(&admin),
                "00000000-0000-4000-8000-000000000000",
                "x",
                &env.ctx()
            )
            .await,
        Err(AccountError::NotFound)
    ));
}

/// One row in every table the tombstone must empty. Returns the user's id.
async fn give_the_user_everything(env: &Env, user_id: u64) {
    let u = user_id.to_string();
    for sql in [
        "INSERT INTO iam_user_roles (user_id, role_id) SELECT ?, r.id FROM iam_roles r JOIN iam_applications a ON a.id = r.application_id WHERE a.app_key = 'iam' AND r.role_key = 'IAM_AUDITOR'",
        "INSERT INTO iam_user_app_access (user_id, application_id) SELECT ?, id FROM iam_applications WHERE app_key = 'iam'",
        "INSERT INTO iam_groups (group_key, name) VALUES ('g-tomb', 'g')",
        "INSERT INTO iam_group_members (group_id, user_id) SELECT id, ? FROM iam_groups WHERE group_key = 'g-tomb'",
        "INSERT INTO iam_resource_permissions (user_id, application_id, permission_id, resource_type, resource_id) SELECT ?, application_id, id, 'user', 'r1' FROM iam_permissions WHERE permission_key = 'iam.user.read'",
        "INSERT INTO iam_oauth_clients (application_id, client_id, client_name, client_type, token_endpoint_auth_method, require_pkce) SELECT id, 'c-tomb', 'c', 'PUBLIC', 'none', 1 FROM iam_applications WHERE app_key = 'iam'",
        "INSERT INTO iam_oauth_consents (user_id, client_pk, scopes) SELECT ?, id, 'openid' FROM iam_oauth_clients WHERE client_id = 'c-tomb'",
        "INSERT INTO iam_mfa_factors (user_id, factor_type, secret_ciphertext, kek_id) VALUES (?, 'TOTP', X'00', 'k')",
        "INSERT INTO iam_mfa_recovery_codes (user_id, code_hmac) VALUES (?, REPEAT('a', 64))",
        "INSERT INTO iam_identity_providers (provider_key, display_name, issuer_uri, client_id) VALUES ('tomb-idp', 'x', 'https://idp.example', 'cid')",
        "INSERT INTO iam_external_identities (user_id, identity_provider_id, provider_subject) SELECT ?, id, 'sub-1' FROM iam_identity_providers WHERE provider_key = 'tomb-idp'",
        "INSERT INTO iam_account_link_requests (user_id, identity_provider_id, provider_subject, token_hash, expires_at) SELECT ?, id, 'sub-2', REPEAT('b', 64), NOW(6) + INTERVAL 1 DAY FROM iam_identity_providers WHERE provider_key = 'tomb-idp'",
    ] {
        if sql.contains('?') {
            env.exec(sql, &[&u]).await;
        } else {
            env.exec(sql, &[]).await;
        }
    }
}

const OWNED: [&str; 14] = [
    "iam_user_credentials",
    "iam_user_profiles",
    "iam_password_history",
    "iam_email_verifications",
    "iam_password_resets",
    "iam_user_roles",
    "iam_group_members",
    "iam_user_app_access",
    "iam_resource_permissions",
    "iam_oauth_consents",
    "iam_mfa_recovery_codes",
    "iam_mfa_factors",
    "iam_external_identities",
    "iam_account_link_requests",
];

#[tokio::test]
async fn deletion_is_a_tombstone_that_removes_personal_data_access_and_credentials_but_keeps_the_subject()
 {
    let env = env!();
    let email = unique_email();
    let subject = env.active_user(&email, PW).await;
    let admin = env.active_user(&unique_email(), PW).await;
    let uid = env.user(&email).await.id;
    env.accounts
        .request_password_reset(&email, &env.ctx())
        .await
        .unwrap(); // an open reset link
    give_the_user_everything(&env, uid).await;
    env.accounts
        .update_own_profile(
            &subject,
            iam_server::accounts::ProfileUpdate {
                phone_number: Some("+4915112345678".into()),
                ..Default::default()
            },
            &env.ctx(),
        )
        .await
        .unwrap();
    for table in OWNED {
        assert!(
            env.count(
                &format!("SELECT COUNT(*) FROM {table} WHERE user_id = ?"),
                &[&uid.to_string()]
            )
            .await
                >= 1,
            "the test must start with a row in {table}"
        );
    }
    assert!(
        env.count(
            "SELECT COUNT(*) FROM iam_outbox_messages WHERE destination = ?",
            &[&email]
        )
        .await
            >= 1
    );

    env.accounts
        .delete(Some(&admin), &subject, &env.ctx())
        .await
        .unwrap();

    let u = env.user_by_subject(&subject).await;
    assert_eq!(u.id, uid);
    assert_eq!(u.status, "DELETED");
    assert!(u.deleted_at.is_some());
    assert_eq!(u.email, format!("deleted+{subject}@deleted.invalid"));
    assert_eq!(u.email_normalized, u.email);
    assert!(!u.email.contains(&email));
    assert_eq!(u.phone_number, None);
    assert!(!u.phone_verified);
    assert!(u.tokens_valid_after.is_some());
    for table in OWNED {
        assert_eq!(
            env.count(
                &format!("SELECT COUNT(*) FROM {table} WHERE user_id = ?"),
                &[&uid.to_string()]
            )
            .await,
            0,
            "{table}"
        );
    }
    // the roles / permissions / applications themselves are not the user's: untouched
    assert!(
        env.count("SELECT COUNT(*) FROM iam_roles", &[]).await > 0
            && env
                .count(
                    "SELECT COUNT(*) FROM iam_groups WHERE group_key = 'g-tomb'",
                    &[]
                )
                .await
                == 1
    );
    // the address left the database with the account: not in a profile, a mail destination, a verification, anywhere
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_outbox_messages WHERE destination = ?",
            &[&email]
        )
        .await,
        0
    );
    env.assert_nowhere_in_database(&[&email]).await;
    // the audit trail stays attributable by subject
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_audit_logs WHERE action='user.status.deleted' AND target_id = ?", &[&subject]).await, 1);
}

#[tokio::test]
async fn deleting_clears_only_the_deleted_accounts_mail_not_another_users_or_other_message_types() {
    let env = env!();
    let (a, b) = (unique_email(), unique_email());
    let subject_a = env.active_user(&a, PW).await;
    env.active_user(&b, PW).await;
    env.exec("INSERT INTO iam_outbox_messages (message_type, destination, status, next_attempt_at) VALUES ('WEBHOOK', ?, 'PENDING', NOW(6))", &[&a]).await;
    env.accounts
        .delete(None, &subject_a, &env.ctx())
        .await
        .unwrap();
    assert!(
        env.count(
            "SELECT COUNT(*) FROM iam_outbox_messages WHERE destination = ?",
            &[&b]
        )
        .await
            >= 1
    );
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_outbox_messages WHERE message_type = 'WEBHOOK'",
            &[]
        )
        .await,
        1
    );
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_outbox_messages WHERE message_type = 'EMAIL' AND destination = ?", &[&a]).await, 0);
}

#[tokio::test]
async fn a_deleted_address_can_register_again_as_a_brand_new_account() {
    let env = env!();
    let email = unique_email();
    let admin = env.active_user(&unique_email(), PW).await;
    let old_subject = env.active_user(&email, PW).await;
    env.accounts
        .delete(Some(&admin), &old_subject, &env.ctx())
        .await
        .unwrap();
    let new_subject = env.active_user(&email, PW2).await;
    assert_ne!(new_subject, old_subject);
    assert_eq!(env.user(&email).await.status, "ACTIVE");
    assert_eq!(env.user_by_subject(&old_subject).await.status, "DELETED");
    assert!(env.password_matches(env.user(&email).await.id, PW2).await);
}

#[tokio::test]
async fn self_service_deactivation_and_deletion() {
    let env = env!();
    let email = unique_email();
    let subject = env.active_user(&email, PW).await;
    let admin = env.active_user(&unique_email(), PW).await;
    assert!(matches!(
        env.accounts
            .delete_self(&subject, Some("wrong wrong wrong wrong"), &env.ctx())
            .await,
        Err(AccountError::InvalidCredentials)
    ));
    assert!(matches!(
        env.accounts.delete_self(&subject, None, &env.ctx()).await,
        Err(AccountError::InvalidCredentials)
    ));
    assert_eq!(env.user(&email).await.status, "ACTIVE");
    env.accounts
        .deactivate_self(&subject, &env.ctx())
        .await
        .unwrap();
    assert_eq!(env.user(&email).await.status, "DEACTIVATED");
    env.accounts
        .reactivate(Some(&admin), &subject, &env.ctx())
        .await
        .unwrap();
    env.accounts
        .delete_self(&subject, Some(PW), &env.ctx())
        .await
        .unwrap();
    assert_eq!(env.user_by_subject(&subject).await.status, "DELETED");
    assert_eq!(
        env.text(
            "SELECT status_reason FROM iam_users WHERE subject = ?",
            &[&subject]
        )
        .await,
        "self_deleted"
    );
    assert!(matches!(
        env.accounts
            .delete_self("00000000-0000-4000-8000-000000000000", None, &env.ctx())
            .await,
        Err(AccountError::NotFound)
    ));
}

#[tokio::test]
async fn an_account_without_a_password_can_delete_itself_without_one() {
    let env = env!();
    let email = unique_email();
    let subject = iam_core::tokens::new_subject();
    env.exec("INSERT INTO iam_users (subject, email, email_normalized, status, email_verified) VALUES (?, ?, ?, 'ACTIVE', 1)", &[&subject, &email, &email]).await;
    env.accounts
        .delete_self(&subject, None, &env.ctx())
        .await
        .unwrap();
    assert_eq!(env.user_by_subject(&subject).await.status, "DELETED");
}

#[tokio::test]
async fn a_failed_change_leaves_no_audit_row_and_no_event_behind() {
    let mut env = env!();
    let admin = env.active_user(&unique_email(), PW).await;
    let subject = env.active_user(&unique_email(), PW).await;
    env.accounts
        .delete(Some(&admin), &subject, &env.ctx())
        .await
        .unwrap();
    let before = env
        .count(
            "SELECT COUNT(*) FROM iam_audit_logs WHERE target_id = ?",
            &[&subject],
        )
        .await;
    env.drain_events();
    assert_eq!(
        code(
            env.accounts
                .suspend(Some(&admin), &subject, "x", &env.ctx())
                .await
        ),
        "illegal_transition"
    );
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_audit_logs WHERE target_id = ?",
            &[&subject]
        )
        .await,
        before
    );
    assert!(
        env.drain_events().is_empty(),
        "a refused change publishes nothing"
    );
}

#[tokio::test]
async fn a_change_that_cannot_write_its_audit_row_rolls_back_and_publishes_nothing() {
    let mut env = env!();
    let subject = env.active_user(&unique_email(), PW).await;
    let before = env.user_by_subject(&subject).await;
    env.drain_events();
    // the audit table refuses the insert: the status change must not survive it (same-transaction guarantee)
    env.exec("ALTER TABLE iam_audit_logs ADD CONSTRAINT ck_test_no_suspend CHECK (action <> 'user.status.suspended')", &[]).await;
    let r = env.accounts.suspend(None, &subject, "x", &env.ctx()).await;
    assert!(matches!(r, Err(AccountError::Database(_))), "{r:?}");
    let after = env.user_by_subject(&subject).await;
    assert_eq!(
        (
            after.status.as_str(),
            after.authz_version,
            after.tokens_valid_after
        ),
        ("ACTIVE", before.authz_version, before.tokens_valid_after)
    );
    assert!(env.drain_events().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_changes_of_one_account_are_serialised_and_exactly_one_wins() {
    let env = env!();
    let subject = env.active_user(&unique_email(), PW).await;
    let before = env.user_by_subject(&subject).await.authz_version;
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(4));
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let (accounts, subject, ctx, barrier) = (
            env.accounts.clone(),
            subject.clone(),
            env.ctx(),
            barrier.clone(),
        );
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            accounts.suspend(None, &subject, "race", &ctx).await
        }));
    }
    let (mut ok, mut illegal) = (0, 0);
    for t in tasks {
        match t.await.unwrap() {
            Ok(()) => ok += 1,
            Err(e) if e.code() == Some("illegal_transition") => illegal += 1,
            Err(e) => panic!("{e:?}"),
        }
    }
    assert_eq!((ok, illegal), (1, 3));
    assert_eq!(
        env.user_by_subject(&subject).await.authz_version,
        before + 1
    );
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_audit_logs WHERE action='user.status.suspended' AND target_id = ?", &[&subject]).await, 1);
}

#[tokio::test]
async fn a_system_action_is_audited_as_the_system_and_the_reason_is_bounded() {
    let mut env = env!();
    let subject = env.active_user(&unique_email(), PW).await;
    env.drain_events();
    let reason = format!("line one\nline two {}", "r".repeat(400));
    env.accounts
        .suspend(None, &subject, &reason, &env.ctx())
        .await
        .unwrap();
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_audit_logs WHERE action='user.status.suspended' AND actor_type='SYSTEM' AND actor_subject IS NULL", &[]).await, 1);
    let stored = env
        .text(
            "SELECT status_reason FROM iam_users WHERE subject = ?",
            &[&subject],
        )
        .await;
    assert_eq!(stored.chars().count(), 255);
    assert!(!stored.contains('\n'));
    match env.drain_events().pop() {
        Some(AccountEvent::UserStatusChanged {
            actor: None,
            reason,
            ..
        }) => assert_eq!(reason, stored),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn pending_and_deactivated_accounts_can_be_deleted_and_deactivated_ones_reactivated() {
    let env = env!();
    let admin = env.active_user(&unique_email(), PW).await;
    let pending_email = unique_email();
    env.accounts
        .register(env.request(&pending_email, PW), &env.ctx())
        .await
        .unwrap();
    let pending = env.user(&pending_email).await.subject;
    env.accounts
        .delete(Some(&admin), &pending, &env.ctx())
        .await
        .unwrap();
    assert_eq!(env.user_by_subject(&pending).await.status, "DELETED");
    let subject = env.active_user(&unique_email(), PW).await;
    env.accounts
        .deactivate(Some(&admin), &subject, "left the company", &env.ctx())
        .await
        .unwrap();
    assert_eq!(env.user_by_subject(&subject).await.status, "DEACTIVATED");
    env.accounts
        .reactivate(Some(&admin), &subject, &env.ctx())
        .await
        .unwrap();
    assert_eq!(env.user_by_subject(&subject).await.status, "ACTIVE");
}
