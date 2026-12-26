//! Confirming an e-mail address with a six-digit code.

mod accounts_common;

use accounts_common::*;
use chrono::Duration;
use iam_server::accounts::{AccountError, CODES_PER_HOUR, MAX_GUESSES, VerifiedUser};

macro_rules! env {
    () => {
        match Env::new().await {
            Some(e) => e,
            None => return,
        }
    };
}

fn refused(r: Result<VerifiedUser, AccountError>) -> bool {
    matches!(r, Err(AccountError::InvalidCode))
}

async fn verify(env: &Env, challenge: &str, code: &str) -> Result<VerifiedUser, AccountError> {
    env.accounts
        .verify_email_code(challenge, code, &env.ctx())
        .await
}

#[tokio::test]
async fn the_right_code_activates_the_account_exactly_once() {
    let env = env!();
    let email = unique_email();
    let (challenge, code) = env.registered(&email, PW).await;
    assert_eq!(code.len(), 6);
    let spaced = format!(" {} {} ", &code[..3], &code[3..]);

    let user = verify(&env, &challenge, &spaced).await.unwrap();

    let u = env.user(&email).await;
    assert_eq!(user.subject, u.subject);
    assert_eq!(u.status, "ACTIVE");
    assert!(u.email_verified);
    assert_eq!(u.authz_version, 1);
    assert!(u.tokens_valid_after.is_none());
    assert!(refused(verify(&env, &challenge, &code).await), "used once");
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_authentication_events WHERE event_type='EMAIL_VERIFICATION' AND outcome='SUCCESS' AND subject = ?", &[&u.subject]).await, 1);
    // neither the challenge nor the code rests in the database in a readable form
    env.assert_nowhere_in_database(&[&challenge, PW]).await;
    let stored = env
        .text("SELECT code_hash FROM iam_email_verifications", &[])
        .await;
    assert!(stored.len() >= 32 && stored != code);
}

#[tokio::test]
async fn a_code_expires_after_ten_minutes() {
    let env = env!();
    let (challenge, code) = env.registered(&unique_email(), PW).await;
    env.clock.advance(Duration::minutes(11));
    assert!(refused(verify(&env, &challenge, &code).await));

    let (challenge, code) = env.registered(&unique_email(), PW).await;
    env.clock.advance(Duration::minutes(9));
    assert!(verify(&env, &challenge, &code).await.is_ok());
}

#[tokio::test]
async fn after_too_many_wrong_guesses_even_the_right_code_is_refused() {
    let env = env!();
    let email = unique_email();
    let (challenge, code) = env.registered(&email, PW).await;
    for _ in 0..MAX_GUESSES {
        assert!(refused(verify(&env, &challenge, &wrong(&code)).await));
    }
    assert!(refused(verify(&env, &challenge, &code).await));
    assert_eq!(env.user(&email).await.status, "PENDING_VERIFICATION");
}

#[tokio::test]
async fn the_code_is_useless_without_the_challenge_of_the_browser_that_registered() {
    let env = env!();
    // an attacker registers the victim's address: the attacker holds a challenge, the victim gets the code
    let victim = unique_email();
    let (attackers_challenge, _) = env
        .registered(&victim, "attacker controlled passphrase")
        .await;
    // the victim then registers for themselves: the latest password wins and the attacker's challenge is dead
    let (challenge, code) = env.registered(&victim, PW).await;
    assert!(refused(verify(&env, &attackers_challenge, &code).await));
    let user = verify(&env, &challenge, &code).await.unwrap();
    assert!(env.password_matches(user.user_id, PW).await);
}

#[tokio::test]
async fn a_new_code_replaces_the_old_one_and_keeps_the_same_page_working() {
    let env = env!();
    let email = unique_email();
    let (challenge, first) = env.registered(&email, PW).await;
    // too soon: nothing is sent
    let before = env.mailer.count_to(&email);
    env.accounts
        .resend_code(&challenge, &env.ctx())
        .await
        .unwrap();
    env.deliver().await;
    assert_eq!(env.mailer.count_to(&email), before);

    env.clock.advance(Duration::seconds(61));
    env.accounts
        .resend_code(&challenge, &env.ctx())
        .await
        .unwrap();
    let second = code_in(&env.latest_mail(&email).await);
    if first != second {
        assert!(refused(verify(&env, &challenge, &first).await));
    }
    assert!(verify(&env, &challenge, &second).await.is_ok());
}

#[tokio::test]
async fn the_number_of_codes_per_hour_is_limited_and_a_limited_registration_changes_nothing() {
    let env = env!();
    let email = unique_email();
    let mut last = env.registered(&email, PW).await;
    for _ in 1..CODES_PER_HOUR {
        last = env.registered(&email, PW).await;
    }
    let mails = env.mailer.count_to(&email);
    let extra = env
        .accounts
        .register(env.request(&email, PW2), &env.ctx())
        .await
        .unwrap();
    env.deliver().await;
    assert_eq!(env.mailer.count_to(&email), mails);
    assert!(refused(verify(&env, &extra, &last.1).await));
    // the earlier page still works, with the earlier password
    let user = verify(&env, &last.0, &last.1).await.unwrap();
    assert!(env.password_matches(user.user_id, PW).await);
}

#[tokio::test]
async fn an_address_that_already_has_an_account_gets_a_challenge_that_leads_nowhere() {
    let env = env!();
    let email = unique_email();
    env.active_user(&email, PW).await;
    let challenge = env
        .accounts
        .register(env.request(&email, PW2), &env.ctx())
        .await
        .unwrap();
    assert_eq!(challenge.len(), 43);
    env.deliver().await;
    let before = env.mailer.count_to(&email);
    env.accounts
        .resend_code(&challenge, &env.ctx())
        .await
        .unwrap();
    env.deliver().await;
    assert_eq!(env.mailer.count_to(&email), before);
    assert!(refused(verify(&env, &challenge, "000000").await));
}

#[tokio::test]
async fn nonsense_is_refused_with_one_message() {
    let env = env!();
    let (challenge, code) = env.registered(&unique_email(), PW).await;
    for (c, k) in [
        ("", code.as_str()),
        ("' OR '1'='1' --", code.as_str()),
        (challenge.as_str(), ""),
        (challenge.as_str(), "12345"),
        (challenge.as_str(), "abcdef"),
        (&"A".repeat(43), code.as_str()),
    ] {
        let err = verify(&env, c, k).await.unwrap_err();
        assert_eq!(err.to_string(), "That code is wrong or has expired.");
    }
    assert!(verify(&env, &challenge, &code).await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_submits_activate_once() {
    let env = env!();
    let email = unique_email();
    let (challenge, code) = env.registered(&email, PW).await;
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let (accounts, challenge, code, ctx) = (
            env.accounts.clone(),
            challenge.clone(),
            code.clone(),
            env.ctx(),
        );
        tasks.push(tokio::spawn(async move {
            accounts.verify_email_code(&challenge, &code, &ctx).await
        }));
    }
    let mut ok = 0;
    for t in tasks {
        ok += u32::from(t.await.unwrap().is_ok());
    }
    assert_eq!(ok, 1);
    assert_eq!(env.user(&email).await.authz_version, 1);
}

#[tokio::test]
async fn another_purpose_another_address_or_a_deleted_account_is_refused() {
    let env = env!();
    let email = unique_email();
    let (challenge, code) = env.registered(&email, PW).await;
    env.exec(
        "UPDATE iam_email_verifications SET purpose = 'EMAIL_CHANGE'",
        &[],
    )
    .await;
    assert!(refused(verify(&env, &challenge, &code).await));
    env.exec(
        "UPDATE iam_email_verifications SET purpose = 'REGISTRATION', email = 'someone.else@example.com'",
        &[],
    )
    .await;
    assert!(refused(verify(&env, &challenge, &code).await));
    let subject = env.user(&email).await.subject;
    env.accounts
        .delete(None, &subject, &env.ctx())
        .await
        .unwrap();
    assert!(refused(verify(&env, &challenge, &code).await));
    assert_eq!(env.user_by_subject(&subject).await.status, "DELETED");
}
