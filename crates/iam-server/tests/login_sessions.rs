mod common;

use chrono::Duration;
use common::*;
use iam_server::config::Argon2Settings;
use iam_server::hasher::PasswordHasher;
use iam_server::oauth::login::{Attempt, LoginError};

fn attempt<'a>(email: &'a str, password: &'a str, ip: &'a str) -> Attempt<'a> {
    Attempt {
        email,
        password,
        ip: Some(ip),
        user_agent: Some("tests"),
        request_id: Some("req-1"),
    }
}

#[tokio::test]
async fn every_way_of_failing_looks_the_same() {
    let w = world!();
    let (suspended, _) = w.add_player("susp@example.com", "Sam Suspended").await;
    sqlx::query("UPDATE iam_users SET status = 'SUSPENDED' WHERE id = ?")
        .bind(suspended)
        .execute(&w.db.pool)
        .await
        .unwrap();
    let (pending, _) = w.add_player("pend@example.com", "Pat Pending").await;
    sqlx::query("UPDATE iam_users SET status = 'PENDING_VERIFICATION' WHERE id = ?")
        .bind(pending)
        .execute(&w.db.pool)
        .await
        .unwrap();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    // a social-only account: no credential at all
    let social = sqlx::query("INSERT INTO iam_users (subject, email, email_normalized, email_verified, status) VALUES (?,?,?,1,'ACTIVE')").bind(iam_core::tokens::new_subject()).bind("social@example.com").bind("social@example.com").execute(&w.db.pool).await.unwrap().last_insert_id();
    let _ = social;
    for (email, pw) in [
        ("ada@example.com", "wrong wrong wrong wrong"),
        ("nobody@example.com", PASSWORD),
        ("susp@example.com", PASSWORD),
        ("pend@example.com", "wrong wrong wrong wrong"),
        ("social@example.com", PASSWORD),
        ("not an address", PASSWORD),
        ("", ""),
    ] {
        assert_eq!(
            w.login
                .authenticate(attempt(email, pw, "198.51.100.1"))
                .await
                .unwrap_err(),
            LoginError::Invalid,
            "{email:?}"
        );
    }
    // only the right password tells an unconfirmed account apart, so that the person can be sent a code
    assert!(matches!(
        w.login
            .authenticate(attempt("pend@example.com", PASSWORD, "198.51.100.1"))
            .await,
        Err(LoginError::Unverified { .. })
    ));
    assert!(
        w.login
            .authenticate(attempt("ADA@Example.com", PASSWORD, "198.51.100.1"))
            .await
            .is_ok(),
        "the address is case-insensitive"
    );
}

async fn five_failures(w: &World, round: u32) {
    for i in 0..5 {
        // different source addresses keep the per-address throttle out of the way: this tests the ACCOUNT lock
        assert_eq!(
            w.login
                .authenticate(attempt(
                    "ada@example.com",
                    "wrong wrong wrong wrong",
                    &format!("198.51.{round}.{i}")
                ))
                .await
                .unwrap_err(),
            LoginError::Invalid
        );
        if i < 4 {
            w.clock.advance(Duration::minutes(4));
        }
    }
}

#[tokio::test]
async fn five_wrong_passwords_lock_the_account_even_against_the_right_one_and_consecutive_locks_grow()
 {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    five_failures(&w, 100).await;
    assert_eq!(
        w.login
            .authenticate(attempt("ada@example.com", PASSWORD, "198.51.100.99"))
            .await
            .unwrap_err(),
        LoginError::Invalid,
        "locked: the right password is refused too"
    );
    let locked: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM iam_authentication_events WHERE event_type = 'ACCOUNT_LOCKED'",
    )
    .fetch_one(&w.db.pool)
    .await
    .unwrap();
    assert_eq!(locked, 1);

    // a second run of failures with no success in between: the lock doubles (1 minute, then 2)
    w.clock.advance(Duration::seconds(61));
    five_failures(&w, 101).await;
    w.clock.advance(Duration::seconds(61));
    assert_eq!(
        w.login
            .authenticate(attempt("ada@example.com", PASSWORD, "198.51.101.99"))
            .await
            .unwrap_err(),
        LoginError::Invalid,
        "still locked after one minute: this lock is two"
    );
    w.clock.advance(Duration::seconds(61));
    assert!(
        w.login
            .authenticate(attempt("ada@example.com", PASSWORD, "198.51.101.99"))
            .await
            .is_ok()
    );
    let (count, lockouts): (u32, u32) =
        sqlx::query_as("SELECT failed_attempts, lockout_count FROM iam_user_credentials")
            .fetch_one(&w.db.pool)
            .await
            .unwrap();
    assert_eq!(
        (count, lockouts),
        (0, 0),
        "a successful sign-in resets the counters"
    );
}

#[tokio::test]
async fn a_spray_against_one_identifier_or_from_one_address_is_throttled_before_any_hashing() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    // 10 failures for one identifier (known or not) from varying addresses
    for i in 0..10 {
        let _ = w
            .login
            .authenticate(attempt(
                "ghost@example.com",
                "guess number one",
                &format!("198.51.102.{i}"),
            ))
            .await;
    }
    match w
        .login
        .authenticate(attempt(
            "ghost@example.com",
            "guess number one",
            "198.51.102.200",
        ))
        .await
        .unwrap_err()
    {
        LoginError::RateLimited {
            retry_after_seconds,
        } => assert!((1..=900).contains(&retry_after_seconds)),
        other => panic!("{other:?}"),
    }
    // 40 failures from one address across many identifiers
    for i in 0..40 {
        let _ = w
            .login
            .authenticate(attempt(
                &format!("user{i}@example.com"),
                "common password 123",
                "198.51.103.7",
            ))
            .await;
    }
    assert!(
        matches!(
            w.login
                .authenticate(attempt("ada@example.com", PASSWORD, "198.51.103.7"))
                .await
                .unwrap_err(),
            LoginError::RateLimited { .. }
        ),
        "even the right password from a flooding address waits"
    );
    assert!(
        w.login
            .authenticate(attempt("ada@example.com", PASSWORD, "198.51.103.8"))
            .await
            .is_ok(),
        "other addresses are unaffected"
    );
    w.clock.advance(Duration::minutes(16));
    assert!(
        w.login
            .authenticate(attempt("ada@example.com", PASSWORD, "198.51.103.7"))
            .await
            .is_ok(),
        "the window slides"
    );
}

#[tokio::test]
async fn failures_are_recorded_without_the_typed_address_or_password() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let _ = w
        .login
        .authenticate(attempt(
            "ghost@example.com",
            "my secret guess 123",
            "198.51.104.1",
        ))
        .await;
    let _ = w
        .login
        .authenticate(attempt(
            "ada@example.com",
            "another secret guess",
            "198.51.104.1",
        ))
        .await;
    let rows: Vec<(String, Option<String>, Option<String>, Option<String>)> = sqlx::query_as("SELECT outcome, failure_reason, login_identifier_hmac, CAST(details AS CHAR) FROM iam_authentication_events WHERE event_type = 'LOGIN'").fetch_all(&w.db.pool).await.unwrap();
    assert_eq!(rows.len(), 2);
    let reasons: Vec<_> = rows.iter().map(|r| r.1.clone().unwrap()).collect();
    assert!(
        reasons.contains(&"unknown_user_or_no_password".to_string())
            && reasons.contains(&"bad_password".to_string())
    );
    for (_, _, hmac, details) in &rows {
        assert_eq!(hmac.as_ref().unwrap().len(), 64);
        assert!(details.is_none());
    }
    let everything: String = sqlx::query_scalar("SELECT CAST(GROUP_CONCAT(CONCAT_WS('|', COALESCE(login_identifier_hmac,''), COALESCE(failure_reason,''), COALESCE(user_agent,''), COALESCE(CAST(details AS CHAR),''))) AS CHAR) FROM iam_authentication_events").fetch_one(&w.db.pool).await.unwrap();
    assert!(!everything.contains("ghost@") && !everything.contains("secret guess"));
}

#[tokio::test]
async fn a_stronger_password_policy_upgrades_the_stored_hash_at_the_next_sign_in() {
    let w = world!();
    let (id, _) = w.add_player("ada@example.com", "Ada Lovelace").await;
    let weak = PasswordHasher::new(&Argon2Settings {
        memory_kib: 1024,
        iterations: 1,
        parallelism: 1,
        max_concurrent: 2,
        acquire_timeout: std::time::Duration::from_secs(5),
        policy_version: 1,
    });
    let old = weak.hash(PASSWORD).await.unwrap();
    sqlx::query("UPDATE iam_user_credentials SET password_hash = ? WHERE user_id = ?")
        .bind(&old)
        .bind(id)
        .execute(&w.db.pool)
        .await
        .unwrap();
    assert!(old.contains("m=1024"));
    w.sign_in("ada@example.com", PASSWORD).await.unwrap();
    let now: String =
        sqlx::query_scalar("SELECT password_hash FROM iam_user_credentials WHERE user_id = ?")
            .bind(id)
            .fetch_one(&w.db.pool)
            .await
            .unwrap();
    assert!(now.contains("m=2048"), "{now}");
    w.sign_in("ada@example.com", PASSWORD).await.unwrap();
}

#[tokio::test]
async fn a_session_is_found_by_its_cookie_stored_only_as_a_digest_and_ends_on_idle_and_absolute_limits()
 {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (cookie, session) = w.sign_in("ada@example.com", PASSWORD).await.unwrap();
    assert_ne!(
        cookie, session.sid,
        "the cookie value is not the public session id"
    );
    let stored: String = sqlx::query_scalar("SELECT token_hash FROM iam_sessions")
        .fetch_one(&w.db.pool)
        .await
        .unwrap();
    assert_eq!(stored, iam_core::tokens::sha256_hex(&cookie));
    assert!(w.sessions.find(&cookie).await.unwrap().is_some());
    for bad in ["", "short", &"x".repeat(43), &session.sid] {
        assert!(w.sessions.find(bad).await.unwrap().is_none(), "{bad:?}");
    }
    // idle: 8 hours without use
    w.clock.advance(Duration::hours(9));
    assert!(w.sessions.find(&cookie).await.unwrap().is_none());
    let (status, reason): (String, String) =
        sqlx::query_as("SELECT status, ended_reason FROM iam_sessions")
            .fetch_one(&w.db.pool)
            .await
            .unwrap();
    assert_eq!(
        (status.as_str(), reason.as_str()),
        ("EXPIRED", "IDLE_TIMEOUT")
    );

    // absolute: busy use does not extend it
    let (cookie, _) = w.sign_in("ada@example.com", PASSWORD).await.unwrap();
    for _ in 0..8 {
        w.clock.advance(Duration::hours(23));
        let _ = w.sessions.find(&cookie).await;
    }
    assert!(
        w.sessions.find(&cookie).await.unwrap().is_none(),
        "a session cannot be kept alive past 7 days"
    );
}

#[tokio::test]
async fn the_oldest_session_is_ended_when_the_limit_is_reached() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let mut cookies = Vec::new();
    for _ in 0..11 {
        cookies.push(w.sign_in("ada@example.com", PASSWORD).await.unwrap().0);
        w.clock.advance(Duration::seconds(1));
    }
    assert!(
        w.sessions.find(&cookies[0]).await.unwrap().is_none(),
        "the oldest is gone"
    );
    for c in &cookies[1..] {
        assert!(w.sessions.find(c).await.unwrap().is_some());
    }
    let reason: String =
        sqlx::query_scalar("SELECT ended_reason FROM iam_sessions WHERE status = 'REVOKED'")
            .fetch_one(&w.db.pool)
            .await
            .unwrap();
    assert_eq!(reason, "CONCURRENCY_LIMIT");
}

#[tokio::test]
async fn invalidating_a_persons_tokens_ends_their_older_sessions_but_not_a_new_sign_in() {
    let w = world!();
    let (id, _) = w.add_player("ada@example.com", "Ada Lovelace").await;
    let (old_cookie, _) = w.sign_in("ada@example.com", PASSWORD).await.unwrap();
    w.clock.advance(Duration::minutes(1));
    sqlx::query("UPDATE iam_users SET tokens_valid_after = ? WHERE id = ?")
        .bind(w.clock_now())
        .bind(id)
        .execute(&w.db.pool)
        .await
        .unwrap(); // what a password reset does
    w.clock.advance(Duration::seconds(1));
    assert!(w.sessions.find(&old_cookie).await.unwrap().is_none());
    let (new_cookie, _) = w.sign_in("ada@example.com", PASSWORD).await.unwrap();
    assert!(w.sessions.find(&new_cookie).await.unwrap().is_some());
}

#[tokio::test]
async fn signing_out_everywhere_ends_every_session_and_every_refresh_token() {
    let w = world!();
    let (id, _) = w.add_player("ada@example.com", "Ada Lovelace").await;
    let (c1, _, t1) = w.full_login("ada@example.com").await;
    let (c2, _, t2) = w.full_login("ada@example.com").await;
    assert_eq!(w.sessions.list_for_user(id).await.unwrap().len(), 2);
    assert_eq!(
        w.sessions
            .end_all_for_user(id, "SIGNED_OUT_EVERYWHERE", Some("ada"))
            .await
            .unwrap(),
        2
    );
    for c in [&c1, &c2] {
        assert!(w.sessions.find(c).await.unwrap().is_none());
    }
    for t in [&t1, &t2] {
        assert!(!w.oauth.introspect(&t.access_token, None).await.active);
        assert_eq!(
            w.refresh(t.refresh_token.as_ref().unwrap())
                .await
                .unwrap_err()
                .error,
            "invalid_grant"
        );
    }
    assert!(w.sessions.list_for_user(id).await.unwrap().is_empty());
}

#[tokio::test]
async fn the_sweeper_expires_and_deletes_old_sessions() {
    let w = world!();
    w.add_player("ada@example.com", "Ada Lovelace").await;
    let (_cookie, s) = w.sign_in("ada@example.com", PASSWORD).await.unwrap();
    w.clock.advance(Duration::days(8));
    let (expired, deleted) = w.sessions.sweep(Duration::days(90)).await.unwrap();
    assert_eq!((expired, deleted), (1, 0));
    w.clock.advance(Duration::days(91));
    let (_, deleted) = w.sessions.sweep(Duration::days(90)).await.unwrap();
    assert_eq!(deleted, 1);
    let _ = s;
}
