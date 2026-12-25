//! Ported from the Java `OutboxDispatcherTest`, plus the cases the Rust edition added (guarded outcome, crash-poison, message
//! types, key rotation, the polling loop).

mod accounts_common;

use std::sync::Arc;

use accounts_common::*;
use async_trait::async_trait;
use chrono::Duration;
use iam_core::{IdentifierHasher, Keyring, ManualClock};
use iam_server::accounts::testing::RecordingMailer;
use iam_server::accounts::{AccountError, Accounts, MailError, Mailer};
use iam_server::config::config_from_map;
use iam_server::platform::Platform;

macro_rules! env {
    () => {
        match Env::with_config(&CFG).await {
            Some(e) => e,
            None => return,
        }
    };
}

const CFG: [(&str, &str); 5] = [
    ("IAM_OUTBOX_MAX_ATTEMPTS", "3"),
    ("IAM_OUTBOX_BACKOFF_SECONDS", "10"),
    ("IAM_OUTBOX_LEASE_SECONDS", "60"),
    ("IAM_OUTBOX_BATCH", "100"),
    ("IAM_OUTBOX_POLL_SECONDS", "1"),
];
const TOKEN: &str = "T0123456789012345678901234567890123456789ab";

/// The row an `enqueue` would write: sealed JSON, AAD = "EMAIL:<destination>".
async fn enqueue(env: &Env, to: &str) {
    enqueue_with(env, &env.platform, to).await;
}

async fn enqueue_with(env: &Env, platform: &Platform, to: &str) {
    let plain = serde_json::to_vec(&serde_json::json!({"subject": format!("Subject {to}"), "text": format!("Body with token={TOKEN}")})).unwrap();
    let sealed = platform
        .keyring
        .seal(&plain, format!("EMAIL:{to}").as_bytes());
    let now = env.clock_now();
    sqlx::query("INSERT INTO iam_outbox_messages (message_type, destination, payload_ciphertext, kek_id, status, next_attempt_at, created_at) VALUES ('EMAIL', ?, ?, ?, 'PENDING', ?, ?)")
        .bind(to)
        .bind(sealed.ciphertext)
        .bind(sealed.kek_id)
        .bind(now)
        .bind(now)
        .execute(&env.db.pool)
        .await
        .unwrap();
}

trait ClockNow {
    fn clock_now(&self) -> chrono::NaiveDateTime;
}

impl ClockNow for Env {
    fn clock_now(&self) -> chrono::NaiveDateTime {
        use iam_core::Clock;
        self.clock.now().naive_utc()
    }
}

#[derive(Debug, sqlx::FromRow)]
struct Row {
    status: String,
    attempts: u32,
    payload_ciphertext: Option<Vec<u8>>,
    kek_id: Option<String>,
    last_error: Option<String>,
    next_attempt_at: chrono::NaiveDateTime,
    sent_at: Option<chrono::NaiveDateTime>,
    locked_by: Option<String>,
    locked_until: Option<chrono::NaiveDateTime>,
}

async fn row(env: &Env, to: &str) -> Row {
    sqlx::query_as("SELECT status, attempts, payload_ciphertext, kek_id, last_error, next_attempt_at, sent_at, locked_by, locked_until FROM iam_outbox_messages WHERE destination = ?").bind(to).fetch_one(&env.db.pool).await.unwrap()
}

#[tokio::test]
async fn delivered_messages_are_marked_sent_and_their_payload_is_wiped() {
    let env = env!();
    let to = unique_email();
    enqueue(&env, &to).await;
    assert!(row(&env, &to).await.payload_ciphertext.is_some());
    assert_eq!(env.accounts.outbox().dispatch_due().await.unwrap(), 1);
    let sent = env.mailer.to(&to);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].subject, format!("Subject {to}"));
    assert!(sent[0].text.contains(&format!("token={TOKEN}")));
    let m = row(&env, &to).await;
    assert_eq!(m.status, "SENT");
    assert!(
        m.payload_ciphertext.is_none(),
        "a delivered one-time token must not stay in the database"
    );
    assert!(
        m.kek_id.is_none()
            && m.sent_at.is_some()
            && m.locked_by.is_none()
            && m.locked_until.is_none()
            && m.last_error.is_none()
    );
    assert_eq!(m.attempts, 1);
    assert_eq!(env.accounts.outbox().dispatch_due().await.unwrap(), 0);
    assert_eq!(env.mailer.to(&to).len(), 1, "never delivered twice");
    env.assert_nowhere_in_database(&[TOKEN]).await;
}

#[tokio::test]
async fn a_failed_send_is_retried_with_backoff_and_eventually_delivered() {
    let env = env!();
    let to = unique_email();
    enqueue(&env, &to).await;
    env.mailer.fail_next(2);
    env.deliver().await; // attempt 1 fails
    let m = row(&env, &to).await;
    assert_eq!((m.status.as_str(), m.attempts), ("PENDING", 1));
    let error = m.last_error.clone().unwrap();
    assert!(
        error.contains("delivery failed") && !error.contains(TOKEN),
        "{error}"
    );
    assert!(m.next_attempt_at > env.clock_now());
    assert!(
        m.locked_by.is_none() && m.payload_ciphertext.is_some(),
        "the payload stays until delivered or dead"
    );
    env.deliver().await;
    assert_eq!(
        row(&env, &to).await.attempts,
        1,
        "not retried before its back-off elapsed"
    );
    env.clock.advance(Duration::minutes(5));
    env.deliver().await; // attempt 2 consumes the second injected failure
    assert_eq!(row(&env, &to).await.attempts, 2);
    env.clock.advance(Duration::minutes(5));
    env.deliver().await; // attempt 3 succeeds
    assert_eq!(row(&env, &to).await.status, "SENT");
    assert_eq!(env.mailer.to(&to).len(), 1);
}

#[tokio::test]
async fn a_message_that_keeps_failing_becomes_dead_and_its_payload_is_dropped() {
    let env = env!();
    let to = unique_email();
    enqueue(&env, &to).await;
    env.mailer.fail_always(true);
    for _ in 0..3 {
        env.deliver().await;
        env.clock.advance(Duration::hours(2));
    }
    env.mailer.fail_always(false);
    let m = row(&env, &to).await;
    assert_eq!((m.status.as_str(), m.attempts), ("DEAD", 3));
    assert!(m.payload_ciphertext.is_none() && m.kek_id.is_none());
    assert!(!m.last_error.unwrap().contains(TOKEN));
    env.clock.advance(Duration::hours(2));
    env.deliver().await;
    assert!(
        env.mailer.to(&to).is_empty(),
        "a dead message is never sent"
    );
}

/// A mailer that takes a moment, so that concurrent dispatchers really overlap.
struct Slow(Arc<RecordingMailer>);

#[async_trait]
impl Mailer for Slow {
    async fn send(&self, to: &str, subject: &str, text: &str) -> Result<(), MailError> {
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        self.0.send(to, subject, text).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn several_workers_drain_the_queue_without_ever_sending_a_message_twice() {
    let Some(env) = Env::with_config(&[
        ("IAM_OUTBOX_BATCH", "5"),
        ("IAM_OUTBOX_LEASE_SECONDS", "120"),
    ])
    .await
    else {
        return;
    };
    let recorder = Arc::new(RecordingMailer::new());
    let accounts = Accounts::new(env.platform.clone(), Arc::new(Slow(recorder.clone())));
    let recipients: Vec<String> = (0..24).map(|_| unique_email()).collect();
    for to in &recipients {
        enqueue(&env, to).await;
    }
    let barrier = Arc::new(tokio::sync::Barrier::new(4));
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let (dispatcher, barrier) = (accounts.outbox(), barrier.clone());
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            let mut total = 0;
            for _ in 0..6 {
                total += dispatcher.dispatch_due().await.unwrap();
            }
            total
        }));
    }
    let mut delivered = 0;
    for t in tasks {
        delivered += t.await.unwrap();
    }
    assert_eq!(
        delivered, 24,
        "every message was claimed by exactly one worker"
    );
    for to in &recipients {
        assert_eq!(recorder.count_to(to), 1, "{to}");
    }
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_outbox_messages WHERE status = 'SENT' AND payload_ciphertext IS NULL", &[]).await, 24);
}

#[tokio::test]
async fn a_message_abandoned_by_a_crashed_worker_is_picked_up_again_after_its_lease_expires() {
    let env = env!();
    let to = unique_email();
    enqueue(&env, &to).await;
    // simulate: a worker claimed it, then died
    let lease = (env.clock_now() + Duration::minutes(1)).to_string();
    env.exec("UPDATE iam_outbox_messages SET status='PROCESSING', locked_by='dead-worker', locked_until=?, attempts=1", &[&lease]).await;
    env.deliver().await;
    assert!(env.mailer.to(&to).is_empty(), "still leased");
    env.clock.advance(Duration::minutes(2));
    env.deliver().await;
    assert_eq!(env.mailer.to(&to).len(), 1);
    let m = row(&env, &to).await;
    assert_eq!((m.status.as_str(), m.attempts), ("SENT", 2));
}

#[tokio::test]
async fn a_message_whose_worker_keeps_dying_is_abandoned_instead_of_retried_forever() {
    let env = env!();
    let to = unique_email();
    enqueue(&env, &to).await;
    let past = (env.clock_now() - Duration::minutes(1)).to_string();
    env.exec("UPDATE iam_outbox_messages SET status='PROCESSING', locked_by='dead-worker', locked_until=?, attempts=3", &[&past]).await;
    env.deliver().await;
    assert!(env.mailer.to(&to).is_empty());
    let m = row(&env, &to).await;
    assert_eq!(m.status, "DEAD");
    assert!(m.payload_ciphertext.is_none());
}

#[tokio::test]
async fn a_payload_moved_to_another_destination_cannot_be_decrypted_and_is_not_sent() {
    let env = env!();
    let (victim, attacker) = (unique_email(), unique_email());
    enqueue(&env, &victim).await;
    env.exec(
        "UPDATE iam_outbox_messages SET destination = ? WHERE destination = ?",
        &[&attacker, &victim],
    )
    .await; // database-level tampering
    env.deliver().await;
    assert!(env.mailer.to(&attacker).is_empty() && env.mailer.to(&victim).is_empty());
    let m = row(&env, &attacker).await;
    let error = m.last_error.unwrap();
    assert!(
        error.contains("processing failed") && !error.contains(TOKEN) && !error.contains("Body"),
        "{error}"
    );
    assert_eq!(m.status, "PENDING");
}

#[tokio::test]
async fn a_message_sealed_under_an_old_key_opens_while_that_key_is_still_in_the_keyring_and_not_after()
 {
    let env = env!();
    let (k1, k2) = ([1u8; 32], [2u8; 32]);
    let old = Keyring::new("kek-old", vec![("kek-old".into(), k1)]);
    let both = Keyring::new(
        "kek-new",
        vec![("kek-old".into(), k1), ("kek-new".into(), k2)],
    );
    let only_new = Keyring::new("kek-new", vec![("kek-new".into(), k2)]);
    let config = config_from_map(&[
        ("IAM_DATABASE_URL", &env.db.schema_url),
        ("IAM_ISSUER", "https://iam.test.example"),
        ("IAM_ARGON2_MEMORY_KIB", "2048"),
        ("IAM_ARGON2_ITERATIONS", "1"),
        ("IAM_MAIL", "off"),
    ])
    .unwrap();
    let clock = Arc::new(ManualClock::new());
    let ident = || IdentifierHasher::new(b"0123456789abcdef0123456789abcdef").unwrap();
    let old_platform = Platform::new(
        config.clone(),
        env.db.pool.clone(),
        clock.clone(),
        old,
        ident(),
    );
    let (rotated_to, rotated_away) = (unique_email(), unique_email());
    enqueue_with(&env, &old_platform, &rotated_to).await;
    enqueue_with(&env, &old_platform, &rotated_away).await;

    let mailer = Arc::new(RecordingMailer::new());
    let with_both = Accounts::new(
        Platform::new(
            config.clone(),
            env.db.pool.clone(),
            clock.clone(),
            both,
            ident(),
        ),
        mailer.clone(),
    );
    // only the first row is addressed to this pass: park the other
    env.exec("UPDATE iam_outbox_messages SET next_attempt_at = next_attempt_at + INTERVAL 1 DAY WHERE destination = ?", &[&rotated_away]).await;
    assert_eq!(with_both.outbox().dispatch_due().await.unwrap(), 1);
    assert_eq!(mailer.count_to(&rotated_to), 1);

    let with_new_only = Accounts::new(
        Platform::new(
            config,
            env.db.pool.clone(),
            clock.clone(),
            only_new,
            ident(),
        ),
        mailer.clone(),
    );
    clock.advance(Duration::days(2));
    assert_eq!(with_new_only.outbox().dispatch_due().await.unwrap(), 0);
    assert_eq!(mailer.count_to(&rotated_away), 0);
    assert!(
        row(&env, &rotated_away)
            .await
            .last_error
            .unwrap()
            .contains("processing failed")
    );
}

#[tokio::test]
async fn only_email_messages_are_claimed_other_types_belong_to_other_workers() {
    let env = env!();
    env.exec("INSERT INTO iam_outbox_messages (message_type, destination, status, next_attempt_at) VALUES ('WEBHOOK', 'https://app.example/hook', 'PENDING', NOW(6))", &[]).await;
    env.exec("INSERT INTO iam_outbox_messages (message_type, destination, status, next_attempt_at) VALUES ('BACKCHANNEL_LOGOUT', 'https://app.example/logout', 'PENDING', NOW(6))", &[]).await;
    env.deliver().await;
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_outbox_messages WHERE status = 'PENDING' AND attempts = 0 AND locked_by IS NULL", &[]).await, 2);
}

#[tokio::test]
async fn a_message_that_is_not_due_yet_is_left_alone() {
    let env = env!();
    let to = unique_email();
    enqueue(&env, &to).await;
    let later = (env.clock_now() + Duration::hours(1)).to_string();
    env.exec(
        "UPDATE iam_outbox_messages SET next_attempt_at = ?",
        &[&later],
    )
    .await;
    env.deliver().await;
    assert!(env.mailer.to(&to).is_empty());
    env.clock.advance(Duration::minutes(61));
    env.deliver().await;
    assert_eq!(env.mailer.to(&to).len(), 1);
}

#[tokio::test]
async fn every_sealed_payload_differs_even_for_identical_content_and_none_is_readable() {
    let env = env!();
    let to = unique_email();
    enqueue(&env, &to).await;
    enqueue(&env, &to).await;
    let payloads: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT payload_ciphertext FROM iam_outbox_messages WHERE destination = ? ORDER BY id",
    )
    .bind(&to)
    .fetch_all(&env.db.pool)
    .await
    .unwrap();
    assert_eq!(payloads.len(), 2);
    assert_ne!(payloads[0], payloads[1], "a random nonce per message");
    assert!(!String::from_utf8_lossy(&payloads[0]).contains("token="));
}

#[tokio::test]
async fn a_rolled_back_change_leaves_no_mail_and_no_link_behind() {
    let env = env!();
    let email = unique_email();
    let admin = env.active_user(&unique_email(), PW).await;
    let subject = env.active_user(&email, PW).await;
    env.deliver().await;
    let (mails, links) = (
        env.count("SELECT COUNT(*) FROM iam_outbox_messages", &[])
            .await,
        env.count("SELECT COUNT(*) FROM iam_password_resets", &[])
            .await,
    );
    // the audit insert fails AFTER the mail was queued: the whole transaction, mail included, must disappear
    env.exec("ALTER TABLE iam_audit_logs ADD CONSTRAINT ck_test_no_force CHECK (action <> 'user.password.force_reset')", &[]).await;
    let r = env
        .accounts
        .force_password_reset(&admin, &subject, &env.ctx())
        .await;
    assert!(matches!(r, Err(AccountError::Database(_))), "{r:?}");
    assert_eq!(
        env.count("SELECT COUNT(*) FROM iam_outbox_messages", &[])
            .await,
        mails
    );
    assert_eq!(
        env.count("SELECT COUNT(*) FROM iam_password_resets", &[])
            .await,
        links
    );
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_user_credentials WHERE must_change_password = 1",
            &[]
        )
        .await,
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_polling_loop_delivers_in_the_background_and_stops_on_request() {
    let env = env!();
    let to = unique_email();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let dispatcher = env.accounts.outbox();
    let handle = tokio::spawn(async move { dispatcher.run(stop_rx).await });
    enqueue(&env, &to).await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while env.mailer.count_to(&to) == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the loop did not deliver within 10 s"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    stop_tx.send(true).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), handle)
        .await
        .expect("the loop stops promptly")
        .unwrap();
    assert_eq!(env.mailer.count_to(&to), 1);
}

#[tokio::test]
async fn a_stop_signal_that_is_already_set_ends_the_loop_immediately() {
    let env = env!();
    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(true);
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        env.accounts.outbox().run(stop_rx),
    )
    .await
    .expect("returns at once");
}
