//! Transactional outbox for e-mail.
//!
//! The mail (which contains a raw one-time token) is written in the SAME transaction as the state change, encrypted with the KEK,
//! and wiped after delivery. A crash between "commit" and "send" can therefore neither lose the mail nor leave a clear-text token
//! in the database. Delivery is at-least-once: a worker that dies mid-send leaves a lease that expires, after which the message is
//! tried again.

use std::sync::Arc;

use chrono::Duration;
use rand::RngCore;
use rand::rngs::OsRng;
use sqlx::MySqlConnection;
use tokio::sync::watch;

use super::error::AccountError;
use super::mail::Mailer;
use super::templates::EmailContent;
use crate::config::OutboxSettings;
use crate::platform::Platform;

const MESSAGE_TYPE: &str = "EMAIL";

/// The ciphertext is bound to its destination: copying a payload onto a row with another address makes it fail to open, so a
/// database-level tamperer cannot redirect a reset link to a mailbox of their own.
fn aad(destination: &str) -> Vec<u8> {
    format!("{MESSAGE_TYPE}:{destination}").into_bytes()
}

/// Queues a mail on the CALLER'S transaction: a rolled-back change leaves no mail behind.
pub(crate) async fn enqueue_email(
    platform: &Platform,
    conn: &mut MySqlConnection,
    to: &str,
    content: &EmailContent,
) -> Result<(), AccountError> {
    let plain =
        serde_json::to_vec(&serde_json::json!({"subject": content.subject, "text": content.text}))
            .map_err(|_| AccountError::Internal("cannot encode a mail".into()))?;
    let sealed = platform.keyring.seal(&plain, &aad(to));
    let now = platform.clock.now().naive_utc();
    sqlx::query("INSERT INTO iam_outbox_messages (message_type, destination, payload_ciphertext, kek_id, status, next_attempt_at, created_at) VALUES (?,?,?,?,'PENDING',?,?)")
        .bind(MESSAGE_TYPE)
        .bind(to)
        .bind(sealed.ciphertext)
        .bind(sealed.kek_id)
        .bind(now)
        .bind(now)
        .execute(conn)
        .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct Claimed {
    id: u64,
    destination: String,
    payload_ciphertext: Option<Vec<u8>>,
    kek_id: Option<String>,
    /// Attempts BEFORE this claim.
    attempts: u32,
}

/// Exponential back-off with 10 % jitter: `base * 2^(attempts-1)`, capped at `max`. Jitter keeps a burst of failures from retrying
/// in lock-step against a recovering SMTP server.
pub fn backoff(cfg: &OutboxSettings, attempts: u32) -> Duration {
    let factor = 1u64 << attempts.saturating_sub(1).min(20);
    let base_ms = cfg.backoff_base.as_millis().min(i64::MAX as u128 / 2) as u64;
    let max_ms = cfg.backoff_max.as_millis().min(i64::MAX as u128 / 2) as u64;
    let d = base_ms.saturating_mul(factor).min(max_ms);
    let jitter = OsRng.next_u64() % (d / 10).max(1);
    Duration::milliseconds((d + jitter).min(i64::MAX as u64 / 2) as i64)
}

/// A worker that drains the outbox. Cheap to create and to clone; run as many as you like (several IAM instances may run one each).
#[derive(Clone)]
pub struct OutboxDispatcher {
    platform: Platform,
    mailer: Arc<dyn Mailer>,
    worker_id: String,
}

impl OutboxDispatcher {
    pub(crate) fn new(platform: Platform, mailer: Arc<dyn Mailer>) -> OutboxDispatcher {
        let mut id = [0u8; 4];
        OsRng.fill_bytes(&mut id);
        OutboxDispatcher {
            platform,
            mailer,
            worker_id: format!("iam-{}", iam_core::tokens::hex(&id)),
        }
    }

    /// One pass: claim due messages, send them, record the outcome. Returns the number DELIVERED in this pass.
    ///
    /// Claiming is a SHORT transaction with `FOR UPDATE SKIP LOCKED` (concurrent workers never pick the same row); the network call
    /// happens OUTSIDE any transaction; the outcome is recorded by a single guarded UPDATE.
    pub async fn dispatch_due(&self) -> Result<usize, AccountError> {
        Ok(self.pass().await?.1)
    }

    /// (claimed, delivered)
    async fn pass(&self) -> Result<(usize, usize), AccountError> {
        let cfg = &self.platform.config.outbox;
        let claimed = self.claim().await?;
        let claimed_count = claimed.len();
        let mut sent = 0;
        for m in claimed {
            let attempts = m.attempts + 1;
            let outcome = self.deliver(&m).await;
            let now = self.platform.clock.now();
            let pool = &self.platform.pool;
            match outcome {
                Ok(()) => {
                    // `locked_by = me`: if the lease expired and another worker took over, this is no longer our row to finish
                    let r = sqlx::query("UPDATE iam_outbox_messages SET status='SENT', sent_at=?, payload_ciphertext=NULL, kek_id=NULL, locked_by=NULL, locked_until=NULL, last_error=NULL WHERE id=? AND status='PROCESSING' AND locked_by=?")
                        .bind(now.naive_utc())
                        .bind(m.id)
                        .bind(&self.worker_id)
                        .execute(pool)
                        .await?;
                    if r.rows_affected() == 1 {
                        sent += 1;
                    }
                }
                Err(error) => {
                    let dead = attempts >= cfg.max_attempts;
                    let retry_at = now + backoff(cfg, attempts);
                    tracing::warn!(
                        "outbox message {} attempt {} failed ({}){}",
                        m.id,
                        attempts,
                        error,
                        if dead { ", giving up" } else { "" }
                    );
                    // a dead message loses its payload: it holds a one-time token nobody can use any more
                    sqlx::query("UPDATE iam_outbox_messages SET status=?, next_attempt_at=?, last_error=?, locked_by=NULL, locked_until=NULL, payload_ciphertext=IF(?, NULL, payload_ciphertext), kek_id=IF(?, NULL, kek_id) WHERE id=? AND status='PROCESSING' AND locked_by=?")
                        .bind(if dead { "DEAD" } else { "PENDING" })
                        .bind(retry_at.naive_utc())
                        .bind(error)
                        .bind(dead)
                        .bind(dead)
                        .bind(m.id)
                        .bind(&self.worker_id)
                        .execute(pool)
                        .await?;
                }
            }
        }
        Ok((claimed_count, sent))
    }

    async fn claim(&self) -> Result<Vec<Claimed>, AccountError> {
        let cfg = &self.platform.config.outbox;
        let now = self.platform.clock.now().naive_utc();
        let lease_until = (self.platform.clock.now()
            + Duration::milliseconds(cfg.lease.as_millis().min(i64::MAX as u128 / 2) as i64))
        .naive_utc();
        let mut tx = self.platform.pool.begin().await?;
        let due: Vec<Claimed> = sqlx::query_as("SELECT id, destination, payload_ciphertext, kek_id, attempts FROM iam_outbox_messages WHERE message_type = 'EMAIL' AND next_attempt_at <= ? AND (status = 'PENDING' OR (status = 'PROCESSING' AND locked_until < ?)) ORDER BY id LIMIT ? FOR UPDATE SKIP LOCKED")
            .bind(now)
            .bind(now)
            .bind(cfg.batch_size.max(1))
            .fetch_all(&mut *tx)
            .await?;
        let mut work = Vec::with_capacity(due.len());
        for m in due {
            if m.attempts >= cfg.max_attempts {
                // only reachable for a lease that expired after the LAST allowed attempt (the worker died): a message that keeps
                // killing its worker must not be retried forever
                sqlx::query("UPDATE iam_outbox_messages SET status='DEAD', payload_ciphertext=NULL, kek_id=NULL, locked_by=NULL, locked_until=NULL, last_error='abandoned after repeated crashes' WHERE id=?").bind(m.id).execute(&mut *tx).await?;
                continue;
            }
            sqlx::query("UPDATE iam_outbox_messages SET status='PROCESSING', locked_by=?, locked_until=?, attempts=attempts+1 WHERE id=?").bind(&self.worker_id).bind(lease_until).bind(m.id).execute(&mut *tx).await?;
            work.push(m);
        }
        tx.commit().await?;
        Ok(work)
    }

    /// Err carries the text stored as `last_error`: it never contains the payload or the cause's message of a decryption failure.
    async fn deliver(&self, m: &Claimed) -> Result<(), String> {
        let (Some(ciphertext), Some(kek_id)) = (&m.payload_ciphertext, &m.kek_id) else {
            return Err("processing failed: no payload".into());
        };
        let plain = self
            .platform
            .keyring
            .open(kek_id, ciphertext, &aad(&m.destination))
            .map_err(|_| "processing failed: payload cannot be opened".to_string())?;
        let value: serde_json::Value = serde_json::from_slice(&plain)
            .map_err(|_| "processing failed: corrupt payload".to_string())?;
        let (Some(subject), Some(text)) = (value["subject"].as_str(), value["text"].as_str())
        else {
            return Err("processing failed: corrupt payload".into());
        };
        self.mailer
            .send(&m.destination, subject, text)
            .await
            .map_err(|e| {
                let msg: String = e.0.chars().filter(|c| !c.is_control()).take(200).collect();
                format!("delivery failed: {msg}")
            })
    }

    /// Polls until `stop` becomes true. A full batch is followed immediately by the next pass; otherwise it waits the configured
    /// poll interval. Errors are logged (type only) and never end the loop.
    pub async fn run(&self, mut stop: watch::Receiver<bool>) {
        let poll = self.platform.config.outbox.poll_interval;
        let batch = self.platform.config.outbox.batch_size.max(1) as usize;
        loop {
            if *stop.borrow() {
                return;
            }
            let mut busy = false;
            match self.pass().await {
                Ok((claimed, _)) => busy = claimed >= batch,
                Err(e) => tracing::error!(
                    "outbox pass failed: {}",
                    match e {
                        AccountError::Database(_) => "database error".to_string(),
                        other => other.to_string(),
                    }
                ),
            }
            if busy {
                continue;
            }
            tokio::select! {
                _ = tokio::time::sleep(poll) => {}
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration as Std;

    fn cfg(base: u64, max: u64) -> OutboxSettings {
        OutboxSettings {
            max_attempts: 8,
            lease: Std::from_secs(120),
            batch_size: 50,
            backoff_base: Std::from_secs(base),
            backoff_max: Std::from_secs(max),
            poll_interval: Std::from_secs(5),
        }
    }

    #[test]
    fn backoff_doubles_is_capped_and_jitters_upwards_by_at_most_a_tenth() {
        let c = cfg(30, 3600);
        for (attempts, base) in [
            (1u32, 30i64),
            (2, 60),
            (3, 120),
            (4, 240),
            (8, 3600),
            (30, 3600),
            (u32::MAX, 3600),
        ] {
            for _ in 0..50 {
                let d = backoff(&c, attempts).num_milliseconds();
                assert!(
                    d >= base * 1000 && d < base * 1100 + 1,
                    "attempts {attempts}: {d}"
                );
            }
        }
        assert!(
            backoff(&cfg(0, 0), 3).num_milliseconds() >= 0,
            "a zero configuration does not panic"
        );
    }
}
