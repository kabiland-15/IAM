//! Proves that the person registering owns the e-mail address, with a six-digit code.
//!
//! **Pre-account-takeover defence:** the code alone is useless. It only works together with the *challenge*, a long random value that
//! is handed to the browser which submitted the registration (or which signed in with the account's password). An attacker who
//! registers somebody else's address holds a challenge but never sees the code; the owner of the address gets the code but holds no
//! challenge for the attacker's password.
//!
//! Guessing: [`MAX_GUESSES`] per code, and at most [`CODES_PER_HOUR`] / [`CODES_PER_DAY`] codes per account.

use chrono::{Duration, NaiveDateTime};
use iam_core::tokens;
use rand::Rng;
use rand::rngs::OsRng;
use serde_json::json;
use sqlx::MySqlConnection;

use super::Accounts;
use super::error::AccountError;
use super::store::{credential_hash, finish, given_name_of, user_by_id};
use super::types::{RequestContext, UserStatus, VerifiedUser};
use crate::audit::{AuthEvent, Outcome, event_types};

pub const MAX_GUESSES: u32 = 5;
pub const CODES_PER_HOUR: i64 = 5;
pub const CODES_PER_DAY: i64 = 10;
const RESEND_COOLDOWN_SECONDS: i64 = 60;

pub(crate) fn new_code() -> String {
    format!("{:06}", OsRng.gen_range(0..1_000_000u32))
}

/// What the person typed, without the spaces some mail programs add; `None` if it cannot be a code.
pub(crate) fn clean_code(typed: &str) -> Option<String> {
    let code: String = typed.chars().filter(|c| !c.is_whitespace()).collect();
    (code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())).then_some(code)
}

impl Accounts {
    pub(crate) fn code_hash(&self, challenge: &str, code: &str) -> String {
        self.platform.ident.hash(&format!("{challenge}:{code}"))
    }

    /// Whether this account may be sent one more code now.
    pub(crate) async fn may_send_code(
        &self,
        conn: &mut MySqlConnection,
        user_id: u64,
    ) -> Result<bool, AccountError> {
        let now = self.now().naive_utc();
        for (window, max) in [
            (Duration::hours(1), CODES_PER_HOUR),
            (Duration::days(1), CODES_PER_DAY),
        ] {
            let sent: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iam_email_verifications WHERE user_id = ? AND purpose = 'REGISTRATION' AND created_at > ?")
                .bind(user_id)
                .bind(now - window)
                .fetch_one(&mut *conn)
                .await?;
            if sent >= max {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Mails a new code bound to `challenge`. The newest code wins: earlier ones stop working in the same transaction.
    pub(crate) async fn issue_code(
        &self,
        conn: &mut MySqlConnection,
        user_id: u64,
        email: &str,
        given_name: Option<&str>,
        challenge: &str,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        let now = self.now().naive_utc();
        let ttl = self.platform.config.verification_ttl;
        // the old row's hash is scrambled so that a resend may reuse the challenge (the column is unique)
        sqlx::query("UPDATE iam_email_verifications SET consumed_at = ?, token_hash = SHA2(CONCAT(token_hash, ':', id), 256) WHERE user_id = ? AND purpose = 'REGISTRATION' AND consumed_at IS NULL")
            .bind(now)
            .bind(user_id)
            .execute(&mut *conn)
            .await?;
        let code = new_code();
        sqlx::query("INSERT INTO iam_email_verifications (user_id, email, purpose, token_hash, code_hash, expires_at, created_at, requested_ip) VALUES (?, ?, 'REGISTRATION', ?, ?, ?, ?, ?)")
            .bind(user_id)
            .bind(email)
            .bind(tokens::sha256_hex(challenge))
            .bind(self.code_hash(challenge, &code))
            .bind(now + ttl)
            .bind(now)
            .bind(ctx.ip().map(|s| s.chars().take(45).collect::<String>()))
            .execute(&mut *conn)
            .await?;
        let content = self.templates().verification(given_name, &code, ttl);
        self.enqueue(conn, email, &content).await
    }

    /// Activates the account. EVERY failure (unknown challenge, wrong, expired or used code, too many guesses, wrong state) is the same
    /// [`AccountError::InvalidCode`].
    pub async fn verify_email_code(
        &self,
        challenge: &str,
        code: &str,
        ctx: &RequestContext,
    ) -> Result<VerifiedUser, AccountError> {
        let now = self.now().naive_utc();
        let Some(code) = clean_code(code).filter(|_| tokens::looks_like_token(challenge)) else {
            return Err(self.verification_failed(ctx, None).await);
        };
        let pool = &self.platform.pool;
        let row: Option<(u64, u64, String, Option<String>)> = sqlx::query_as("SELECT id, user_id, email, code_hash FROM iam_email_verifications WHERE token_hash = ? AND purpose = 'REGISTRATION' AND consumed_at IS NULL AND expires_at > ?")
            .bind(tokens::sha256_hex(challenge))
            .bind(now)
            .fetch_optional(pool)
            .await?;
        let Some((id, user_id, sent_to, stored)) = row else {
            return Err(self.verification_failed(ctx, None).await);
        };
        // the guess is counted BEFORE it is compared, so parallel guesses cannot get past the limit
        let counted = sqlx::query("UPDATE iam_email_verifications SET attempts = attempts + 1 WHERE id = ? AND attempts < ? AND consumed_at IS NULL")
            .bind(id)
            .bind(MAX_GUESSES)
            .execute(pool)
            .await?
            .rows_affected()
            == 1;
        let right =
            stored.is_some_and(|s| tokens::constant_time_eq(&s, &self.code_hash(challenge, &code)));
        if !counted || !right {
            return Err(self.verification_failed(ctx, Some(user_id)).await);
        }

        let mut tx = pool.begin().await?;
        let result = async {
            // lock the user first (lock order)
            let Some(user) = user_by_id(&mut *tx, user_id, true).await? else {
                return Ok::<_, AccountError>(None);
            };
            if user.status()? != UserStatus::PendingVerification || user.email != sent_to {
                return Ok(None);
            }
            // one conditional UPDATE decides who wins a race between two submits
            let consumed = sqlx::query("UPDATE iam_email_verifications SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL")
                .bind(now)
                .bind(id)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                == 1;
            if !consumed {
                return Ok(None);
            }
            self.activate_verified(&mut tx, user_id, now).await?;
            let name: Option<Option<String>> = sqlx::query_scalar("SELECT display_name FROM iam_user_profiles WHERE user_id = ?")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?;
            Ok(Some(VerifiedUser {
                user_id,
                subject: user.subject,
                name: name.flatten(),
                tenant_id: user.primary_tenant_id,
            }))
        }
        .await;
        let Some(user) = finish(tx, result).await? else {
            return Err(self.verification_failed(ctx, Some(user_id)).await);
        };
        self.platform
            .audit
            .authentication(
                AuthEvent::new(event_types::EMAIL_VERIFICATION, Outcome::Success)
                    .user(user.user_id, &user.subject)
                    .source(ctx.ip(), ctx.user_agent())
                    .request(ctx.request_id()),
            )
            .await;
        Ok(user)
    }

    /// PENDING_VERIFICATION -> ACTIVE with a proven address. `tokens_valid_after` is not touched: activation invalidates nothing.
    pub(crate) async fn activate_verified(
        &self,
        conn: &mut MySqlConnection,
        user_id: u64,
        now: NaiveDateTime,
    ) -> Result<(), AccountError> {
        sqlx::query("UPDATE iam_users SET email_verified = 1, email_verified_at = ?, status = ?, status_reason = 'email_verified', status_changed_at = ?, authz_version = authz_version + 1, version = version + 1 WHERE id = ? AND status = ?")
            .bind(now)
            .bind(UserStatus::Active.as_str())
            .bind(now)
            .bind(user_id)
            .bind(UserStatus::PendingVerification.as_str())
            .execute(conn)
            .await?;
        Ok(())
    }

    /// "Send the code again" from the browser that holds the challenge. Says nothing either way: a challenge that matches no open
    /// registration (an address that already has an account, say) simply sends nothing.
    pub async fn resend_code(
        &self,
        challenge: &str,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        if !tokens::looks_like_token(challenge) {
            return Ok(());
        }
        let row: Option<(u64, NaiveDateTime)> = sqlx::query_as("SELECT user_id, created_at FROM iam_email_verifications WHERE token_hash = ? AND purpose = 'REGISTRATION' AND consumed_at IS NULL")
            .bind(tokens::sha256_hex(challenge))
            .fetch_optional(&self.platform.pool)
            .await?;
        let Some((user_id, sent_at)) = row else {
            return Ok(());
        };
        if self.now().naive_utc() - sent_at < Duration::seconds(RESEND_COOLDOWN_SECONDS) {
            return Ok(());
        }
        self.send_code_for(user_id, challenge, ctx).await
    }

    /// For a person who gave the right password of an account that is still unconfirmed: a new challenge, and a new code if the
    /// limits allow one.
    pub async fn restart_verification(
        &self,
        user_id: u64,
        ctx: &RequestContext,
    ) -> Result<String, AccountError> {
        let challenge = tokens::generate();
        self.send_code_for(user_id, &challenge, ctx).await?;
        Ok(challenge)
    }

    async fn send_code_for(
        &self,
        user_id: u64,
        challenge: &str,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        let mut tx = self.platform.pool.begin().await?;
        let result = async {
            let Some(u) = user_by_id(&mut *tx, user_id, true).await? else {
                return Ok(());
            };
            if u.status()? == UserStatus::PendingVerification
                && credential_hash(&mut *tx, u.id).await?.is_some()
                && self.may_send_code(&mut tx, u.id).await?
            {
                let name = given_name_of(&mut *tx, u.id).await?;
                self.issue_code(&mut tx, u.id, &u.email, name.as_deref(), challenge, ctx)
                    .await?;
            }
            Ok::<_, AccountError>(())
        }
        .await;
        finish(tx, result).await
    }

    async fn verification_failed(
        &self,
        ctx: &RequestContext,
        user_id: Option<u64>,
    ) -> AccountError {
        let mut event = AuthEvent::new(event_types::EMAIL_VERIFICATION, Outcome::Failure)
            .reason("invalid_code")
            .source(ctx.ip(), ctx.user_agent())
            .request(ctx.request_id())
            .details(json!({}));
        if let Some(id) = user_id
            && let Ok(Some(u)) = user_by_id(&self.platform.pool, id, false).await
        {
            event = event.user(u.id, &u.subject);
        }
        self.platform.audit.authentication(event).await;
        AccountError::InvalidCode
    }
}
