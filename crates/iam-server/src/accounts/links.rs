//! Issuing one-time links. The raw token exists only inside the (encrypted) outbox mail; the database keeps its SHA-256.

use chrono::Duration;
use iam_core::tokens;
use sqlx::MySqlConnection;

use super::Accounts;
use super::error::AccountError;
use super::outbox::enqueue_email;
use super::templates::EmailContent;
use super::types::RequestContext;

/// `requested_ip` is VARCHAR(45): a longer (forged) value must not make the insert fail.
fn short_ip(ctx: &RequestContext) -> Option<String> {
    ctx.ip().map(|s| s.chars().take(45).collect())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResetKind {
    Reset,
    Invitation,
}

impl Accounts {
    pub(crate) fn templates(&self) -> super::templates::EmailTemplates {
        super::templates::EmailTemplates::new(&self.platform.config.issuer)
    }

    pub(crate) async fn enqueue(
        &self,
        conn: &mut MySqlConnection,
        to: &str,
        content: &EmailContent,
    ) -> Result<(), AccountError> {
        enqueue_email(&self.platform, conn, to, content).await
    }

    /// The newest link wins: earlier open ones are expired in the same transaction, so two valid links never coexist.
    pub(crate) async fn issue_verification(
        &self,
        conn: &mut MySqlConnection,
        user_id: u64,
        email: &str,
        given_name: Option<&str>,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        let now = self.platform.clock.now().naive_utc();
        let ttl = self.platform.config.verification_ttl;
        sqlx::query("UPDATE iam_email_verifications SET expires_at = ? WHERE user_id = ? AND purpose = 'REGISTRATION' AND consumed_at IS NULL AND expires_at > ?").bind(now).bind(user_id).bind(now).execute(&mut *conn).await?;
        let token = tokens::generate();
        sqlx::query("INSERT INTO iam_email_verifications (user_id, email, purpose, token_hash, expires_at, created_at, requested_ip) VALUES (?, ?, 'REGISTRATION', ?, ?, ?, ?)")
            .bind(user_id)
            .bind(email)
            .bind(tokens::sha256_hex(&token))
            .bind((self.platform.clock.now() + ttl).naive_utc())
            .bind(now)
            .bind(short_ip(ctx))
            .execute(&mut *conn)
            .await?;
        let content = self.templates().verification(given_name, &token, ttl);
        self.enqueue(conn, email, &content).await
    }

    /// A password-reset link, or an invitation (same mechanism, longer lifetime, different wording).
    pub(crate) async fn issue_reset(
        &self,
        conn: &mut MySqlConnection,
        user_id: u64,
        email: &str,
        given_name: Option<&str>,
        ctx: &RequestContext,
        kind: ResetKind,
    ) -> Result<(), AccountError> {
        let now = self.platform.clock.now().naive_utc();
        let ttl: Duration = if kind == ResetKind::Invitation {
            self.platform.config.invite_ttl
        } else {
            self.platform.config.reset_ttl
        };
        sqlx::query("UPDATE iam_password_resets SET expires_at = ? WHERE user_id = ? AND consumed_at IS NULL AND expires_at > ?").bind(now).bind(user_id).bind(now).execute(&mut *conn).await?;
        let token = tokens::generate();
        sqlx::query("INSERT INTO iam_password_resets (user_id, token_hash, expires_at, created_at, requested_ip) VALUES (?, ?, ?, ?, ?)")
            .bind(user_id)
            .bind(tokens::sha256_hex(&token))
            .bind((self.platform.clock.now() + ttl).naive_utc())
            .bind(now)
            .bind(short_ip(ctx))
            .execute(&mut *conn)
            .await?;
        let t = self.templates();
        let content = if kind == ResetKind::Invitation {
            t.invitation(given_name, &token, ttl)
        } else {
            t.password_reset(given_name, &token, ttl)
        };
        self.enqueue(conn, email, &content).await
    }
}
