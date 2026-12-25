//! Activates a self-registered account.
//!
//! The link alone is NOT enough: the clicker must also present the password chosen at registration. That blocks the classic
//! pre-registration takeover (an attacker registers the victim's address with the attacker's password, the victim - who owns the
//! mailbox - clicks the mailed link, and the attacker would otherwise own an ACTIVE, verified account). A victim who does not know
//! that password cannot complete the flow and recovers through "forgot password", which replaces the credential.

use iam_core::{EmailAddress, tokens};
use serde_json::json;

use super::Accounts;
use super::error::AccountError;
use super::store::{UserRow, credential_hash, finish, given_name_of, user_by_email, user_by_id};
use super::types::{RequestContext, UserStatus};
use crate::audit::{AuthEvent, Outcome, event_types};

impl Accounts {
    /// Returns the subject of the now-active user. EVERY failure (unknown, expired, used, superseded, wrong password, wrong state)
    /// is the same [`AccountError::InvalidToken`], and is audited without the token.
    pub async fn verify_email(
        &self,
        token: &str,
        password: &str,
        ctx: &RequestContext,
    ) -> Result<String, AccountError> {
        let now = self.now().naive_utc();
        if !tokens::looks_like_token(token) {
            return Err(self.verification_failed(ctx, None).await);
        }
        let token_hash = tokens::sha256_hex(token);
        let pool = &self.platform.pool;
        let link: Option<(u64, String)> = sqlx::query_as("SELECT user_id, email FROM iam_email_verifications WHERE token_hash = ? AND purpose = 'REGISTRATION' AND consumed_at IS NULL AND expires_at > ?")
            .bind(&token_hash)
            .bind(now)
            .fetch_optional(pool)
            .await?;
        let Some((user_id, link_email)) = link else {
            return Err(self.verification_failed(ctx, None).await);
        };
        let Some(user) = user_by_id(pool, user_id, false).await? else {
            return Err(self.verification_failed(ctx, None).await);
        };
        if user.status()? != UserStatus::PendingVerification || user.email != link_email {
            return Err(self.verification_failed(ctx, Some(&user)).await);
        }
        let Some(stored_hash) = credential_hash(pool, user_id).await? else {
            return Err(self.verification_failed(ctx, Some(&user)).await);
        };
        // a typo must not burn the link: the token is consumed only after the password checked out. (Outside any transaction.)
        if !self.platform.hasher.verify(password, &stored_hash).await? {
            return Err(self.verification_failed(ctx, Some(&user)).await);
        }

        let mut tx = pool.begin().await?;
        let result = async {
            // lock the user first (lock order), then re-check what the unlocked reads above assumed
            let locked = user_by_id(&mut *tx, user_id, true).await?;
            let still_valid = match &locked {
                Some(l) => l.status()? == UserStatus::PendingVerification && credential_hash(&mut *tx, user_id).await?.as_deref() == Some(stored_hash.as_str()),
                None => false,
            };
            // the single conditional UPDATE decides who wins a race between two clicks: exactly one caller can observe rows_affected == 1
            let consumed = still_valid
                && sqlx::query("UPDATE iam_email_verifications SET consumed_at = ? WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ?").bind(now).bind(&token_hash).bind(now).execute(&mut *tx).await?.rows_affected() == 1;
            if !consumed {
                return Ok(false);
            }
            // verified + ACTIVE, with the status-change bookkeeping (authz_version). tokens_valid_after is NOT touched: activation must
            // not invalidate anything
            sqlx::query("UPDATE iam_users SET email_verified = 1, email_verified_at = ?, status = ?, status_reason = 'email_verified', status_changed_at = ?, authz_version = authz_version + 1, version = version + 1 WHERE id = ? AND status = ?")
                .bind(now)
                .bind(UserStatus::Active.as_str())
                .bind(now)
                .bind(user_id)
                .bind(UserStatus::PendingVerification.as_str())
                .execute(&mut *tx)
                .await?;
            Ok::<_, AccountError>(true)
        }
        .await;
        if !finish(tx, result).await? {
            return Err(self.verification_failed(ctx, Some(&user)).await);
        }
        self.platform
            .audit
            .authentication(
                AuthEvent::new(event_types::EMAIL_VERIFICATION, Outcome::Success)
                    .user(user.id, &user.subject)
                    .source(ctx.ip(), ctx.user_agent())
                    .request(ctx.request_id()),
            )
            .await;
        Ok(user.subject)
    }

    /// "Resend the link": generic, never reveals whether the address is registered. Only a pending SELF-registered account (one that
    /// has a credential) actually gets a mail; an invited account is completed through its invitation, not through this.
    pub async fn resend_verification(
        &self,
        email: &str,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        let email = EmailAddress::parse(email)?;
        let Some(found) = user_by_email(&self.platform.pool, &email.normalized, false).await?
        else {
            return Ok(());
        };
        if found.status()? != UserStatus::PendingVerification {
            return Ok(());
        }
        let mut tx = self.platform.pool.begin().await?;
        let result = async {
            let Some(u) = user_by_id(&mut *tx, found.id, true).await? else {
                return Ok(());
            };
            if u.status()? == UserStatus::PendingVerification
                && credential_hash(&mut *tx, u.id).await?.is_some()
            {
                let name = given_name_of(&mut *tx, u.id).await?;
                self.issue_verification(&mut tx, u.id, &u.email, name.as_deref(), ctx)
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
        user: Option<&UserRow>,
    ) -> AccountError {
        let mut event = AuthEvent::new(event_types::EMAIL_VERIFICATION, Outcome::Failure)
            .reason("invalid_token")
            .source(ctx.ip(), ctx.user_agent())
            .request(ctx.request_id())
            .details(json!({}));
        if let Some(u) = user {
            event = event.user(u.id, &u.subject);
        }
        self.platform.audit.authentication(event).await;
        AccountError::InvalidToken
    }
}
