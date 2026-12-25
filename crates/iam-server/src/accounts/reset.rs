//! Forgot-password and invitation completion.
//!
//! * `request_password_reset`: generic, identical outcome for known and unknown addresses. Only ACTIVE or PENDING accounts get a mail.
//! * `complete_password_reset`: proves control of the mailbox, so it also verifies the e-mail and activates a pending account (this is
//!   how an administrator's invitation is accepted), REPLACES the credential (a hostile pre-registration password disappears),
//!   clears lock-out counters and invalidates every outstanding token of the user.

use iam_core::{EmailAddress, tokens};
use serde_json::json;

use super::Accounts;
use super::error::AccountError;
use super::links::ResetKind;
use super::store::{UserRow, finish, given_name_of, user_by_email, user_by_id};
use super::types::{AccountEvent, PasswordChangeReason, RequestContext, UserStatus};
use crate::audit::{AuthEvent, Outcome, event_types};

fn may_reset(status: UserStatus) -> bool {
    matches!(status, UserStatus::Active | UserStatus::PendingVerification)
}

impl Accounts {
    pub async fn request_password_reset(
        &self,
        email: &str,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        let email = EmailAddress::parse(email)?;
        let found = user_by_email(&self.platform.pool, &email.normalized, false).await?;
        let mut audited: Option<UserRow> = None;
        if let Some(found) = found.filter(|u| u.status().is_ok_and(may_reset)) {
            let mut tx = self.platform.pool.begin().await?;
            let result = async {
                // lock + re-check: a suspension that raced us must win
                let Some(u) = user_by_id(&mut *tx, found.id, true)
                    .await?
                    .filter(|u| u.status().is_ok_and(may_reset))
                else {
                    return Ok(None);
                };
                let name = given_name_of(&mut *tx, u.id).await?;
                self.issue_reset(
                    &mut tx,
                    u.id,
                    &u.email,
                    name.as_deref(),
                    ctx,
                    ResetKind::Reset,
                )
                .await?;
                Ok::<_, AccountError>(Some(u))
            }
            .await;
            audited = finish(tx, result).await?;
        }
        let mut event = AuthEvent::new(event_types::PASSWORD_RESET_REQUEST, Outcome::Success)
            .identifier(self.platform.ident.hash(&email.normalized))
            .source(ctx.ip(), ctx.user_agent())
            .request(ctx.request_id());
        if let Some(u) = &audited {
            event = event.user(u.id, &u.subject);
        }
        self.platform.audit.authentication(event).await;
        Ok(())
    }

    pub async fn complete_password_reset(
        &self,
        token: &str,
        new_password: &str,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        let now = self.now().naive_utc();
        if !tokens::looks_like_token(token) {
            return Err(self.reset_failed(ctx, None).await);
        }
        let token_hash = tokens::sha256_hex(token);
        let pool = &self.platform.pool;
        let link: Option<(u64,)> = sqlx::query_as("SELECT user_id FROM iam_password_resets WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ?").bind(&token_hash).bind(now).fetch_optional(pool).await?;
        let Some((user_id,)) = link else {
            return Err(self.reset_failed(ctx, None).await);
        };
        let Some(user) = user_by_id(pool, user_id, false).await? else {
            return Err(self.reset_failed(ctx, None).await);
        };
        if !may_reset(user.status()?) {
            return Err(self.reset_failed(ctx, Some(&user)).await);
        }

        // validate BEFORE consuming: a weak or reused password must not burn the link. Hashing also happens before the transaction.
        self.validate_new_password(&user, new_password).await?;
        let new_hash = self.platform.hasher.hash(new_password).await?;

        let mut tx = pool.begin().await?;
        let result = async {
            let locked = user_by_id(&mut *tx, user_id, true).await?;
            let status = locked.as_ref().map(|l| l.status()).transpose()?;
            // the single conditional UPDATE decides who wins a race between two completions
            let consumed = status.is_some_and(may_reset)
                && sqlx::query("UPDATE iam_password_resets SET consumed_at = ? WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ?").bind(now).bind(&token_hash).bind(now).execute(&mut *tx).await?.rows_affected() == 1;
            if !consumed {
                return Ok(None);
            }
            self.store_password(&mut tx, user_id, &new_hash, now).await?;
            let activated = status == Some(UserStatus::PendingVerification);
            if activated {
                // proving control of the mailbox is the verification; this is how an invitation is accepted
                sqlx::query("UPDATE iam_users SET email_verified = 1, email_verified_at = ?, status = ?, status_reason = 'password_set_via_email_link', status_changed_at = ?, authz_version = authz_version + 1, tokens_valid_after = ?, version = version + 1 WHERE id = ?")
                    .bind(now)
                    .bind(UserStatus::Active.as_str())
                    .bind(now)
                    .bind(now)
                    .bind(user_id)
                    .execute(&mut *tx)
                    .await?;
            } else {
                // recovery: every previously issued token / session of this user dies
                sqlx::query("UPDATE iam_users SET tokens_valid_after = ?, version = version + 1 WHERE id = ?").bind(now).bind(user_id).execute(&mut *tx).await?;
            }
            sqlx::query("UPDATE iam_password_resets SET expires_at = ? WHERE user_id = ? AND consumed_at IS NULL AND expires_at > ?").bind(now).bind(user_id).bind(now).execute(&mut *tx).await?;
            let name = given_name_of(&mut *tx, user_id).await?;
            let notice = self.templates().password_changed(name.as_deref());
            self.enqueue(&mut tx, &user.email, &notice).await?;
            Ok::<_, AccountError>(Some(activated))
        }
        .await;
        let Some(activated) = finish(tx, result).await? else {
            return Err(self.reset_failed(ctx, Some(&user)).await);
        };

        self.platform
            .audit
            .authentication(
                AuthEvent::new(event_types::PASSWORD_RESET, Outcome::Success)
                    .user(user.id, &user.subject)
                    .source(ctx.ip(), ctx.user_agent())
                    .request(ctx.request_id())
                    .details(json!({"activated": activated})),
            )
            .await;
        self.publish(AccountEvent::PasswordChanged {
            user_id,
            subject: user.subject.clone(),
            reason: PasswordChangeReason::Reset,
            revoke_all_tokens: true,
        });
        Ok(())
    }

    async fn reset_failed(&self, ctx: &RequestContext, user: Option<&UserRow>) -> AccountError {
        let mut event = AuthEvent::new(event_types::PASSWORD_RESET, Outcome::Failure)
            .reason("invalid_token")
            .source(ctx.ip(), ctx.user_agent())
            .request(ctx.request_id());
        if let Some(u) = user {
            event = event.user(u.id, &u.subject);
        }
        self.platform.audit.authentication(event).await;
        AccountError::InvalidToken
    }
}
