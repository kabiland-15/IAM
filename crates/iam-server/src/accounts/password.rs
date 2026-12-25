//! Voluntary password change by the signed-in user, and the administrator-forced reset.

use serde_json::json;

use super::Accounts;
use super::error::AccountError;
use super::links::ResetKind;
use super::store::{credential_hash, finish, given_name_of, user_by_subject};
use super::types::{AccountEvent, PasswordChangeReason, RequestContext, UserStatus};
use crate::audit::{Actor, AuditEntry, AuthEvent, Outcome, event_types};

impl Accounts {
    /// Requires the current password (a stolen session alone must not be enough to take over the account). Publishes
    /// `PasswordChanged { revoke_all_tokens: false }`: the session layer ends the user's OTHER sessions and keeps the current one.
    /// A wrong current password is audited as `PASSWORD_CHANGE` / `FAILURE`.
    pub async fn change_password(
        &self,
        subject: &str,
        current: &str,
        new: &str,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        let pool = &self.platform.pool;
        let user = user_by_subject(pool, subject, false)
            .await?
            .ok_or(AccountError::NotFound)?;
        if user.status()? != UserStatus::Active {
            return Err(AccountError::InvalidCredentials);
        }
        let stored = credential_hash(pool, user.id)
            .await?
            .ok_or(AccountError::InvalidCredentials)?;
        if !self.platform.hasher.verify(current, &stored).await? {
            self.platform
                .audit
                .authentication(
                    AuthEvent::new(event_types::PASSWORD_CHANGE, Outcome::Failure)
                        .user(user.id, &user.subject)
                        .reason("wrong_current_password")
                        .source(ctx.ip(), ctx.user_agent())
                        .request(ctx.request_id()),
                )
                .await;
            return Err(AccountError::InvalidCredentials);
        }
        self.validate_new_password(&user, new).await?;
        let new_hash = self.platform.hasher.hash(new).await?;

        let now = self.now().naive_utc();
        let mut tx = pool.begin().await?;
        let result = async {
            let locked = user_by_subject(&mut *tx, subject, true)
                .await?
                .ok_or(AccountError::NotFound)?;
            // what we verified must still be what is stored (a reset or another change may have won the race), and the account must still be active
            if locked.status()? != UserStatus::Active
                || credential_hash(&mut *tx, user.id).await?.as_deref() != Some(stored.as_str())
            {
                return Err(AccountError::InvalidCredentials);
            }
            self.store_password(&mut tx, user.id, &new_hash, now)
                .await?;
            let name = given_name_of(&mut *tx, user.id).await?;
            let notice = self.templates().password_changed(name.as_deref());
            self.enqueue(&mut tx, &user.email, &notice).await
        }
        .await;
        finish(tx, result).await?;

        self.platform
            .audit
            .authentication(
                AuthEvent::new(event_types::PASSWORD_CHANGE, Outcome::Success)
                    .user(user.id, &user.subject)
                    .source(ctx.ip(), ctx.user_agent())
                    .request(ctx.request_id()),
            )
            .await;
        self.publish(AccountEvent::PasswordChanged {
            user_id: user.id,
            subject: user.subject,
            reason: PasswordChangeReason::Change,
            revoke_all_tokens: false,
        });
        Ok(())
    }

    /// Administrator action: flag the credential so the user must choose a new password, and mail a reset link. Authorisation is the
    /// caller's job.
    pub async fn force_password_reset(
        &self,
        actor_subject: &str,
        subject: &str,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        let mut tx = self.platform.pool.begin().await?;
        let result = async {
            let u = user_by_subject(&mut *tx, subject, true).await?.ok_or(AccountError::NotFound)?;
            if u.status()? != UserStatus::Active {
                return Err(AccountError::validation("account_not_active", "Only active accounts can be reset."));
            }
            sqlx::query("UPDATE iam_user_credentials SET must_change_password = 1, version = version + 1 WHERE user_id = ?").bind(u.id).execute(&mut *tx).await?;
            let name = given_name_of(&mut *tx, u.id).await?;
            self.issue_reset(&mut tx, u.id, &u.email, name.as_deref(), ctx, ResetKind::Reset).await?;
            self.platform
                .audit
                .audit(&mut *tx, AuditEntry::new("user.password.force_reset", Outcome::Success, Actor::User(actor_subject.to_string())).target("user", &u.subject).details(json!({})).source(ctx.ip(), ctx.request_id()))
                .await?;
            Ok(())
        }
        .await;
        finish(tx, result).await?;
        Ok(())
    }
}
