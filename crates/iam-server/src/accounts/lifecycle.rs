//! Suspend / reactivate / deactivate / delete. Every change is ONE transaction: status + `authz_version` + `tokens_valid_after` +
//! audit row; an [`AccountEvent::UserStatusChanged`] lets the session / token layer revoke after the commit. Authorisation of the
//! caller is the API layer's job.
//!
//! Delete is a tombstone: the row and `subject` stay (a subject is never reused, audit stays attributable); every personal datum,
//! credential, MFA factor, linked identity, role / group / access assignment and consent is removed, and the e-mail address becomes
//! free again.

use serde_json::json;

use super::Accounts;
use super::error::AccountError;
use super::store::{credential_hash, finish, user_by_subject};
use super::types::{AccountEvent, RequestContext, UserStatus};
use crate::audit::{Actor, AuditEntry, Outcome};

/// Tables with a `user_id` column that hold the user's own data. Constants: they are spliced into SQL.
const USER_OWNED_TABLES: [&str; 9] = [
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

/// Tables owned by the account module itself, removed on delete.
const ACCOUNT_TABLES: [&str; 5] = [
    "iam_user_credentials",
    "iam_password_history",
    "iam_email_verifications",
    "iam_password_resets",
    "iam_user_profiles",
];

fn guard_self(actor: Option<&str>, subject: &str) -> Result<(), AccountError> {
    if actor == Some(subject) {
        return Err(AccountError::validation(
            "cannot_modify_self",
            "Administrators cannot lock themselves out; use the self-service operation.",
        ));
    }
    Ok(())
}

impl Accounts {
    /// `actor` is `None` for a system action. Administrators cannot suspend themselves (`cannot_modify_self`).
    pub async fn suspend(
        &self,
        actor: Option<&str>,
        subject: &str,
        reason: &str,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        guard_self(actor, subject)?;
        self.change_status(actor, subject, UserStatus::Suspended, reason, ctx)
            .await
    }

    /// Back to ACTIVE. A PENDING account is refused (`verification_required`): only the mailbox owner can verify it.
    /// Tokens issued before the suspension stay invalid (`tokens_valid_after` is kept).
    pub async fn reactivate(
        &self,
        actor: Option<&str>,
        subject: &str,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        self.change_status(actor, subject, UserStatus::Active, "reactivated", ctx)
            .await
    }

    pub async fn deactivate(
        &self,
        actor: Option<&str>,
        subject: &str,
        reason: &str,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        guard_self(actor, subject)?;
        self.change_status(actor, subject, UserStatus::Deactivated, reason, ctx)
            .await
    }

    pub async fn delete(
        &self,
        actor: Option<&str>,
        subject: &str,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        guard_self(actor, subject)?;
        self.change_status(actor, subject, UserStatus::Deleted, "deleted_by_admin", ctx)
            .await
    }

    /// The user deactivates their own account (reversible by an administrator).
    pub async fn deactivate_self(
        &self,
        subject: &str,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        self.change_status(
            Some(subject),
            subject,
            UserStatus::Deactivated,
            "self_deactivated",
            ctx,
        )
        .await
    }

    /// The user deletes their own account. A password holder must confirm with it; the caller must have required recent
    /// authentication for password-less accounts.
    pub async fn delete_self(
        &self,
        subject: &str,
        password: Option<&str>,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        let user = user_by_subject(&self.platform.pool, subject, false)
            .await?
            .ok_or(AccountError::NotFound)?;
        if let Some(stored) = credential_hash(&self.platform.pool, user.id).await? {
            match password {
                Some(p) if self.platform.hasher.verify(p, &stored).await? => {}
                _ => return Err(AccountError::InvalidCredentials),
            }
        }
        self.change_status(
            Some(subject),
            subject,
            UserStatus::Deleted,
            "self_deleted",
            ctx,
        )
        .await
    }

    async fn change_status(
        &self,
        actor: Option<&str>,
        subject: &str,
        target: UserStatus,
        reason: &str,
        ctx: &RequestContext,
    ) -> Result<(), AccountError> {
        let reason: String = reason
            .chars()
            .filter(|c| !c.is_control())
            .take(255)
            .collect();
        let mut tx = self.platform.pool.begin().await?;
        let result = async {
            // the row lock serialises concurrent changes of one account, and the transition is checked against the LOCKED state
            let u = user_by_subject(&mut *tx, subject, true).await?.ok_or(AccountError::NotFound)?;
            let from = u.status()?;
            if target == UserStatus::Active && from == UserStatus::PendingVerification {
                return Err(AccountError::validation("verification_required", "A pending account becomes active only through e-mail verification or a password-setting link."));
            }
            if !from.can_transition_to(target) {
                return Err(AccountError::validation("illegal_transition", &format!("Cannot change status from {from} to {target}.")));
            }
            let now = self.now().naive_utc();
            // anything but ACTIVE invalidates what was issued so far; reactivation does NOT revalidate older tokens
            let tokens_valid_after = if target == UserStatus::Active { u.tokens_valid_after } else { Some(now) };
            sqlx::query("UPDATE iam_users SET status = ?, status_reason = ?, status_changed_at = ?, authz_version = authz_version + 1, tokens_valid_after = ?, version = version + 1 WHERE id = ?")
                .bind(target.as_str())
                .bind(&reason)
                .bind(now)
                .bind(tokens_valid_after)
                .bind(u.id)
                .execute(&mut *tx)
                .await?;
            if target == UserStatus::Deleted {
                let placeholder = format!("deleted+{}@deleted.invalid", u.subject);
                sqlx::query("UPDATE iam_users SET email = ?, email_normalized = ?, phone_number = NULL, phone_verified = 0, mfa_required = 0, deleted_at = ? WHERE id = ?")
                    .bind(&placeholder)
                    .bind(&placeholder)
                    .bind(now)
                    .bind(u.id)
                    .execute(&mut *tx)
                    .await?;
                for table in ACCOUNT_TABLES.iter().chain(USER_OWNED_TABLES.iter()) {
                    sqlx::query(&format!("DELETE FROM {table} WHERE user_id = ?")).bind(u.id).execute(&mut *tx).await?;
                }
                // mails already sent to (or still queued for) the address carry it as their destination: erase them too. Only EMAIL
                // rows: the outbox also holds logout notifications and webhooks of other modules
                sqlx::query("DELETE FROM iam_outbox_messages WHERE message_type = 'EMAIL' AND destination = ?").bind(&u.email).execute(&mut *tx).await?;
            }
            let actor_kind = actor.map_or(Actor::System, |a| Actor::User(a.to_string()));
            self.platform
                .audit
                .audit(
                    &mut *tx,
                    AuditEntry::new(&format!("user.status.{}", target.as_str().to_lowercase()), Outcome::Success, actor_kind)
                        .target("user", &u.subject)
                        .tenant(u.primary_tenant_id)
                        .details(json!({"from": from.as_str(), "to": target.as_str(), "reason": reason}))
                        .source(ctx.ip(), ctx.request_id()),
                )
                .await?;
            Ok((u, from))
        }
        .await;
        let (u, from) = finish(tx, result).await?;
        self.publish(AccountEvent::UserStatusChanged {
            user_id: u.id,
            subject: u.subject,
            from,
            to: target,
            reason,
            actor: actor.map(str::to_string),
        });
        Ok(())
    }
}
