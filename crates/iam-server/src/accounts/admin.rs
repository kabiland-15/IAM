//! Administrator-created accounts. No password is ever chosen by the administrator: the user receives an invitation link and sets
//! their own. The account stays PENDING (and without a credential) until then, which also makes it immune to "registration
//! hijacking": registering the invited address does nothing (see `registration.rs`).

use iam_core::{EmailAddress, tokens};
use serde_json::json;
use sqlx::types::Json;

use super::Accounts;
use super::error::AccountError;
use super::links::ResetKind;
use super::profile::{phone, text};
use super::store::{DEFAULT_TENANT, finish, user_by_email, user_by_id};
use super::types::{AdminCreateUserRequest, RequestContext, UserStatus, UserView};
use crate::audit::{Actor, AuditEntry, Outcome};

fn email_in_use() -> AccountError {
    AccountError::validation(
        "email_in_use",
        "A user with this e-mail address already exists.",
    )
}

impl Accounts {
    pub async fn admin_create_user(
        &self,
        actor_subject: &str,
        req: AdminCreateUserRequest,
        ctx: &RequestContext,
    ) -> Result<UserView, AccountError> {
        let email = EmailAddress::parse(&req.email)?;
        let given = text("given_name", &req.given_name, 100)?;
        let family = text("family_name", &req.family_name, 100)?;
        let (Some(given), Some(family)) = (given, family) else {
            return Err(AccountError::validation(
                "invalid_name",
                "Given and family name are required.",
            ));
        };
        let phone = match req.phone_number.as_deref() {
            Some(p) if !p.trim().is_empty() => Some(phone(p)?),
            _ => None,
        };
        let custom = req.custom_attributes.clone().unwrap_or_default();
        self.validate_custom_attributes(DEFAULT_TENANT, &custom, false, false)
            .await?;

        let mut tx = self.platform.pool.begin().await?;
        let result = async {
            // pre-check for a clear error; the unique key below is the real guard against two administrators racing
            if user_by_email(&mut *tx, &email.normalized, false).await?.is_some() {
                return Err(email_in_use());
            }
            let now = self.now().naive_utc();
            let subject = tokens::new_subject();
            let inserted = sqlx::query("INSERT INTO iam_users (subject, email, email_normalized, status, status_changed_at, created_at, phone_number, mfa_required) VALUES (?,?,?,?,?,?,?,?)")
                .bind(&subject)
                .bind(&email.display)
                .bind(&email.normalized)
                .bind(UserStatus::PendingVerification.as_str())
                .bind(now)
                .bind(now)
                .bind(&phone)
                .bind(req.mfa_required)
                .execute(&mut *tx)
                .await;
            let user_id = match inserted {
                Ok(r) => r.last_insert_id(),
                Err(sqlx::Error::Database(e)) if e.is_unique_violation() => return Err(email_in_use()),
                Err(e) => return Err(e.into()),
            };
            sqlx::query("INSERT INTO iam_user_profiles (user_id, given_name, family_name, display_name, custom_attributes, created_at) VALUES (?,?,?,?,?,?)")
                .bind(user_id)
                .bind(&given)
                .bind(&family)
                .bind(format!("{given} {family}"))
                .bind(Json(&custom))
                .bind(now)
                .execute(&mut *tx)
                .await?;
            self.issue_reset(&mut tx, user_id, &email.display, Some(&given), ctx, ResetKind::Invitation).await?;
            self.platform
                .audit
                .audit(
                    &mut *tx,
                    AuditEntry::new("user.create", Outcome::Success, Actor::User(actor_subject.to_string())).target("user", &subject).tenant(DEFAULT_TENANT).details(json!({"mfa_required": req.mfa_required})).source(ctx.ip(), ctx.request_id()),
                )
                .await?;
            let created = user_by_id(&mut *tx, user_id, false).await?.ok_or_else(|| AccountError::Internal("the created user vanished".into()))?;
            Ok::<_, AccountError>(created)
        }
        .await;
        let created = finish(tx, result).await?;
        Ok(UserView::from_parts(
            &created,
            Some(given.clone()),
            Some(family.clone()),
            Some(format!("{given} {family}")),
        ))
    }
}
