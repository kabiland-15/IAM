//! Accounts of people who sign in with an external identity provider (Google today).
//!
//! * A person already linked (provider + their id there) is signed in.
//! * An address nobody has: a new, confirmed account without a password.
//! * An address that already has an account is **never merged silently**: a six-digit code goes to the address and has to be typed in
//!   the same browser. If that account had never confirmed its address, its password is removed at the same time, because whoever
//!   chose it had not proven that the address was theirs.
//!
//! The provider must say the address is verified.

use chrono::Duration;
use iam_core::{EmailAddress, tokens};
use serde_json::json;
use sqlx::{MySql, Transaction};

use super::Accounts;
use super::error::AccountError;
use super::store::{DEFAULT_TENANT, finish, given_name_of, user_by_email, user_by_id};
use super::types::{AccountEvent, RequestContext, UserStatus, VerifiedUser};
use super::verification::{CODES_PER_HOUR, MAX_GUESSES, clean_code, new_code};
use crate::audit::{AuthEvent, Outcome, event_types};

/// An open link request: id, user, provider, the person's id and address there, and the code's hash.
type LinkRow = (u64, u64, u64, String, Option<String>, Option<String>);

/// What the provider vouched for.
#[derive(Debug, Clone, Default)]
pub struct ExternalProfile {
    pub subject: String,
    pub email: String,
    pub email_verified: bool,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FederatedOutcome {
    SignedIn(VerifiedUser),
    /// A code was mailed to the account's address; show the code page with this challenge.
    ConfirmLink {
        challenge: String,
    },
    /// Said to the person as one generic sentence; the reason is for the audit trail.
    Refused(&'static str),
}

async fn view(
    tx: &mut Transaction<'_, MySql>,
    user_id: u64,
    subject: String,
    tenant_id: u64,
) -> Result<VerifiedUser, sqlx::Error> {
    let name: Option<Option<String>> =
        sqlx::query_scalar("SELECT display_name FROM iam_user_profiles WHERE user_id = ?")
            .bind(user_id)
            .fetch_optional(&mut **tx)
            .await?;
    Ok(VerifiedUser {
        user_id,
        subject,
        name: name.flatten(),
        tenant_id,
    })
}

fn short(value: Option<&str>) -> Option<String> {
    value
        .map(|v| v.trim().chars().take(100).collect::<String>())
        .filter(|v| !v.is_empty())
}

impl Accounts {
    pub async fn federated_sign_in(
        &self,
        provider: &str,
        profile: &ExternalProfile,
        ctx: &RequestContext,
    ) -> Result<FederatedOutcome, AccountError> {
        let outcome = self.federated_in(provider, profile, ctx).await?;
        let mut event = AuthEvent::new(
            event_types::LOGIN,
            match outcome {
                FederatedOutcome::Refused(_) => Outcome::Failure,
                _ => Outcome::Success,
            },
        )
        .method(&provider.to_uppercase())
        .source(ctx.ip(), ctx.user_agent())
        .request(ctx.request_id());
        match &outcome {
            FederatedOutcome::SignedIn(u) => event = event.user(u.user_id, &u.subject),
            FederatedOutcome::Refused(why) => event = event.reason(why),
            FederatedOutcome::ConfirmLink { .. } => {
                event = event.details(json!({"step": "confirm_link"}))
            }
        }
        self.platform.audit.authentication(event).await;
        Ok(outcome)
    }

    async fn federated_in(
        &self,
        provider: &str,
        profile: &ExternalProfile,
        ctx: &RequestContext,
    ) -> Result<FederatedOutcome, AccountError> {
        if !profile.email_verified || profile.subject.is_empty() || profile.subject.len() > 255 {
            return Ok(FederatedOutcome::Refused("email_not_verified_by_provider"));
        }
        let Ok(email) = EmailAddress::parse(&profile.email) else {
            return Ok(FederatedOutcome::Refused("invalid_email"));
        };
        let row: Option<(u64, bool)> = sqlx::query_as(
            "SELECT id, allow_registration FROM iam_identity_providers WHERE provider_key = ?",
        )
        .bind(provider)
        .fetch_optional(&self.platform.pool)
        .await?;
        let Some((provider_id, may_register)) = row else {
            return Ok(FederatedOutcome::Refused("unknown_provider"));
        };
        let now = self.now().naive_utc();
        let mut tx = self.platform.pool.begin().await?;
        let mut registered = None;
        let result = async {
            let linked: Option<u64> = sqlx::query_scalar("SELECT user_id FROM iam_external_identities WHERE identity_provider_id = ? AND provider_subject = ?")
                .bind(provider_id)
                .bind(&profile.subject)
                .fetch_optional(&mut *tx)
                .await?;
            if let Some(user_id) = linked {
                let Some(u) = user_by_id(&mut *tx, user_id, true).await? else {
                    return Ok(FederatedOutcome::Refused("not_active"));
                };
                if u.status()? != UserStatus::Active {
                    return Ok(FederatedOutcome::Refused("not_active"));
                }
                sqlx::query("UPDATE iam_external_identities SET last_login_at = ? WHERE identity_provider_id = ? AND provider_subject = ?")
                    .bind(now)
                    .bind(provider_id)
                    .bind(&profile.subject)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query("UPDATE iam_users SET last_login_at = ? WHERE id = ?")
                    .bind(now)
                    .bind(user_id)
                    .execute(&mut *tx)
                    .await?;
                return Ok(FederatedOutcome::SignedIn(view(&mut tx, user_id, u.subject, u.primary_tenant_id).await?));
            }
            match user_by_email(&mut *tx, &email.normalized, true).await? {
                None => {
                    if !may_register {
                        return Ok(FederatedOutcome::Refused("registration_closed"));
                    }
                    let subject = tokens::new_subject();
                    let user_id = sqlx::query("INSERT INTO iam_users (subject, email, email_normalized, email_verified, email_verified_at, status, status_changed_at, created_at, last_login_at) VALUES (?,?,?,1,?,?,?,?,?)")
                        .bind(&subject)
                        .bind(&email.display)
                        .bind(&email.normalized)
                        .bind(now)
                        .bind(UserStatus::Active.as_str())
                        .bind(now)
                        .bind(now)
                        .bind(now)
                        .execute(&mut *tx)
                        .await?
                        .last_insert_id();
                    let given = short(profile.given_name.as_deref());
                    let family = short(profile.family_name.as_deref());
                    let display = [given.as_deref(), family.as_deref()].into_iter().flatten().collect::<Vec<_>>().join(" ");
                    sqlx::query("INSERT INTO iam_user_profiles (user_id, given_name, family_name, display_name, custom_attributes, created_at) VALUES (?,?,?,?,JSON_OBJECT(),?)")
                        .bind(user_id)
                        .bind(&given)
                        .bind(&family)
                        .bind((!display.is_empty()).then_some(&display))
                        .bind(now)
                        .execute(&mut *tx)
                        .await?;
                    self.link_identity(&mut tx, user_id, provider_id, &profile.subject, &email.display, now).await?;
                    registered = Some((user_id, subject.clone()));
                    Ok(FederatedOutcome::SignedIn(view(&mut tx, user_id, subject, DEFAULT_TENANT).await?))
                }
                Some(u) => {
                    if !matches!(u.status()?, UserStatus::Active | UserStatus::PendingVerification) {
                        return Ok(FederatedOutcome::Refused("not_active"));
                    }
                    let recent: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iam_account_link_requests WHERE user_id = ? AND created_at > ?")
                        .bind(u.id)
                        .bind(now - Duration::hours(1))
                        .fetch_one(&mut *tx)
                        .await?;
                    if recent >= CODES_PER_HOUR {
                        return Ok(FederatedOutcome::Refused("too_many_codes"));
                    }
                    sqlx::query("UPDATE iam_account_link_requests SET status = 'CANCELLED' WHERE user_id = ? AND status = 'PENDING'")
                        .bind(u.id)
                        .execute(&mut *tx)
                        .await?;
                    let (challenge, code, ttl) = (tokens::generate(), new_code(), self.platform.config.verification_ttl);
                    sqlx::query("INSERT INTO iam_account_link_requests (user_id, identity_provider_id, provider_subject, provider_email, provider_email_verified, token_hash, code_hash, expires_at, created_at, requested_ip) VALUES (?,?,?,?,1,?,?,?,?,?)")
                        .bind(u.id)
                        .bind(provider_id)
                        .bind(&profile.subject)
                        .bind(&email.display)
                        .bind(tokens::sha256_hex(&challenge))
                        .bind(self.code_hash(&challenge, &code))
                        .bind(now + ttl)
                        .bind(now)
                        .bind(ctx.ip().map(|s| s.chars().take(45).collect::<String>()))
                        .execute(&mut *tx)
                        .await?;
                    let name = given_name_of(&mut *tx, u.id).await?;
                    let content = self.templates().link_account(name.as_deref(), provider, &code, ttl);
                    self.enqueue(&mut tx, &u.email, &content).await?;
                    Ok(FederatedOutcome::ConfirmLink { challenge })
                }
            }
        }
        .await;
        let outcome = finish(tx, result).await?;
        if let Some((user_id, subject)) = registered {
            self.publish(AccountEvent::UserRegistered { user_id, subject });
        }
        Ok(outcome)
    }

    /// The code from the "link your account" mail. Every failure is [`AccountError::InvalidCode`].
    pub async fn confirm_link(
        &self,
        challenge: &str,
        code: &str,
        ctx: &RequestContext,
    ) -> Result<VerifiedUser, AccountError> {
        let Some(code) = clean_code(code).filter(|_| tokens::looks_like_token(challenge)) else {
            return Err(AccountError::InvalidCode);
        };
        let now = self.now().naive_utc();
        let pool = &self.platform.pool;
        let row: Option<LinkRow> = sqlx::query_as("SELECT id, user_id, identity_provider_id, provider_subject, provider_email, code_hash FROM iam_account_link_requests WHERE token_hash = ? AND status = 'PENDING' AND expires_at > ?")
            .bind(tokens::sha256_hex(challenge))
            .bind(now)
            .fetch_optional(pool)
            .await?;
        let Some((id, user_id, provider_id, subject_there, email_there, stored)) = row else {
            return Err(AccountError::InvalidCode);
        };
        let counted = sqlx::query("UPDATE iam_account_link_requests SET attempts = attempts + 1 WHERE id = ? AND attempts < ? AND status = 'PENDING'")
            .bind(id)
            .bind(MAX_GUESSES)
            .execute(pool)
            .await?
            .rows_affected()
            == 1;
        let right =
            stored.is_some_and(|s| tokens::constant_time_eq(&s, &self.code_hash(challenge, &code)));
        if !counted || !right {
            return Err(AccountError::InvalidCode);
        }
        let mut tx = pool.begin().await?;
        let result = async {
            let Some(u) = user_by_id(&mut *tx, user_id, true).await? else {
                return Err(AccountError::InvalidCode);
            };
            let status = u.status()?;
            if !matches!(status, UserStatus::Active | UserStatus::PendingVerification) {
                return Err(AccountError::InvalidCode);
            }
            let consumed = sqlx::query("UPDATE iam_account_link_requests SET status = 'CONFIRMED', confirmed_at = ? WHERE id = ? AND status = 'PENDING'")
                .bind(now)
                .bind(id)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                == 1;
            if !consumed {
                return Err(AccountError::InvalidCode);
            }
            if status == UserStatus::PendingVerification {
                sqlx::query("DELETE FROM iam_user_credentials WHERE user_id = ?")
                    .bind(user_id)
                    .execute(&mut *tx)
                    .await?;
                self.activate_verified(&mut tx, user_id, now).await?;
            }
            self.link_identity(&mut tx, user_id, provider_id, &subject_there, email_there.as_deref().unwrap_or(&u.email), now)
                .await?;
            Ok(view(&mut tx, user_id, u.subject, u.primary_tenant_id).await?)
        }
        .await;
        let user = finish(tx, result).await?;
        self.platform
            .audit
            .authentication(
                AuthEvent::new(event_types::LOGIN, Outcome::Success)
                    .user(user.user_id, &user.subject)
                    .source(ctx.ip(), ctx.user_agent())
                    .request(ctx.request_id())
                    .details(json!({"step": "identity_linked"})),
            )
            .await;
        Ok(user)
    }

    async fn link_identity(
        &self,
        tx: &mut Transaction<'_, MySql>,
        user_id: u64,
        provider_id: u64,
        provider_subject: &str,
        provider_email: &str,
        now: chrono::NaiveDateTime,
    ) -> Result<(), AccountError> {
        sqlx::query("INSERT INTO iam_external_identities (user_id, identity_provider_id, provider_subject, provider_email, provider_email_verified, linked_at, last_login_at) VALUES (?,?,?,?,1,?,?)")
            .bind(user_id)
            .bind(provider_id)
            .bind(provider_subject)
            .bind(provider_email)
            .bind(now)
            .bind(now)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }
}
