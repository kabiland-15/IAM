//! Direct (self-service) registration.
//!
//! **Anti-enumeration:** `register` has the same observable result (`Ok(())`) whether the address is new, already registered, or
//! suppressed; the difference is only in the mail sent to the address's owner. A password hash is ALWAYS computed first, so timing
//! does not differ either. Syntax / password-strength failures are reported: they say nothing about existing accounts.
//!
//! `register` returns a *challenge* for the code page (see `verification.rs`), also when nothing was sent, so that the answer is the
//! same for every address. Re-registering an unconfirmed address replaces the earlier (possibly hostile) password with the latest one.

use chrono::NaiveDateTime;
use iam_core::{EmailAddress, PasswordContext, tokens};
use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::{Map, Value, json};
use sqlx::types::Json;
use sqlx::{MySql, MySqlConnection, Transaction};

use super::Accounts;
use super::error::AccountError;
use super::profile::{phone, text};
use super::store::{
    DEFAULT_TENANT, credential_hash, finish, given_name_of, is_retryable, user_by_email,
};
use super::types::{AccountEvent, RegistrationRequest, RequestContext, UserStatus};
use crate::audit::{AuthEvent, Outcome, event_types};

const MAX_ATTEMPTS: u32 = 5;

fn required(field: &str, v: &str, max: usize) -> Result<String, AccountError> {
    text(field, v, max)?.ok_or_else(|| {
        AccountError::validation(&format!("invalid_{field}"), &format!("{field} is required"))
    })
}

struct Prepared<'a> {
    email: &'a EmailAddress,
    given: &'a str,
    family: &'a str,
    phone: Option<&'a str>,
    custom: &'a Map<String, Value>,
    hash: &'a str,
    challenge: &'a str,
}

impl Accounts {
    pub async fn register(
        &self,
        req: RegistrationRequest,
        ctx: &RequestContext,
    ) -> Result<String, AccountError> {
        let email = EmailAddress::parse(&req.email)?;
        let given = required("given_name", &req.given_name, 100)?;
        let family = required("family_name", &req.family_name, 100)?;
        let phone = match req.phone_number.as_deref() {
            Some(p) if !p.trim().is_empty() => Some(phone(p)?),
            _ => None,
        };
        self.platform.password_policy.require(
            &req.password,
            &PasswordContext {
                email: Some(email.normalized.clone()),
                given_name: Some(given.clone()),
                family_name: Some(family.clone()),
            },
        )?;
        let custom = req.custom_attributes.clone().unwrap_or_default();
        self.validate_custom_attributes(DEFAULT_TENANT, &custom, true, true)
            .await?;

        // always: identical work for new / existing / suppressed addresses (a timing side channel would otherwise reveal which)
        let hash = self.platform.hasher.hash(&req.password).await?;
        let challenge = tokens::generate();
        let prepared = Prepared {
            challenge: &challenge,
            email: &email,
            given: &given,
            family: &family,
            phone: phone.as_deref(),
            custom: &custom,
            hash: &hash,
        };

        let mut attempt = 0;
        let (path, event) = loop {
            attempt += 1;
            match self.register_once(&prepared, ctx).await {
                Ok(done) => break done,
                // a concurrent registration of the same address won (insert race, deadlock victim): look again. Whoever wins, the
                // outcome is valid ("latest submission wins" for pending accounts)
                Err(AccountError::Database(e)) if attempt < MAX_ATTEMPTS && is_retryable(&e) => {
                    let pause = 5 + u64::from(OsRng.next_u32() % 20) * u64::from(attempt);
                    tokio::time::sleep(std::time::Duration::from_millis(pause)).await;
                }
                Err(e) => return Err(e),
            }
        };
        if let Some(event) = event {
            self.publish(event);
        }
        // the identifier is a keyed hash: the audit trail never holds the typed address
        self.platform
            .audit
            .authentication(
                AuthEvent::new(event_types::REGISTRATION, Outcome::Success)
                    .identifier(self.platform.ident.hash(&email.normalized))
                    .method("PASSWORD")
                    .source(ctx.ip(), ctx.user_agent())
                    .request(ctx.request_id())
                    .details(json!({"path": path})),
            )
            .await;
        Ok(challenge)
    }

    async fn register_once(
        &self,
        p: &Prepared<'_>,
        ctx: &RequestContext,
    ) -> Result<(&'static str, Option<AccountEvent>), AccountError> {
        let mut tx = self.platform.pool.begin().await?;
        let result = self.register_in(&mut tx, p, ctx).await;
        finish(tx, result).await
    }

    async fn register_in(
        &self,
        tx: &mut Transaction<'_, MySql>,
        p: &Prepared<'_>,
        ctx: &RequestContext,
    ) -> Result<(&'static str, Option<AccountEvent>), AccountError> {
        let now = self.now().naive_utc();
        // row lock: same-address registrations run one at a time. If the row does not exist there is nothing to lock (READ COMMITTED:
        // no gap locks), so two creators can still both reach the INSERT; the unique key makes the second fail and `register` retries
        let existing = user_by_email(&mut **tx, &p.email.normalized, true).await?;
        let result = match existing {
            None => {
                let subject = tokens::new_subject();
                let user_id = sqlx::query("INSERT INTO iam_users (subject, email, email_normalized, status, status_changed_at, created_at, phone_number) VALUES (?,?,?,?,?,?,?)")
                    .bind(&subject)
                    .bind(&p.email.display)
                    .bind(&p.email.normalized)
                    .bind(UserStatus::PendingVerification.as_str())
                    .bind(now)
                    .bind(now)
                    .bind(p.phone)
                    .execute(&mut **tx)
                    .await?
                    .last_insert_id();
                self.store_password(tx, user_id, p.hash, now).await?;
                self.upsert_registration_profile(tx, user_id, p, now)
                    .await?;
                self.issue_code(
                    tx,
                    user_id,
                    &p.email.display,
                    Some(p.given),
                    p.challenge,
                    ctx,
                )
                .await?;
                (
                    "created",
                    Some(AccountEvent::UserRegistered { user_id, subject }),
                )
            }
            Some(u) => match u.status()? {
                UserStatus::PendingVerification => {
                    // self-registered (has a credential): the latest submission wins. An invited account (no credential) is left alone,
                    // or a stranger could hijack the administrator's invitation
                    // nothing is replaced once the code limit is reached: a new password must never pair with a code already sent
                    if credential_hash(&mut **tx, u.id).await?.is_some()
                        && self.may_send_code(tx, u.id).await?
                    {
                        self.store_password(tx, u.id, p.hash, now).await?;
                        self.upsert_registration_profile(tx, u.id, p, now).await?;
                        if let Some(phone) = p.phone {
                            sqlx::query("UPDATE iam_users SET phone_number = ?, phone_verified = 0, version = version + 1 WHERE id = ?").bind(phone).bind(u.id).execute(&mut **tx).await?;
                        }
                        self.issue_code(tx, u.id, &u.email, Some(p.given), p.challenge, ctx)
                            .await?;
                        ("pending_resent", None)
                    } else {
                        ("suppressed", None)
                    }
                }
                UserStatus::Active => {
                    let name = given_name_of(&mut **tx, u.id).await?;
                    let content = self.templates().account_already_exists(name.as_deref());
                    self.enqueue(tx, &u.email, &content).await?;
                    ("exists_notified", None)
                }
                // suspended / deactivated / deleted: say nothing
                _ => ("suppressed", None),
            },
        };
        Ok(result)
    }

    async fn upsert_registration_profile(
        &self,
        conn: &mut MySqlConnection,
        user_id: u64,
        p: &Prepared<'_>,
        now: NaiveDateTime,
    ) -> Result<(), AccountError> {
        sqlx::query("INSERT INTO iam_user_profiles (user_id, given_name, family_name, display_name, custom_attributes, created_at) VALUES (?,?,?,?,?,?) \
                     ON DUPLICATE KEY UPDATE given_name = VALUES(given_name), family_name = VALUES(family_name), display_name = VALUES(display_name), custom_attributes = VALUES(custom_attributes), version = version + 1")
            .bind(user_id)
            .bind(p.given)
            .bind(p.family)
            .bind(format!("{} {}", p.given, p.family))
            .bind(Json(p.custom))
            .bind(now)
            .execute(conn)
            .await?;
        Ok(())
    }
}
