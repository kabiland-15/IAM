//! Password sign-in, with every defence in one place.
//!
//! * **Generic failure.** Unknown address, wrong password, account not active, account locked: the caller gets the same `Invalid`, after
//!   the same Argon2 work (a dummy verification stands in when there is no account), so neither the message nor the timing says which.
//!   The real reason goes to `iam_authentication_events` only.
//! * **Throttling** before any hashing: per source address and per typed identifier (a keyed hash, so unknown addresses are counted
//!   too and a spray of one password over many accounts is visible). In-memory: right for one process; the `Throttle` is the one thing
//!   to put in Redis when there are several IAM instances.
//! * **Account lock-out** that survives a restart and every instance: five consecutive failures lock the password for a minute, doubling
//!   each time up to an hour. A password reset clears it. (A lock can be used to annoy a victim; it is short and never blocks recovery.)
//! * **Bounded Argon2**: if the hashing capacity is exhausted the answer is "busy", never an out-of-memory crash.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use iam_core::{Clock, EmailAddress};
use sqlx::FromRow;

use crate::audit::{AuthEvent, Outcome, event_types};
use crate::platform::Platform;

pub const MAX_FAILURES_BEFORE_LOCK: u32 = 5;
const WINDOW: Duration = Duration::minutes(15);
const PER_IP: usize = 40;
const PER_IDENTIFIER: usize = 10;
const MAX_TRACKED_KEYS: usize = 100_000;

/// Sliding-window failure counter. Bounded, so an attacker cannot grow it without limit.
pub struct Throttle {
    clock: Arc<dyn Clock>,
    failures: Mutex<HashMap<String, Vec<DateTime<Utc>>>>,
}

impl Throttle {
    pub fn new(clock: Arc<dyn Clock>) -> Throttle {
        Throttle {
            clock,
            failures: Mutex::new(HashMap::new()),
        }
    }

    /// Seconds to wait if `key` has `max` or more failures in the window.
    pub fn retry_after(&self, key: &str, max: usize) -> Option<u64> {
        let now = self.clock.now();
        let mut map = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        let list = map.get_mut(key)?;
        list.retain(|t| now - *t < WINDOW);
        if list.len() >= max {
            let oldest = list.iter().min().copied()?;
            Some((WINDOW - (now - oldest)).num_seconds().max(1) as u64)
        } else {
            None
        }
    }

    pub fn failure(&self, key: &str) {
        let now = self.clock.now();
        let mut map = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_TRACKED_KEYS && !map.contains_key(key) {
            map.retain(|_, v| v.iter().any(|t| now - *t < WINDOW));
            if map.len() >= MAX_TRACKED_KEYS {
                map.clear(); // under a flood of distinct keys, forgetting is better than growing; the per-account lock still holds
            }
        }
        map.entry(key.to_string()).or_default().push(now);
    }

    pub fn clear(&self, key: &str) {
        self.failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }
}

#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub user_id: u64,
    pub subject: String,
    pub name: Option<String>,
    pub tenant_id: u64,
    pub must_change_password: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginError {
    /// Wrong credentials, for whatever reason. Never says which.
    Invalid,
    /// The password is right but the e-mail address was never confirmed: the person is taken to the code page.
    Unverified {
        user_id: u64,
    },
    RateLimited {
        retry_after_seconds: u64,
    },
    /// Password hashing capacity is exhausted: try again shortly.
    Busy,
    Internal,
}

pub struct Attempt<'a> {
    pub email: &'a str,
    pub password: &'a str,
    pub ip: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub request_id: Option<&'a str>,
}

#[derive(FromRow)]
struct Row {
    id: u64,
    subject: String,
    status: String,
    primary_tenant_id: u64,
    password_hash: Option<String>,
    locked_until: Option<NaiveDateTime>,
    lockout_count: Option<u32>,
    must_change_password: Option<bool>,
    display_name: Option<String>,
}

#[derive(Clone)]
pub struct Login {
    platform: Platform,
    throttle: Arc<Throttle>,
}

impl Login {
    pub fn new(platform: Platform) -> Login {
        let throttle = Arc::new(Throttle::new(platform.clock.clone()));
        Login { platform, throttle }
    }

    pub async fn authenticate(&self, a: Attempt<'_>) -> Result<AuthenticatedUser, LoginError> {
        let parsed = EmailAddress::parse(a.email).ok();
        let identity = parsed
            .as_ref()
            .map(|e| e.normalized.clone())
            .unwrap_or_else(|| a.email.trim().to_lowercase().chars().take(320).collect());
        let id_key = format!("id:{}", self.platform.ident.hash(&identity));
        let ip_key = a.ip.map(|ip| format!("ip:{ip}"));
        let event = |outcome: Outcome| {
            AuthEvent::new(event_types::LOGIN, outcome)
                .method("PASSWORD")
                .identifier(self.platform.ident.hash(&identity))
                .source(a.ip, a.user_agent)
                .request(a.request_id)
        };

        let blocked = self.throttle.retry_after(&id_key, PER_IDENTIFIER).max(
            ip_key
                .as_deref()
                .and_then(|k| self.throttle.retry_after(k, PER_IP)),
        );
        if let Some(seconds) = blocked {
            self.platform
                .audit
                .authentication(event(Outcome::Blocked).reason("rate_limited"))
                .await;
            return Err(LoginError::RateLimited {
                retry_after_seconds: seconds,
            });
        }
        let fail = |reason: &'static str| {
            self.throttle.failure(&id_key);
            if let Some(k) = &ip_key {
                self.throttle.failure(k);
            }
            reason
        };

        let Some(email) = parsed else {
            self.platform
                .hasher
                .verify_dummy(a.password)
                .await
                .map_err(|_| LoginError::Busy)?;
            self.platform
                .audit
                .authentication(event(Outcome::Failure).reason(fail("invalid_email")))
                .await;
            return Err(LoginError::Invalid);
        };
        let row: Option<Row> = sqlx::query_as(
            "SELECT u.id, u.subject, u.status, u.primary_tenant_id, c.password_hash, c.locked_until, c.lockout_count, c.must_change_password, p.display_name \
             FROM iam_users u LEFT JOIN iam_user_credentials c ON c.user_id = u.id LEFT JOIN iam_user_profiles p ON p.user_id = u.id WHERE u.email_normalized = ?")
            .bind(&email.normalized)
            .fetch_optional(&self.platform.pool)
            .await
            .map_err(|e| {
                tracing::error!("sign-in lookup failed: {e}");
                LoginError::Internal
            })?;

        let now = self.platform.clock.now();
        let (row, stored) = match row {
            Some(r) if r.password_hash.is_some() => {
                let h = r.password_hash.clone().unwrap_or_default();
                (Some(r), h)
            }
            other => (other, String::new()),
        };
        let Some(user) = row.filter(|_| !stored.is_empty()) else {
            self.platform
                .hasher
                .verify_dummy(a.password)
                .await
                .map_err(|_| LoginError::Busy)?;
            self.platform
                .audit
                .authentication(event(Outcome::Failure).reason(fail("unknown_user_or_no_password")))
                .await;
            return Err(LoginError::Invalid);
        };
        let who = |e: AuthEvent| e.user(user.id, &user.subject);

        // an unconfirmed account takes the same path, and learns it is unconfirmed only with the right password
        if user.status != "ACTIVE" && user.status != "PENDING_VERIFICATION" {
            self.platform
                .hasher
                .verify_dummy(a.password)
                .await
                .map_err(|_| LoginError::Busy)?;
            self.platform
                .audit
                .authentication(who(event(Outcome::Failure).reason(fail("not_active"))))
                .await;
            return Err(LoginError::Invalid);
        }
        if user.locked_until.is_some_and(|t| t > now.naive_utc()) {
            self.platform
                .hasher
                .verify_dummy(a.password)
                .await
                .map_err(|_| LoginError::Busy)?;
            self.platform
                .audit
                .authentication(who(event(Outcome::Failure).reason(fail("locked"))))
                .await;
            return Err(LoginError::Invalid);
        }

        let good = self
            .platform
            .hasher
            .verify(a.password, &stored)
            .await
            .map_err(|_| LoginError::Busy)?;
        if !good {
            fail("bad_password");
            self.record_bad_password(user.id, user.lockout_count.unwrap_or(0), &user.subject, &a)
                .await;
            self.platform
                .audit
                .authentication(who(event(Outcome::Failure).reason("bad_password")))
                .await;
            return Err(LoginError::Invalid);
        }

        if user.status == "PENDING_VERIFICATION" {
            self.platform
                .audit
                .authentication(who(event(Outcome::Failure).reason("not_verified")))
                .await;
            return Err(LoginError::Unverified { user_id: user.id });
        }

        // success: reset the counters, upgrade the hash if the policy got stronger, remember the sign-in
        let upgraded = if self.platform.hasher.needs_rehash(&stored) {
            self.platform.hasher.hash(a.password).await.ok()
        } else {
            None
        };
        let _ = sqlx::query("UPDATE iam_user_credentials SET failed_attempts = 0, last_failed_at = NULL, locked_until = NULL, lockout_count = 0, password_hash = COALESCE(?, password_hash), hash_policy_version = IF(? IS NULL, hash_policy_version, ?) WHERE user_id = ?")
            .bind(upgraded.as_deref())
            .bind(upgraded.as_deref())
            .bind(self.platform.hasher.policy_version())
            .bind(user.id)
            .execute(&self.platform.pool)
            .await;
        let _ = sqlx::query("UPDATE iam_users SET last_login_at = ? WHERE id = ?")
            .bind(now.naive_utc())
            .bind(user.id)
            .execute(&self.platform.pool)
            .await;
        self.throttle.clear(&id_key);
        self.platform
            .audit
            .authentication(who(event(Outcome::Success)))
            .await;
        Ok(AuthenticatedUser {
            user_id: user.id,
            subject: user.subject,
            name: user.display_name,
            tenant_id: user.primary_tenant_id,
            must_change_password: user.must_change_password.unwrap_or(false),
        })
    }

    async fn record_bad_password(
        &self,
        user_id: u64,
        lockout_count: u32,
        subject: &str,
        a: &Attempt<'_>,
    ) {
        let now = self.platform.clock.now().naive_utc();
        let _ = sqlx::query("UPDATE iam_user_credentials SET failed_attempts = failed_attempts + 1, last_failed_at = ? WHERE user_id = ?").bind(now).bind(user_id).execute(&self.platform.pool).await;
        let minutes = (1i64 << lockout_count.min(6)).min(60);
        // one conditional UPDATE decides, so two parallel wrong guesses cannot both skip (or both apply) the lock
        let locked = sqlx::query("UPDATE iam_user_credentials SET locked_until = ?, lockout_count = lockout_count + 1, failed_attempts = 0 WHERE user_id = ? AND failed_attempts >= ?")
            .bind(now + Duration::minutes(minutes))
            .bind(user_id)
            .bind(MAX_FAILURES_BEFORE_LOCK)
            .execute(&self.platform.pool)
            .await;
        if locked.map(|r| r.rows_affected() > 0).unwrap_or(false) {
            self.platform
                .audit
                .authentication(
                    AuthEvent::new(event_types::ACCOUNT_LOCKED, Outcome::Blocked)
                        .user(user_id, subject)
                        .source(a.ip, a.user_agent)
                        .request(a.request_id)
                        .details(serde_json::json!({"minutes": minutes})),
                )
                .await;
        }
    }
}
