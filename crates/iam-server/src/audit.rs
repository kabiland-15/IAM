//! The security trail, written to two append-only tables (`iam_audit_logs`, `iam_authentication_events`; monthly partitions, no foreign
//! keys, so the application account can be given INSERT and SELECT only).
//!
//! * [`Audit::audit`] is an administrative / security-relevant change. It runs on the CALLER'S transaction (same-transaction guarantee:
//!   no change without its audit row, no audit row for a change that rolled back) and returns the error if it cannot write, so the
//!   change then does not happen.
//! * [`Audit::authentication`] is an authentication event. It runs on its own connection, so a FAILED sign-in is recorded even though
//!   the caller's transaction rolls back, and a failure to write it is logged but never breaks the request.

use std::sync::{Arc, OnceLock};

use chrono::{DateTime, Utc};
use iam_core::Clock;
use regex::Regex;
use serde_json::{Map, Value};
use sqlx::{Executor, MySql, MySqlPool};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Failure,
    Denied,
    Challenge,
    Blocked,
}

impl Outcome {
    fn name(self) -> &'static str {
        match self {
            Outcome::Success => "SUCCESS",
            Outcome::Failure => "FAILURE",
            Outcome::Denied => "DENIED",
            Outcome::Challenge => "CHALLENGE",
            Outcome::Blocked => "BLOCKED",
        }
    }
}

/// Stable names for `iam_authentication_events.event_type`.
pub mod event_types {
    pub const REGISTRATION: &str = "REGISTRATION";
    pub const EMAIL_VERIFICATION: &str = "EMAIL_VERIFICATION";
    pub const LOGIN: &str = "LOGIN";
    pub const LOGOUT: &str = "LOGOUT";
    pub const PASSWORD_RESET_REQUEST: &str = "PASSWORD_RESET_REQUEST";
    pub const PASSWORD_RESET: &str = "PASSWORD_RESET";
    pub const PASSWORD_CHANGE: &str = "PASSWORD_CHANGE";
    pub const ACCOUNT_LOCKED: &str = "ACCOUNT_LOCKED";
    pub const TOKEN_ISSUED: &str = "TOKEN_ISSUED";
    pub const REFRESH_REUSE_DETECTED: &str = "REFRESH_REUSE_DETECTED";
}

/// One row of `iam_authentication_events`.
#[derive(Debug, Clone)]
pub struct AuthEvent {
    pub event_type: &'static str,
    pub outcome: Outcome,
    pub user_id: Option<u64>,
    pub subject: Option<String>,
    /// Keyed HMAC of the identifier that was TYPED (never the address itself).
    pub identifier_hmac: Option<String>,
    pub method: Option<String>,
    pub failure_reason: Option<String>,
    pub client_id: Option<String>,
    pub session_sid: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub request_id: Option<String>,
    pub details: Option<Value>,
}

impl AuthEvent {
    pub fn new(event_type: &'static str, outcome: Outcome) -> AuthEvent {
        AuthEvent {
            event_type,
            outcome,
            user_id: None,
            subject: None,
            identifier_hmac: None,
            method: None,
            failure_reason: None,
            client_id: None,
            session_sid: None,
            ip: None,
            user_agent: None,
            request_id: None,
            details: None,
        }
    }
    pub fn user(mut self, id: u64, subject: &str) -> Self {
        self.user_id = Some(id);
        self.subject = Some(subject.to_string());
        self
    }
    pub fn identifier(mut self, hmac: String) -> Self {
        self.identifier_hmac = Some(hmac);
        self
    }
    pub fn method(mut self, m: &str) -> Self {
        self.method = Some(m.to_string());
        self
    }
    pub fn reason(mut self, r: &str) -> Self {
        self.failure_reason = Some(r.to_string());
        self
    }
    pub fn client(mut self, c: &str) -> Self {
        self.client_id = Some(c.to_string());
        self
    }
    pub fn session(mut self, sid: &str) -> Self {
        self.session_sid = Some(sid.to_string());
        self
    }
    pub fn source(mut self, ip: Option<&str>, user_agent: Option<&str>) -> Self {
        self.ip = ip.map(str::to_string);
        self.user_agent = user_agent.map(str::to_string);
        self
    }
    pub fn request(mut self, id: Option<&str>) -> Self {
        self.request_id = id.map(str::to_string);
        self
    }
    pub fn details(mut self, d: Value) -> Self {
        self.details = Some(d);
        self
    }
}

#[derive(Debug, Clone)]
pub enum Actor {
    User(String),
    Client(String),
    System,
}

/// One row of `iam_audit_logs`: who did what to which object.
#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub actor: Actor,
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub tenant_id: Option<u64>,
    pub outcome: Outcome,
    pub details: Option<Value>,
    pub ip: Option<String>,
    pub request_id: Option<String>,
    pub session_sid: Option<String>,
}

impl AuditEntry {
    pub fn new(action: &str, outcome: Outcome, actor: Actor) -> AuditEntry {
        AuditEntry {
            actor,
            action: action.to_string(),
            target_type: None,
            target_id: None,
            tenant_id: None,
            outcome,
            details: None,
            ip: None,
            request_id: None,
            session_sid: None,
        }
    }
    pub fn target(mut self, kind: &str, id: &str) -> Self {
        self.target_type = Some(kind.to_string());
        self.target_id = Some(id.to_string());
        self
    }
    pub fn tenant(mut self, id: u64) -> Self {
        self.tenant_id = Some(id);
        self
    }
    pub fn details(mut self, d: Value) -> Self {
        self.details = Some(d);
        self
    }
    pub fn source(mut self, ip: Option<&str>, request_id: Option<&str>) -> Self {
        self.ip = ip.map(str::to_string);
        self.request_id = request_id.map(str::to_string);
        self
    }
}

fn sensitive() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)(pass(word|wd)?|secret|token|authorization|credential|code_verifier|verifier|refresh|private|cookie|api[_-]?key|otp)").unwrap())
}

/// Defence in depth: whatever a caller puts into `details`, secrets never reach the audit tables.
pub fn sanitize(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, val)| {
                    (
                        k.clone(),
                        if sensitive().is_match(k) {
                            Value::String("[REDACTED]".into())
                        } else {
                            sanitize(val)
                        },
                    )
                })
                .collect::<Map<_, _>>(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(sanitize).collect()),
        Value::String(s) if s.chars().count() > 500 => {
            Value::String(format!("{}...", s.chars().take(500).collect::<String>()))
        }
        other => other.clone(),
    }
}

fn cut(s: &Option<String>, max: usize) -> Option<String> {
    s.as_ref().map(|v| v.chars().take(max).collect())
}

#[derive(Debug, Clone)]
pub struct LoginHistoryEntry {
    pub occurred_at: DateTime<Utc>,
    pub event_type: String,
    pub outcome: String,
    pub auth_method: Option<String>,
    pub failure_reason: Option<String>,
    pub client_id: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Clone)]
pub struct Audit {
    pool: MySqlPool,
    clock: Arc<dyn Clock>,
}

impl Audit {
    pub fn new(pool: MySqlPool, clock: Arc<dyn Clock>) -> Audit {
        Audit { pool, clock }
    }

    /// Administrative / security change. Pass the caller's transaction (`&mut *tx`) to join it; fails if it cannot write.
    pub async fn audit<'e, E: Executor<'e, Database = MySql>>(
        &self,
        ex: E,
        e: AuditEntry,
    ) -> Result<(), sqlx::Error> {
        let (actor_type, actor_subject, actor_client) = match &e.actor {
            Actor::User(s) => ("USER", Some(s.clone()), None),
            Actor::Client(c) => ("CLIENT", None, Some(c.clone())),
            Actor::System => ("SYSTEM", None, None),
        };
        let details = e.details.as_ref().map(|d| sanitize(d).to_string());
        sqlx::query("INSERT INTO iam_audit_logs (occurred_at, actor_type, actor_subject, actor_client_id, action, target_type, target_id, tenant_id, outcome, details, ip_address, request_id, session_sid) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind(self.clock.now().naive_utc())
            .bind(actor_type)
            .bind(actor_subject)
            .bind(cut(&actor_client, 100))
            .bind(e.action.chars().take(80).collect::<String>())
            .bind(cut(&e.target_type, 40))
            .bind(cut(&e.target_id, 100))
            .bind(e.tenant_id)
            .bind(e.outcome.name())
            .bind(details)
            .bind(cut(&e.ip, 45))
            .bind(cut(&e.request_id, 64))
            .bind(e.session_sid)
            .execute(ex)
            .await
            .map(|_| ())
    }

    /// Same as [`Audit::audit`] on its own connection, for actions that have no transaction of their own.
    pub async fn audit_now(&self, e: AuditEntry) -> Result<(), sqlx::Error> {
        self.audit(&self.pool, e).await
    }

    /// Authentication event on its own connection. Never fails the caller.
    pub async fn authentication(&self, e: AuthEvent) {
        let details = e.details.as_ref().map(|d| sanitize(d).to_string());
        let result = sqlx::query("INSERT INTO iam_authentication_events (occurred_at, event_type, outcome, user_id, subject, login_identifier_hmac, auth_method, failure_reason, client_id, session_sid, ip_address, user_agent, request_id, details) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind(self.clock.now().naive_utc())
            .bind(e.event_type)
            .bind(e.outcome.name())
            .bind(e.user_id)
            .bind(e.subject)
            .bind(e.identifier_hmac)
            .bind(cut(&e.method, 32))
            .bind(cut(&e.failure_reason, 64))
            .bind(cut(&e.client_id, 100))
            .bind(e.session_sid)
            .bind(cut(&e.ip, 45))
            .bind(cut(&e.user_agent, 512))
            .bind(cut(&e.request_id, 64))
            .bind(details)
            .execute(&self.pool)
            .await;
        if let Err(err) = result {
            // never let a logging problem turn into a sign-in problem (or into an information leak)
            tracing::error!(
                "could not record authentication event {}: {}",
                e.event_type,
                err.to_string().chars().take(120).collect::<String>()
            );
        }
    }

    /// Newest first. Only sign-in related events; `limit` is capped at 500.
    pub async fn login_history(
        &self,
        user_id: u64,
        limit: i64,
    ) -> Result<Vec<LoginHistoryEntry>, sqlx::Error> {
        let rows: Vec<(chrono::NaiveDateTime, String, String, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT occurred_at, event_type, outcome, auth_method, failure_reason, client_id, ip_address, user_agent FROM iam_authentication_events WHERE user_id = ? AND event_type IN ('LOGIN','LOGOUT','PASSWORD_RESET','PASSWORD_CHANGE','ACCOUNT_LOCKED','TOKEN_ISSUED','REFRESH_REUSE_DETECTED') ORDER BY occurred_at DESC, id DESC LIMIT ?")
            .bind(user_id)
            .bind(limit.clamp(1, 500))
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .into_iter()
            .map(
                |(
                    at,
                    event_type,
                    outcome,
                    auth_method,
                    failure_reason,
                    client_id,
                    ip,
                    user_agent,
                )| LoginHistoryEntry {
                    occurred_at: at.and_utc(),
                    event_type,
                    outcome,
                    auth_method,
                    failure_reason,
                    client_id,
                    ip,
                    user_agent,
                },
            )
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn secrets_are_redacted_at_any_depth_and_long_values_cut() {
        let v = sanitize(
            &json!({"password":"hunter2","new_password":"x","Authorization":"Bearer abc","refresh_token":"r","nested":{"client_secret":"s","ok":"visible"},"note":"x".repeat(900),"list":[{"otp":"123456"}]}),
        );
        let text = v.to_string();
        for leaked in ["hunter2", "Bearer abc", "\"s\"", "123456"] {
            assert!(!text.contains(leaked), "{leaked} leaked: {text}");
        }
        assert!(text.contains("visible") && text.contains("[REDACTED]"));
        assert!(text.len() < 900);
    }
}
