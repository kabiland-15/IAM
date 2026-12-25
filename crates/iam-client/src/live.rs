//! The calls that go to the IAM service while the application runs: "is this token still good?" and the two
//! authorization questions. All of them use HTTP Basic with the application's confidential client, all go through the
//! one circuit breaker, and none of them ever answers "yes" on a failure.

use std::sync::Mutex;
use std::time::Duration;

use reqwest::Url;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::breaker::Breaker;
use crate::cache::{CAPACITY, TtlCache};
use crate::config::{IntrospectionAuth, Resolved};
use crate::error::CallError;
use crate::http::read_limited;

/// The most an answer from these calls may weigh.
const MAX_REPLY_BYTES: usize = 64 * 1024;
/// A context answer is never remembered longer than this, whatever `cache_ttl_seconds` says.
const MAX_CONTEXT_TTL: Duration = Duration::from_secs(300);

/// What a person may do in this application, as the IAM service sees it right now.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AuthorizationContext {
    /// Is the person known and in good standing?
    pub active: bool,
    /// `ACTIVE`, or the reason they are not.
    #[serde(default)]
    pub status: String,
    /// May they use this application at all?
    #[serde(default)]
    pub app_access: bool,
    pub name: Option<String>,
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Changes whenever the person's rights change.
    #[serde(default)]
    pub authz_version: u64,
    #[serde(default)]
    pub policy_epoch: u64,
    /// How long this answer may be reused, in seconds.
    #[serde(default)]
    pub cache_ttl_seconds: u64,
}

impl AuthorizationContext {
    /// Does the person hold this permission, and are they allowed in at all?
    pub fn allows(&self, permission: &str) -> bool {
        self.active && self.app_access && self.permissions.iter().any(|p| p == permission)
    }
}

/// One thing to ask about: a permission, optionally on one resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PermissionCheck {
    pub permission: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
}

impl PermissionCheck {
    pub fn new(permission: impl Into<String>) -> Self {
        PermissionCheck {
            permission: permission.into(),
            resource_type: None,
            resource_id: None,
        }
    }

    pub fn on(mut self, resource_type: impl Into<String>, resource_id: impl Into<String>) -> Self {
        self.resource_type = Some(resource_type.into());
        self.resource_id = Some(resource_id.into());
        self
    }
}

/// The answer to one [`PermissionCheck`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CheckResult {
    pub permission: String,
    pub authorized: bool,
}

#[derive(Deserialize)]
struct CheckReply {
    results: Vec<CheckResult>,
}

#[derive(Deserialize)]
struct IntrospectReply {
    active: bool,
}

pub(crate) struct Live {
    http: reqwest::Client,
    auth: Option<IntrospectionAuth>,
    application: String,
    audience: String,
    introspect_url: Url,
    context_url: Url,
    check_url: Url,
    positive_ttl: Duration,
    negative_ttl: Duration,
    breaker: Breaker,
    /// Whether a token (by `jti`) is still good. Only ever filled for tokens that already passed local verification.
    verdicts: Mutex<TtlCache<String, bool>>,
    contexts: Mutex<TtlCache<(String, Option<String>), AuthorizationContext>>,
}

impl Live {
    pub fn new(http: reqwest::Client, config: &Resolved) -> Live {
        Live {
            http,
            auth: config.auth.clone(),
            application: config.application.clone(),
            audience: config.audience.clone(),
            introspect_url: config.introspect_url.clone(),
            context_url: config.context_url.clone(),
            check_url: config.check_url.clone(),
            positive_ttl: config.live_cache_ttl,
            negative_ttl: config.negative_cache_ttl,
            breaker: Breaker::new(config.breaker_threshold, config.breaker_open_for),
            verdicts: Mutex::new(TtlCache::new(CAPACITY)),
            contexts: Mutex::new(TtlCache::new(CAPACITY)),
        }
    }

    // The caches hold plain values; a panic elsewhere cannot leave one half-written.
    fn verdicts(&self) -> std::sync::MutexGuard<'_, TtlCache<String, bool>> {
        self.verdicts.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn contexts(
        &self,
    ) -> std::sync::MutexGuard<'_, TtlCache<(String, Option<String>), AuthorizationContext>> {
        self.contexts.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Is the token (already verified locally, with this `jti`) still good at the IAM service?
    /// `Ok(false)` means it was revoked or its session ended. Errors mean "could not find out", which the caller treats
    /// as a refusal.
    pub async fn token_is_active(&self, token: &str, jti: &str) -> Result<bool, CallError> {
        if let Some(known) = self.verdicts().get(&jti.to_string(), Instant::now()) {
            return Ok(known);
        }
        let body = serde_json::json!({ "token": token, "expected_audience": self.audience });
        let reply: IntrospectReply = self.post(&self.introspect_url, &body).await?;
        let ttl = if reply.active {
            self.positive_ttl
        } else {
            self.negative_ttl
        };
        self.verdicts()
            .insert(jti.to_string(), reply.active, ttl, Instant::now());
        Ok(reply.active)
    }

    pub async fn context(
        &self,
        subject: &str,
        tenant_id: Option<&str>,
    ) -> Result<AuthorizationContext, CallError> {
        let key = (subject.to_string(), tenant_id.map(str::to_string));
        if let Some(known) = self.contexts().get(&key, Instant::now()) {
            return Ok(known);
        }
        let mut body = serde_json::json!({ "subject": subject, "application": self.application });
        if let Some(tenant) = tenant_id {
            body["tenant_id"] = serde_json::Value::from(tenant);
        }
        let context: AuthorizationContext = self.post(&self.context_url, &body).await?;
        let ttl = Duration::from_secs(context.cache_ttl_seconds).min(MAX_CONTEXT_TTL);
        self.contexts()
            .insert(key, context.clone(), ttl, Instant::now());
        Ok(context)
    }

    pub async fn check(
        &self,
        subject: &str,
        checks: &[PermissionCheck],
    ) -> Result<Vec<CheckResult>, CallError> {
        let body = serde_json::json!({
            "subject": subject,
            "application": self.application,
            "checks": checks,
        });
        let reply: CheckReply = self.post(&self.check_url, &body).await?;
        // One answer per question, in order. Anything else is an answer we cannot trust to line up, so it is no answer.
        let lines_up = reply.results.len() == checks.len()
            && reply
                .results
                .iter()
                .zip(checks)
                .all(|(result, check)| result.permission == check.permission);
        if !lines_up {
            return Err(CallError::Unavailable(
                "the IAM service answered a different set of checks than were asked".into(),
            ));
        }
        Ok(reply.results)
    }

    /// One authenticated JSON POST, through the breaker.
    async fn post<T: DeserializeOwned>(
        &self,
        url: &Url,
        body: &serde_json::Value,
    ) -> Result<T, CallError> {
        let Some(auth) = &self.auth else {
            return Err(CallError::NotConfigured);
        };
        if !self.breaker.allow(Instant::now()) {
            return Err(CallError::Unavailable(
                "the IAM service has been failing, so calls to it are paused for a few seconds"
                    .into(),
            ));
        }
        let outcome = self.send(auth, url, body).await;
        match &outcome {
            Ok(_) | Err(CallError::Refused(_)) => self.breaker.success(),
            Err(_) => self.breaker.failure(Instant::now()),
        }
        outcome
    }

    async fn send<T: DeserializeOwned>(
        &self,
        auth: &IntrospectionAuth,
        url: &Url,
        body: &serde_json::Value,
    ) -> Result<T, CallError> {
        let response = self
            .http
            .post(url.clone())
            .basic_auth(&auth.client_id, Some(&auth.client_secret))
            .json(body)
            .send()
            .await
            .map_err(|e| CallError::Unavailable(format!("no answer ({})", e.without_url())))?;
        let status = response.status();
        if status.is_server_error() || status.as_u16() == 429 {
            return Err(CallError::Unavailable(format!(
                "the answer was HTTP {}",
                status.as_u16()
            )));
        }
        if !status.is_success() {
            // 3xx (redirects are not followed), 400, 401, 403, 404 ...: the IAM service is up and says no to the call.
            return Err(CallError::Refused(format!(
                "the answer was HTTP {}",
                status.as_u16()
            )));
        }
        let bytes = read_limited(response, MAX_REPLY_BYTES)
            .await
            .map_err(CallError::Unavailable)?;
        serde_json::from_slice(&bytes)
            .map_err(|_| CallError::Unavailable("the answer could not be read".into()))
    }
}
