//! The client an application holds.

use std::fmt;
use std::sync::Arc;

use crate::config::{IamClientConfig, IntrospectMode};
use crate::error::{CallError, ConfigError, VerifyError};
use crate::http;
use crate::jwks::{JwksCache, KeyError};
use crate::live::{AuthorizationContext, CheckResult, Live, PermissionCheck};
use crate::verify::{Verifier, check_header};

/// A token that passed every check. See CONTRACT.md for what each claim means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedToken {
    /// `sub`: the person, stable for life. Data belongs to this.
    pub subject: String,
    /// `name`: the display name. Only present when the token was granted the `profile` scope.
    pub name: Option<String>,
    /// `scope`, split on spaces.
    pub scopes: Vec<String>,
    /// The OAuth client that asked for the token (for chess's board: `chess-web`).
    pub client_id: String,
    /// `sid`: the IAM browser session the token hangs off.
    pub session_id: Option<String>,
    /// `tenant_id`.
    pub tenant_id: Option<String>,
    /// `aud`, always as a list (it contains the configured audience).
    pub audience: Vec<String>,
    /// `jti`: unique per token.
    pub jti: String,
    /// `iat`, seconds since the epoch.
    pub issued_at: i64,
    /// `exp`, seconds since the epoch.
    pub expires_at: i64,
}

struct Inner {
    issuer: String,
    audience: String,
    introspect: IntrospectMode,
    verifier: Verifier,
    jwks: JwksCache,
    live: Live,
}

/// Verifies the IAM service's access tokens and asks it the live questions. Cheap to clone (clones share the key cache,
/// the answer caches and the circuit breaker), so build one at startup and hand it around.
#[derive(Clone)]
pub struct IamClient {
    inner: Arc<Inner>,
}

impl fmt::Debug for IamClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IamClient")
            .field("issuer", &self.inner.issuer)
            .field("audience", &self.inner.audience)
            .field("introspect", &self.inner.introspect)
            .finish_non_exhaustive()
    }
}

impl IamClient {
    /// Checks the configuration (see [`IamClientConfig`]) and builds the client. Nothing is fetched yet: the keys are
    /// fetched by the first token that needs them. Building needs no Tokio runtime; using the client does.
    pub fn new(config: IamClientConfig) -> Result<IamClient, ConfigError> {
        let resolved = config.resolve()?;
        let http =
            http::build(resolved.request_timeout, resolved.connect_timeout).map_err(ConfigError)?;
        Ok(IamClient {
            inner: Arc::new(Inner {
                verifier: Verifier::new(
                    &resolved.issuer,
                    &resolved.audience,
                    resolved.leeway_seconds,
                ),
                jwks: JwksCache::new(
                    http.clone(),
                    resolved.jwks_url.clone(),
                    resolved.jwks_min_refetch,
                    resolved.jwks_default_ttl,
                ),
                live: Live::new(http, &resolved),
                introspect: resolved.introspect,
                issuer: resolved.issuer,
                audience: resolved.audience,
            }),
        })
    }

    /// The issuer, normalised (no trailing slash).
    pub fn issuer(&self) -> &str {
        &self.inner.issuer
    }

    /// The audience this client demands.
    pub fn audience(&self) -> &str {
        &self.inner.audience
    }

    /// Checks an access token (the text after `Bearer `): the header (ES256 only, `typ` `at+jwt`), the signature with the
    /// key named by `kid`, `iss`, `aud`, `exp`, `nbf` and the claims the application needs. With
    /// [`IntrospectMode::Always`] it then asks the IAM service whether the token is still good.
    ///
    /// Fails closed: when the answer cannot be had, the token is **not** accepted ([`VerifyError::Unavailable`]).
    /// The token is never logged.
    pub async fn verify(&self, token: &str) -> Result<VerifiedToken, VerifyError> {
        let inner = &self.inner;
        let header = check_header(token)?;
        let key = match inner.jwks.key_for(&header.kid).await {
            Ok(key) => key,
            Err(KeyError::Unknown) => {
                return Err(VerifyError::Invalid(
                    "the token was signed with a key this application does not know".into(),
                ));
            }
            Err(KeyError::Unavailable(why)) => return Err(VerifyError::Unavailable(why)),
        };
        let verified = inner.verifier.verify(token, &key)?;

        if inner.introspect == IntrospectMode::Always {
            match inner.live.token_is_active(token, &verified.jti).await {
                Ok(true) => {}
                Ok(false) => {
                    return Err(VerifyError::Invalid(
                        "the token was revoked or the session has ended".into(),
                    ));
                }
                // Includes "the IAM refused our credentials": the application is misconfigured, and it must not let
                // everyone in because of it.
                Err(error) => return Err(VerifyError::Unavailable(error.to_string())),
            }
        }
        Ok(verified)
    }

    /// What may this person do in this application? One call, cached for the answer's own `cache_ttl_seconds` (at most
    /// five minutes). Needs the application credentials. `tenant_id` is the one from the token, if any.
    pub async fn authorization_context(
        &self,
        subject: &str,
        tenant_id: Option<&str>,
    ) -> Result<AuthorizationContext, CallError> {
        self.inner.live.context(subject, tenant_id).await
    }

    /// Asks about several permissions (optionally on one resource each) in one call. The answers come back in the order
    /// of the questions. Not cached. Needs the application credentials. An empty list asks nothing.
    pub async fn check(
        &self,
        subject: &str,
        checks: &[PermissionCheck],
    ) -> Result<Vec<CheckResult>, CallError> {
        if checks.is_empty() {
            return Ok(Vec::new());
        }
        self.inner.live.check(subject, checks).await
    }
}
