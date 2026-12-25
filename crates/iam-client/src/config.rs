//! How an application is connected to the IAM service.

use std::fmt;
use std::time::Duration;

use reqwest::Url;

use crate::error::ConfigError;

/// The longest a positive live-check answer is remembered, whatever the configuration says.
pub const MAX_LIVE_CACHE: Duration = Duration::from_secs(30);
/// The longest a negative live-check answer is remembered, whatever the configuration says.
pub const MAX_NEGATIVE_CACHE: Duration = Duration::from_secs(5);
/// The most clock skew a configuration may allow.
pub const MAX_LEEWAY_SECONDS: u64 = 300;

/// The credentials of the application's confidential client (chess: `chess-api`), used for the live calls.
#[derive(Clone)]
pub struct IntrospectionAuth {
    pub client_id: String,
    pub client_secret: String,
}

impl IntrospectionAuth {
    pub fn new(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        IntrospectionAuth {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
        }
    }
}

// The secret must not reach a log by accident (for example through `{:?}` of a whole config).
impl fmt::Debug for IntrospectionAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntrospectionAuth")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<hidden>")
            .finish()
    }
}

/// Whether every verified token is also checked against the IAM service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IntrospectMode {
    /// Local verification only. No call per request; works while the IAM service is down. A token revoked at the IAM
    /// service keeps working here until it expires (5 minutes by default).
    #[default]
    Off,
    /// After local verification, ask the IAM service whether the token is still good (a positive answer is remembered
    /// for at most 30 seconds). Sees revoked tokens, ended sessions and suspended people at once. Needs credentials,
    /// and while the IAM service cannot be reached every request fails with `Unavailable`.
    Always,
}

/// Everything the client needs. Start from [`IamClientConfig::new`] and change the fields you need.
///
/// The struct is `#[non_exhaustive]` so a field can be added later without breaking applications.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct IamClientConfig {
    /// The IAM service's address exactly as it puts it in `iss` (no trailing slash; one is removed if given). Must be
    /// `https`, except `http://localhost`, `http://127.0.0.1` and `http://[::1]` for development.
    pub issuer: String,
    /// The application's audience (chess: `chess`). A token whose `aud` does not contain it is refused.
    pub audience: String,
    /// The application's name for the authorization calls. Defaults to the audience.
    pub application: Option<String>,
    /// Where the public keys are. Defaults to `{issuer}/oauth2/jwks`. The same `https` rule as the issuer.
    pub jwks_url: Option<String>,
    /// The confidential client's credentials. Needed for [`IntrospectMode::Always`] and for the authorization calls.
    pub introspection: Option<IntrospectionAuth>,
    pub introspect: IntrospectMode,
    /// Clock skew allowed on `exp` and `nbf`. Default 30; at most 300.
    pub leeway_seconds: u64,
    /// The longest one call to the IAM service may take, connecting and reading together. Default 2 s.
    pub request_timeout: Duration,
    /// The longest connecting may take. Default 1 s.
    pub connect_timeout: Duration,
    /// The shortest time between two fetches of the key set, whatever asks for one (an unknown `kid`, an expired cache,
    /// a failure). This is what keeps garbage tokens from making the application hammer the IAM service. Default 60 s.
    pub jwks_min_refetch: Duration,
    /// How long the key set is kept when the response has no `Cache-Control: max-age`. Default 300 s.
    pub jwks_default_ttl: Duration,
    /// How long a positive live-check answer is remembered. Default and maximum 30 s.
    pub live_cache_ttl: Duration,
    /// How long a negative live-check answer is remembered. Default and maximum 5 s.
    pub negative_cache_ttl: Duration,
    /// Consecutive failed calls that open the circuit breaker. Default 5.
    pub breaker_threshold: u32,
    /// How long the breaker stays open before one trial call is let through. Default 10 s.
    pub breaker_open_for: Duration,
}

impl IamClientConfig {
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        IamClientConfig {
            issuer: issuer.into(),
            audience: audience.into(),
            application: None,
            jwks_url: None,
            introspection: None,
            introspect: IntrospectMode::Off,
            leeway_seconds: 30,
            request_timeout: Duration::from_secs(2),
            connect_timeout: Duration::from_secs(1),
            jwks_min_refetch: Duration::from_secs(60),
            jwks_default_ttl: Duration::from_secs(300),
            live_cache_ttl: MAX_LIVE_CACHE,
            negative_cache_ttl: MAX_NEGATIVE_CACHE,
            breaker_threshold: 5,
            breaker_open_for: Duration::from_secs(10),
        }
    }
}

/// The configuration after checking, with the addresses worked out.
#[derive(Debug, Clone)]
pub(crate) struct Resolved {
    pub issuer: String,
    pub audience: String,
    pub application: String,
    pub jwks_url: Url,
    pub introspect_url: Url,
    pub context_url: Url,
    pub check_url: Url,
    pub auth: Option<IntrospectionAuth>,
    pub introspect: IntrospectMode,
    pub leeway_seconds: u64,
    pub request_timeout: Duration,
    pub connect_timeout: Duration,
    pub jwks_min_refetch: Duration,
    pub jwks_default_ttl: Duration,
    pub live_cache_ttl: Duration,
    pub negative_cache_ttl: Duration,
    pub breaker_threshold: u32,
    pub breaker_open_for: Duration,
}

fn bad(message: impl Into<String>) -> ConfigError {
    ConfigError(message.into())
}

/// `https`, or plain `http` to this machine only (so credentials and tokens never cross a network in the clear).
fn check_transport(what: &str, url: &Url) -> Result<(), ConfigError> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(bad(format!(
            "{what} must not contain a user name or password."
        )));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(bad(format!("{what} must not have a query or a fragment.")));
    }
    match url.scheme() {
        "https" if url.host_str().is_some() => Ok(()),
        "http" if matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")) => Ok(()),
        "http" => Err(bad(format!(
            "{what} must use https (plain http is only accepted for localhost, 127.0.0.1 and [::1])."
        ))),
        _ => Err(bad(format!("{what} must be an https address."))),
    }
}

impl IamClientConfig {
    pub(crate) fn resolve(&self) -> Result<Resolved, ConfigError> {
        let issuer = self.issuer.trim().trim_end_matches('/').to_string();
        if issuer.is_empty() {
            return Err(bad("The issuer is empty."));
        }
        let issuer_url =
            Url::parse(&issuer).map_err(|e| bad(format!("The issuer is not an address: {e}.")))?;
        check_transport("The issuer", &issuer_url)?;

        let audience = self.audience.trim().to_string();
        if audience.is_empty() {
            return Err(bad("The audience is empty."));
        }
        let application = match &self.application {
            Some(name) if name.trim().is_empty() => {
                return Err(bad("The application name is empty."));
            }
            Some(name) => name.trim().to_string(),
            None => audience.clone(),
        };

        let jwks_url = match &self.jwks_url {
            Some(raw) => {
                let url = Url::parse(raw.trim())
                    .map_err(|e| bad(format!("The key set address is not an address: {e}.")))?;
                check_transport("The key set address", &url)?;
                url
            }
            None => derived(&issuer, "/oauth2/jwks")?,
        };

        if let Some(auth) = &self.introspection
            && (auth.client_id.trim().is_empty()
                || auth.client_id.contains(':')
                || auth.client_secret.is_empty())
        {
            return Err(bad(
                "The application credentials need a client id (without a colon) and a secret.",
            ));
        }
        if self.introspect == IntrospectMode::Always && self.introspection.is_none() {
            return Err(bad(
                "Checking every token with the IAM service needs the application credentials (client id and secret).",
            ));
        }
        if self.leeway_seconds > MAX_LEEWAY_SECONDS {
            return Err(bad(format!(
                "The allowed clock skew is at most {MAX_LEEWAY_SECONDS} seconds."
            )));
        }
        if self.request_timeout.is_zero() || self.connect_timeout.is_zero() {
            return Err(bad("The timeouts must be longer than zero."));
        }
        if self.breaker_threshold == 0 {
            return Err(bad("The circuit breaker threshold must be at least 1."));
        }

        Ok(Resolved {
            introspect_url: derived(&issuer, "/api/iam/v1/token/introspect")?,
            context_url: derived(&issuer, "/api/iam/v1/authorization/context")?,
            check_url: derived(&issuer, "/api/iam/v1/authorization/check")?,
            issuer,
            audience,
            application,
            jwks_url,
            auth: self.introspection.clone(),
            introspect: self.introspect,
            leeway_seconds: self.leeway_seconds,
            request_timeout: self.request_timeout,
            connect_timeout: self.connect_timeout,
            jwks_min_refetch: self.jwks_min_refetch,
            jwks_default_ttl: self.jwks_default_ttl,
            live_cache_ttl: self.live_cache_ttl.min(MAX_LIVE_CACHE),
            negative_cache_ttl: self.negative_cache_ttl.min(MAX_NEGATIVE_CACHE),
            breaker_threshold: self.breaker_threshold,
            breaker_open_for: self.breaker_open_for,
        })
    }
}

fn derived(issuer: &str, path: &str) -> Result<Url, ConfigError> {
    Url::parse(&format!("{issuer}{path}"))
        .map_err(|e| bad(format!("The issuer is not an address: {e}.")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve(issuer: &str, audience: &str) -> Result<Resolved, ConfigError> {
        IamClientConfig::new(issuer, audience).resolve()
    }

    #[test]
    fn https_issuers_are_fine_and_a_trailing_slash_is_removed() {
        let r = resolve("https://login.example.com/", "chess").unwrap();
        assert_eq!(r.issuer, "https://login.example.com");
        assert_eq!(r.jwks_url.as_str(), "https://login.example.com/oauth2/jwks");
        assert_eq!(
            r.introspect_url.as_str(),
            "https://login.example.com/api/iam/v1/token/introspect"
        );
        let r = resolve(" https://login.example.com/iam// ", "chess").unwrap();
        assert_eq!(r.issuer, "https://login.example.com/iam");
        assert_eq!(
            r.jwks_url.as_str(),
            "https://login.example.com/iam/oauth2/jwks"
        );
    }

    #[test]
    fn plain_http_is_only_for_this_machine() {
        for ok in [
            "http://localhost:9000",
            "http://127.0.0.1:9000/",
            "http://localhost",
            "http://[::1]:9000",
        ] {
            assert!(resolve(ok, "chess").is_ok(), "{ok}");
        }
        for refused in [
            "http://login.example.com",
            "http://localhost.evil.example.com",
            "http://127.0.0.2:9000",
            "http://10.0.0.5",
            "ftp://login.example.com",
            "login.example.com",
            "",
            "https://",
            "https://user:pw@login.example.com",
            "https://login.example.com?x=1",
            "https://login.example.com#frag",
        ] {
            assert!(resolve(refused, "chess").is_err(), "{refused}");
        }
    }

    #[test]
    fn the_audience_and_the_credentials_are_checked() {
        assert!(resolve("https://a.example", "  ").is_err());
        let mut c = IamClientConfig::new("https://a.example", "chess");
        c.introspect = IntrospectMode::Always;
        assert!(c.resolve().unwrap_err().to_string().contains("credentials"));
        c.introspection = Some(IntrospectionAuth::new("chess-api", "s3cret"));
        assert!(c.resolve().is_ok());
        c.introspection = Some(IntrospectionAuth::new("chess:api", "s3cret"));
        assert!(c.resolve().is_err());
        c.introspection = Some(IntrospectionAuth::new("chess-api", ""));
        assert!(c.resolve().is_err());
        let mut c = IamClientConfig::new("https://a.example", "chess");
        c.leeway_seconds = 301;
        assert!(c.resolve().is_err());
        c.leeway_seconds = 300;
        c.jwks_url = Some("http://keys.example/jwks".into());
        assert!(c.resolve().is_err());
    }

    #[test]
    fn the_live_caches_are_capped() {
        let mut c = IamClientConfig::new("https://a.example", "chess");
        c.live_cache_ttl = Duration::from_secs(3600);
        c.negative_cache_ttl = Duration::from_secs(3600);
        let r = c.resolve().unwrap();
        assert_eq!(r.live_cache_ttl, MAX_LIVE_CACHE);
        assert_eq!(r.negative_cache_ttl, MAX_NEGATIVE_CACHE);
    }

    #[test]
    fn the_secret_is_never_printed() {
        let mut c = IamClientConfig::new("https://a.example", "chess");
        c.introspection = Some(IntrospectionAuth::new("chess-api", "hunter2"));
        let shown = format!("{c:?} {:?}", c.resolve().unwrap());
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("chess-api"));
    }
}
