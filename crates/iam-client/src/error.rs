//! The errors an application sees.

/// Why a token was not accepted.
///
/// An application maps `Invalid` and `Expired` to 401 (sign in again) and `Unavailable` to 503 (try again later). The
/// distinction matters: a person must never be told their token is bad because the IAM service is down, and an outage
/// must never let a token through.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// The token is not one this application accepts. The text is written for the person and is safe to show: it says
    /// what is wrong in general terms and never repeats anything from the token.
    #[error("{0}")]
    Invalid(String),
    /// The token was good and has run out (or its `exp` is further in the past than the allowed clock skew).
    #[error("the token has expired")]
    Expired,
    /// The IAM service could not be asked (no signing keys cached and none fetchable, a live check that timed out, the
    /// circuit breaker is open ...). **The token was not accepted.** The text is for logs, not for people: it can name
    /// an address.
    #[error("the IAM service is unavailable: {0}")]
    Unavailable(String),
}

/// Why a call to the IAM service's application API (authorization context, permission check) gave no answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    /// No application credentials were configured, so these calls cannot be made.
    #[error("no application credentials are configured for calls to the IAM service")]
    NotConfigured,
    /// The IAM service did not answer, answered with a server error, or answered something unreadable. Treat the answer
    /// as "no" (fail closed). The text is for logs.
    #[error("the IAM service is unavailable: {0}")]
    Unavailable(String),
    /// The IAM service answered and said no to the call itself (bad credentials, another application's subject, a
    /// malformed request). This is a setup problem in the calling application, not an outage. The text is for logs.
    #[error("the IAM service refused the call: {0}")]
    Refused(String),
}

/// Why an [`crate::IamClientConfig`] was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ConfigError(pub(crate) String);
