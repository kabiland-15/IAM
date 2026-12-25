//! What an application needs to accept access tokens from the IAM service.
//!
//! This crate speaks only the documented contract (`docs/CONTRACT.md` in the IAM repository): standard JWTs and a few HTTP
//! calls. It depends on none of the IAM service's code or data, so every application can use it.
//!
//! ```no_run
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! use iam_client::{IamClient, IamClientConfig, VerifyError};
//!
//! let client = IamClient::new(IamClientConfig::new("https://login.example.com", "chess"))?;
//! match client.verify("eyJ...").await {
//!     Ok(token) => println!("hello {}", token.subject),
//!     Err(VerifyError::Invalid(why)) => println!("401: {why}"),
//!     Err(VerifyError::Expired) => println!("401: sign in again"),
//!     Err(VerifyError::Unavailable(_)) => println!("503: try again later"),
//! }
//! # Ok(()) }
//! ```
//!
//! What it guarantees:
//!
//! * **The algorithm is pinned to ES256.** A token whose header says anything else (`none`, `HS256`, `RS256` ...) is refused
//!   before any key is looked at.
//! * The key is picked by `kid` from the IAM service's key set, which is cached and refreshed under a rate limit, so a
//!   stream of garbage tokens cannot make the application hammer the IAM service.
//! * `iss` must match exactly, `aud` must contain the configured audience, `exp`/`nbf` are checked with a small leeway,
//!   `typ` must be `at+jwt`, `sub` must be there.
//! * **It fails closed.** If the IAM service cannot be reached and no key is cached, the answer is
//!   [`VerifyError::Unavailable`], never "accepted". With keys cached, verification keeps working while the IAM service
//!   is down.
//! * Nothing it logs or prints (including `Debug`) holds a token or the application's secret.

mod breaker;
mod cache;
mod client;
mod config;
mod error;
mod http;
mod jwks;
mod live;
mod verify;

#[cfg(feature = "test-support")]
pub mod testing;

pub use client::{IamClient, VerifiedToken};
pub use config::{IamClientConfig, IntrospectMode, IntrospectionAuth};
pub use error::{CallError, ConfigError, VerifyError};
pub use live::{AuthorizationContext, CheckResult, PermissionCheck};
