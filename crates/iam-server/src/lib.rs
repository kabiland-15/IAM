//! The IAM service. One process, one MySQL database (`iam`) that holds the people and nothing of any application's own data.
//!
//! Module map (who owns what is in the README):
//!
//! * [`config`], [`db`], [`platform`]: settings, the pool and the shared services every part uses;
//! * [`hasher`], [`audit`]: Argon2id with bounded concurrency; the append-only security trail;
//! * [`accounts`]: registration, e-mail verification, password reset/change, profile, lifecycle, the mail outbox;
//! * [`oauth`]: sign-in, the SSO session, signing keys, token issuing (authorization code + PKCE, refresh rotation), the registry;
//! * [`http`]: the router, the sign-in pages, the OAuth endpoints and the API the applications' adapters call.

pub mod accounts;
pub mod audit;
pub mod cli;
pub mod config;
pub mod db;
pub mod federation;
pub mod hasher;
pub mod http;
pub mod jobs;
pub mod logging;
pub mod oauth;
pub mod platform;
#[doc(hidden)]
pub mod testkit;

pub use config::Config;
pub use platform::Platform;
