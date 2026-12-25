//! Framework-free building blocks of the IAM service. No HTTP, no database: everything here is plain functions and types that
//! can be tested alone. Ported from the Java `iam-core` module.

pub mod clock;
pub mod crypto;
pub mod email;
pub mod error;
pub mod password_policy;
pub mod tokens;

pub use clock::{Clock, ManualClock, SystemClock};
pub use crypto::{IdentifierHasher, Keyring, Sealed};
pub use email::EmailAddress;
pub use error::ValidationError;
pub use password_policy::{PasswordContext, PasswordPolicy, Violation};
