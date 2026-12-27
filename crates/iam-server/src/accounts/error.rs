use iam_core::ValidationError;

use crate::hasher::Busy;

/// Everything an account operation can refuse with. The variants are deliberately coarse: `InvalidToken` and `InvalidCredentials`
/// never say WHICH check failed (unknown, expired, used, wrong password, wrong state), so an attacker learns nothing from them.
#[derive(Debug, thiserror::Error)]
pub enum AccountError {
    /// Bad input. `code` is stable and machine-readable; the message is safe to show to the caller.
    #[error("{0}")]
    Validation(#[from] ValidationError),
    /// A one-time link is unknown, expired, already used, superseded, or presented with the wrong password.
    #[error("The link is invalid or has expired.")]
    InvalidToken,
    /// A mailed six-digit code is wrong, expired, used, or guessed at too often.
    #[error("That code is wrong or has expired.")]
    InvalidCode,
    /// Wrong current password, or an account that cannot authenticate at all.
    #[error("Invalid credentials.")]
    InvalidCredentials,
    #[error("The user does not exist.")]
    NotFound,
    /// Password-hashing capacity is exhausted (the memory-exhaustion guard). Answer 429/503.
    #[error("Too many concurrent password operations; try again shortly.")]
    Busy,
    /// The text is generic on purpose: driver messages can echo values (a duplicate-key message contains the e-mail address).
    #[error("database error")]
    Database(#[from] sqlx::Error),
    #[error("internal error: {0}")]
    Internal(String),
}

impl AccountError {
    pub fn validation(code: &str, message: &str) -> AccountError {
        AccountError::Validation(ValidationError::new(code, message))
    }

    /// The stable validation code, when this is a validation failure.
    pub fn code(&self) -> Option<&str> {
        match self {
            AccountError::Validation(v) => Some(&v.code),
            _ => None,
        }
    }
}

impl From<Busy> for AccountError {
    fn from(_: Busy) -> Self {
        AccountError::Busy
    }
}
