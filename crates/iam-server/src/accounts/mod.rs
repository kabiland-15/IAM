//! Account management: registration, e-mail verification, password reset / change, profile, lifecycle (suspend, deactivate,
//! delete), administrator-created accounts, and the transactional mail outbox. Ported from the Java `iam-user-management` module.
//!
//! Rules every operation here follows (each has a test):
//!
//! * **Enumeration safety.** Registration, "resend" and "forgot password" answer identically for new, existing, suspended and
//!   unknown addresses; the only difference is the mail the owner of the address receives. Registration always computes the Argon2
//!   hash first, so timing is the same too.
//! * **One-time links** are 256-bit random values; only their SHA-256 is stored, consumption is one conditional `UPDATE` (the row
//!   count decides who won), and every failure is the same generic [`AccountError::InvalidToken`].
//! * **One transaction per change** (state + audit row + outbox mail), and events are published only AFTER the commit.
//! * **Locking order.** Every transaction locks the user row first (`SELECT ... FOR UPDATE`), then touches token / credential rows.
//! * **Time** only from `platform.clock`; **links** only from `config.issuer`; **audit** only through `platform.audit`.
//! * Argon2 never runs inside a transaction: a held connection waiting for a hashing permit could starve the pool.

mod admin;
mod credentials;
mod error;
mod federated;
mod lifecycle;
mod links;
mod mail;
mod outbox;
mod password;
mod profile;
mod queries;
mod registration;
mod reset;
mod store;
mod templates;
mod types;
mod verification;

use std::sync::Arc;

use chrono::{DateTime, Utc};
use tokio::sync::broadcast;

pub use error::AccountError;
pub use federated::{ExternalProfile, FederatedOutcome};
#[doc(hidden)]
pub use mail::testing;
pub use mail::{LogMailer, MailError, Mailer, NullMailer, SmtpMailer, mailer_from_config};
pub use outbox::{OutboxDispatcher, backoff};
pub use templates::{EmailContent, EmailTemplates};
pub use types::{
    AccountEvent, AdminCreateUserRequest, Page, PasswordChangeReason, ProfileUpdate, ProfileView,
    RegistrationRequest, RequestContext, UserStatus, UserView, VerifiedUser,
};
pub use verification::{CODES_PER_DAY, CODES_PER_HOUR, MAX_GUESSES};

use crate::platform::Platform;

/// The account-management service. Cheap to clone; hand one to every request handler.
#[derive(Clone)]
pub struct Accounts {
    platform: Platform,
    mailer: Arc<dyn Mailer>,
    events: broadcast::Sender<AccountEvent>,
}

impl Accounts {
    pub fn new(platform: Platform, mailer: Arc<dyn Mailer>) -> Accounts {
        let (events, _) = broadcast::channel(1024);
        Accounts {
            platform,
            mailer,
            events,
        }
    }

    /// Account events, published after the change committed. A receiver that falls behind loses the oldest events (it then gets
    /// `RecvError::Lagged`): consumers that must not miss one (session revocation) should also re-check `tokens_valid_after`.
    pub fn subscribe(&self) -> broadcast::Receiver<AccountEvent> {
        self.events.subscribe()
    }

    /// A worker for the mail outbox; see [`OutboxDispatcher::run`].
    pub fn outbox(&self) -> OutboxDispatcher {
        OutboxDispatcher::new(self.platform.clone(), self.mailer.clone())
    }

    pub(crate) fn now(&self) -> DateTime<Utc> {
        self.platform.clock.now()
    }

    /// Called only after `commit()` succeeded. No receivers is normal (tests, a service without a session layer yet).
    pub(crate) fn publish(&self, event: AccountEvent) {
        let _ = self.events.send(event);
    }
}
