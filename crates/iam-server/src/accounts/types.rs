use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Account lifecycle. Only ACTIVE accounts can authenticate, refresh tokens or pass introspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UserStatus {
    PendingVerification,
    Active,
    Suspended,
    Deactivated,
    Deleted,
}

impl UserStatus {
    /// The value stored in `iam_users.status` (and shown in audit details).
    pub fn as_str(self) -> &'static str {
        match self {
            UserStatus::PendingVerification => "PENDING_VERIFICATION",
            UserStatus::Active => "ACTIVE",
            UserStatus::Suspended => "SUSPENDED",
            UserStatus::Deactivated => "DEACTIVATED",
            UserStatus::Deleted => "DELETED",
        }
    }

    pub fn parse(s: &str) -> Option<UserStatus> {
        Some(match s {
            "PENDING_VERIFICATION" => UserStatus::PendingVerification,
            "ACTIVE" => UserStatus::Active,
            "SUSPENDED" => UserStatus::Suspended,
            "DEACTIVATED" => UserStatus::Deactivated,
            "DELETED" => UserStatus::Deleted,
            _ => return None,
        })
    }

    /// Allowed administrative / lifecycle transitions. DELETED is terminal.
    pub fn allowed_targets(self) -> &'static [UserStatus] {
        use UserStatus::*;
        match self {
            PendingVerification => &[Active, Deleted],
            Active => &[Suspended, Deactivated, Deleted],
            Suspended => &[Active, Deactivated, Deleted],
            Deactivated => &[Active, Deleted],
            Deleted => &[],
        }
    }

    pub fn can_transition_to(self, target: UserStatus) -> bool {
        self.allowed_targets().contains(&target)
    }
}

impl fmt::Display for UserStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A person who has just proven who they are (a mailed code, an external provider): enough to start their session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUser {
    pub user_id: u64,
    pub subject: String,
    pub name: Option<String>,
    pub tenant_id: u64,
}

/// Where a request came from, for the audit trail only. Never used for a decision.
#[derive(Debug, Default, Clone)]
pub struct RequestContext {
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub request_id: Option<String>,
}

impl RequestContext {
    pub(crate) fn ip(&self) -> Option<&str> {
        self.ip.as_deref()
    }
    pub(crate) fn user_agent(&self) -> Option<&str> {
        self.user_agent.as_deref()
    }
    pub(crate) fn request_id(&self) -> Option<&str> {
        self.request_id.as_deref()
    }
}

#[derive(Clone, Deserialize)]
pub struct RegistrationRequest {
    pub given_name: String,
    pub family_name: String,
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub phone_number: Option<String>,
    #[serde(default)]
    pub custom_attributes: Option<Map<String, Value>>,
}

impl fmt::Debug for RegistrationRequest {
    /// Never prints the password.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RegistrationRequest[email={}]", self.email)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AdminCreateUserRequest {
    pub given_name: String,
    pub family_name: String,
    pub email: String,
    #[serde(default)]
    pub phone_number: Option<String>,
    #[serde(default)]
    pub mfa_required: bool,
    #[serde(default)]
    pub custom_attributes: Option<Map<String, Value>>,
}

/// Partial update: `None` leaves a field unchanged; an empty string clears optional text fields. Custom attributes are merged
/// key by key (a JSON `null` value removes the key).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ProfileUpdate {
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub display_name: Option<String>,
    pub locale: Option<String>,
    pub zoneinfo: Option<String>,
    pub picture_url: Option<String>,
    pub phone_number: Option<String>,
    pub custom_attributes: Option<Map<String, Value>>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProfileView {
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub display_name: Option<String>,
    pub locale: Option<String>,
    pub zoneinfo: Option<String>,
    pub picture_url: Option<String>,
    pub phone_number: Option<String>,
    pub phone_verified: bool,
    pub custom_attributes: Map<String, Value>,
}

/// What management APIs may see of a user. Never contains credentials, hashes, tokens or the internal numeric id.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UserView {
    pub subject: String,
    pub email: String,
    pub email_verified: bool,
    pub phone_number: Option<String>,
    pub phone_verified: bool,
    pub status: UserStatus,
    pub status_reason: Option<String>,
    pub mfa_required: bool,
    pub tenant_id: u64,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub display_name: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: i64,
    pub page: i64,
    pub size: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordChangeReason {
    /// Forgot-password / invitation completion (a recovery: every session and token must die).
    Reset,
    /// Voluntary change by the signed-in user (other sessions end, the current one stays).
    Change,
}

/// Published ONLY after the transaction that caused them committed; a rolled-back change never produces one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountEvent {
    UserRegistered {
        user_id: u64,
        subject: String,
    },
    UserStatusChanged {
        user_id: u64,
        subject: String,
        from: UserStatus,
        to: UserStatus,
        reason: String,
        actor: Option<String>,
    },
    PasswordChanged {
        user_id: u64,
        subject: String,
        reason: PasswordChangeReason,
        revoke_all_tokens: bool,
    },
}
