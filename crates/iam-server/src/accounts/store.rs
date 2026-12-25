//! Row types and the small queries every account operation shares.

use chrono::NaiveDateTime;
use sqlx::types::Json;
use sqlx::{Executor, MySql};

use super::error::AccountError;
use super::types::UserStatus;

/// The tenant used by single-tenant deployments (the seeded `default` tenant).
pub(crate) const DEFAULT_TENANT: u64 = 1;

const USER_COLUMNS: &str = "id, subject, email, email_verified, phone_number, phone_verified, status, status_reason, primary_tenant_id, mfa_required, tokens_valid_after, last_login_at, created_at";

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct UserRow {
    pub id: u64,
    pub subject: String,
    pub email: String,
    pub email_verified: bool,
    pub phone_number: Option<String>,
    pub phone_verified: bool,
    pub status: String,
    pub status_reason: Option<String>,
    pub primary_tenant_id: u64,
    pub mfa_required: bool,
    pub tokens_valid_after: Option<NaiveDateTime>,
    pub last_login_at: Option<NaiveDateTime>,
    pub created_at: NaiveDateTime,
}

impl UserRow {
    pub fn status(&self) -> Result<UserStatus, AccountError> {
        UserStatus::parse(&self.status)
            .ok_or_else(|| AccountError::Internal("a user row has an unknown status".into()))
    }
}

fn suffix(lock: bool) -> &'static str {
    if lock { " FOR UPDATE" } else { "" }
}

/// `lock = true` is `SELECT ... FOR UPDATE`: it serialises concurrent state changes of the same account (registration races, status
/// changes, token consumption). EVERY transaction that touches a user takes this lock FIRST, so lock order is always
/// user row -> its token rows and two such transactions can never deadlock each other.
pub(crate) async fn user_by_subject<'e, E: Executor<'e, Database = MySql>>(
    ex: E,
    subject: &str,
    lock: bool,
) -> Result<Option<UserRow>, sqlx::Error> {
    let sql = format!(
        "SELECT {USER_COLUMNS} FROM iam_users WHERE subject = ?{}",
        suffix(lock)
    );
    sqlx::query_as::<_, UserRow>(&sql)
        .bind(subject)
        .fetch_optional(ex)
        .await
}

pub(crate) async fn user_by_email<'e, E: Executor<'e, Database = MySql>>(
    ex: E,
    email_normalized: &str,
    lock: bool,
) -> Result<Option<UserRow>, sqlx::Error> {
    let sql = format!(
        "SELECT {USER_COLUMNS} FROM iam_users WHERE email_normalized = ?{}",
        suffix(lock)
    );
    sqlx::query_as::<_, UserRow>(&sql)
        .bind(email_normalized)
        .fetch_optional(ex)
        .await
}

pub(crate) async fn user_by_id<'e, E: Executor<'e, Database = MySql>>(
    ex: E,
    id: u64,
    lock: bool,
) -> Result<Option<UserRow>, sqlx::Error> {
    let sql = format!(
        "SELECT {USER_COLUMNS} FROM iam_users WHERE id = ?{}",
        suffix(lock)
    );
    sqlx::query_as::<_, UserRow>(&sql)
        .bind(id)
        .fetch_optional(ex)
        .await
}

#[derive(Debug, Clone, Default, sqlx::FromRow)]
pub(crate) struct ProfileRow {
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub display_name: Option<String>,
    pub locale: Option<String>,
    pub zoneinfo: Option<String>,
    pub picture_url: Option<String>,
    pub custom_attributes: Option<Json<serde_json::Map<String, serde_json::Value>>>,
}

pub(crate) async fn profile_of<'e, E: Executor<'e, Database = MySql>>(
    ex: E,
    user_id: u64,
    lock: bool,
) -> Result<Option<ProfileRow>, sqlx::Error> {
    let sql = format!(
        "SELECT given_name, family_name, display_name, locale, zoneinfo, picture_url, custom_attributes FROM iam_user_profiles WHERE user_id = ?{}",
        suffix(lock)
    );
    sqlx::query_as::<_, ProfileRow>(&sql)
        .bind(user_id)
        .fetch_optional(ex)
        .await
}

pub(crate) async fn given_name_of<'e, E: Executor<'e, Database = MySql>>(
    ex: E,
    user_id: u64,
) -> Result<Option<String>, sqlx::Error> {
    let name: Option<Option<String>> =
        sqlx::query_scalar("SELECT given_name FROM iam_user_profiles WHERE user_id = ?")
            .bind(user_id)
            .fetch_optional(ex)
            .await?;
    Ok(name.flatten())
}

pub(crate) async fn credential_hash<'e, E: Executor<'e, Database = MySql>>(
    ex: E,
    user_id: u64,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT password_hash FROM iam_user_credentials WHERE user_id = ?")
        .bind(user_id)
        .fetch_optional(ex)
        .await
}

/// True for the errors a transaction should simply be retried after: a duplicate key from a concurrent insert, a deadlock victim,
/// a lock-wait timeout.
pub(crate) fn is_retryable(e: &sqlx::Error) -> bool {
    match e {
        sqlx::Error::Database(db) => {
            if db.is_unique_violation() {
                return true;
            }
            matches!(
                db.try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
                    .map(|m| m.number()),
                Some(1213 | 1205)
            )
        }
        _ => false,
    }
}

/// Commits on success; on ANY error rolls back explicitly. Dropping an open transaction only QUEUES the rollback until the pooled
/// connection is used again, and until then it keeps its row locks (a `FOR UPDATE` on a user would block everyone else).
pub(crate) async fn finish<T>(
    tx: sqlx::Transaction<'_, MySql>,
    result: Result<T, AccountError>,
) -> Result<T, AccountError> {
    match result {
        Ok(v) => {
            tx.commit().await?;
            Ok(v)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}
