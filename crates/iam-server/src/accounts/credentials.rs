//! Password policy, history and storage, shared by registration, reset, change and the admin flows.

use chrono::NaiveDateTime;
use iam_core::{PasswordContext, ValidationError};
use sqlx::MySqlConnection;

use super::Accounts;
use super::error::AccountError;
use super::store::{UserRow, credential_hash, profile_of};

impl Accounts {
    /// Strength policy (with the user's own e-mail / name as forbidden content) and "not one of the last N passwords or the current
    /// one". Writes nothing, so a weak or reused password never burns a one-time link. Runs on the pool, NOT inside a transaction:
    /// every history entry costs one Argon2 verification and a transaction must not be held open across that.
    pub(crate) async fn validate_new_password(
        &self,
        user: &UserRow,
        new_password: &str,
    ) -> Result<(), AccountError> {
        let pool = &self.platform.pool;
        let profile = profile_of(pool, user.id, false).await?.unwrap_or_default();
        self.platform.password_policy.require(
            new_password,
            &PasswordContext {
                email: Some(user.email.clone()),
                given_name: profile.given_name,
                family_name: profile.family_name,
            },
        )?;
        let mut previous: Vec<String> = sqlx::query_scalar("SELECT password_hash FROM iam_password_history WHERE user_id = ? ORDER BY id DESC LIMIT ?")
            .bind(user.id)
            .bind(self.platform.config.password_history_size.max(0))
            .fetch_all(pool)
            .await?;
        if let Some(current) = credential_hash(pool, user.id).await? {
            previous.push(current);
        }
        let mut seen = std::collections::HashSet::new();
        previous.retain(|h| seen.insert(h.clone()));
        for old in previous {
            if self.platform.hasher.verify(new_password, &old).await? {
                return Err(ValidationError::new(
                    "password_reused",
                    "The password was used recently. Choose a different one.",
                )
                .into());
            }
        }
        Ok(())
    }

    /// Stores `hash` as the user's credential (creating it for invited / social-only accounts), clears every brute-force counter and
    /// lock (a successful reset or change proves control), records history and prunes it to `password_history_size`.
    /// The caller holds the user row lock, so the upsert cannot race another writer.
    pub(crate) async fn store_password(
        &self,
        conn: &mut MySqlConnection,
        user_id: u64,
        hash: &str,
        now: NaiveDateTime,
    ) -> Result<(), AccountError> {
        sqlx::query("INSERT INTO iam_user_credentials (user_id, password_hash, hash_algorithm, hash_policy_version, password_changed_at, created_at) VALUES (?, ?, 'argon2id', ?, ?, ?) \
                     ON DUPLICATE KEY UPDATE password_hash = VALUES(password_hash), hash_algorithm = 'argon2id', hash_policy_version = VALUES(hash_policy_version), password_changed_at = VALUES(password_changed_at), \
                     must_change_password = 0, failed_attempts = 0, last_failed_at = NULL, locked_until = NULL, lockout_count = 0, version = version + 1")
            .bind(user_id)
            .bind(hash)
            .bind(self.platform.hasher.policy_version())
            .bind(now)
            .bind(now)
            .execute(&mut *conn)
            .await?;
        sqlx::query("INSERT INTO iam_password_history (user_id, password_hash, created_at) VALUES (?, ?, ?)").bind(user_id).bind(hash).bind(now).execute(&mut *conn).await?;
        // keep only the newest N; the derived table is MySQL's way around "cannot select from the table being deleted from"
        sqlx::query("DELETE FROM iam_password_history WHERE user_id = ? AND id NOT IN (SELECT id FROM (SELECT id FROM iam_password_history WHERE user_id = ? ORDER BY id DESC LIMIT ?) AS keep)")
            .bind(user_id)
            .bind(user_id)
            .bind(self.platform.config.password_history_size.max(0))
            .execute(&mut *conn)
            .await?;
        Ok(())
    }
}
