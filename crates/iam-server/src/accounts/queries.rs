//! Read-only user queries for the management API.

use super::Accounts;
use super::error::AccountError;
use super::store::{UserRow, user_by_subject};
use super::types::{Page, UserStatus, UserView};

const MAX_PAGE_SIZE: i64 = 200;

impl UserView {
    pub(crate) fn from_parts(
        u: &UserRow,
        given_name: Option<String>,
        family_name: Option<String>,
        display_name: Option<String>,
    ) -> UserView {
        UserView {
            subject: u.subject.clone(),
            email: u.email.clone(),
            email_verified: u.email_verified,
            phone_number: u.phone_number.clone(),
            phone_verified: u.phone_verified,
            status: UserStatus::parse(&u.status).unwrap_or(UserStatus::Deleted),
            status_reason: u.status_reason.clone(),
            mfa_required: u.mfa_required,
            tenant_id: u.primary_tenant_id,
            given_name,
            family_name,
            display_name,
            created_at: u.created_at.and_utc(),
            last_login_at: u.last_login_at.map(|t| t.and_utc()),
        }
    }
}

/// `%` and `_` are LIKE wildcards: an administrator searching "a_b" means those three characters, and a bare "%" must not list everybody.
fn escape_like(prefix: &str) -> String {
    prefix
        .trim()
        .to_lowercase()
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

impl Accounts {
    pub async fn get_user(&self, subject: &str) -> Result<UserView, AccountError> {
        let u = user_by_subject(&self.platform.pool, subject, false)
            .await?
            .ok_or(AccountError::NotFound)?;
        let names: Option<(Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT given_name, family_name, display_name FROM iam_user_profiles WHERE user_id = ?",
        )
        .bind(u.id)
        .fetch_optional(&self.platform.pool)
        .await?;
        let (g, f, d) = names.unwrap_or((None, None, None));
        UserView::try_from_row(&u, g, f, d)
    }

    /// Admin list, ordered by creation. `size` is capped at 200; `page` is zero-based. `email_prefix` is matched literally.
    pub async fn list_users(
        &self,
        status: Option<UserStatus>,
        email_prefix: Option<&str>,
        page: i64,
        size: i64,
    ) -> Result<Page<UserView>, AccountError> {
        let page = page.max(0);
        let size = size.clamp(1, MAX_PAGE_SIZE);
        let prefix = email_prefix
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(escape_like);
        let status = status.map(UserStatus::as_str);
        let filter = "(? IS NULL OR u.status = ?) AND (? IS NULL OR u.email_normalized LIKE CONCAT(?, '%') ESCAPE '\\\\')";
        let total: i64 =
            sqlx::query_scalar(&format!("SELECT COUNT(*) FROM iam_users u WHERE {filter}"))
                .bind(status)
                .bind(status)
                .bind(&prefix)
                .bind(&prefix)
                .fetch_one(&self.platform.pool)
                .await?;
        let rows: Vec<UserListRow> = sqlx::query_as(&format!(
            "SELECT u.id, u.subject, u.email, u.email_verified, u.phone_number, u.phone_verified, u.status, u.status_reason, u.primary_tenant_id, u.mfa_required, u.tokens_valid_after, u.last_login_at, u.created_at, \
             p.given_name, p.family_name, p.display_name FROM iam_users u LEFT JOIN iam_user_profiles p ON p.user_id = u.id WHERE {filter} ORDER BY u.id LIMIT ? OFFSET ?"
        ))
        .bind(status)
        .bind(status)
        .bind(&prefix)
        .bind(&prefix)
        .bind(size)
        .bind(page.saturating_mul(size))
        .fetch_all(&self.platform.pool)
        .await?;
        let items = rows
            .into_iter()
            .map(|r| UserView::try_from_row(&r.user, r.given_name, r.family_name, r.display_name))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Page {
            items,
            total,
            page,
            size,
        })
    }
}

#[derive(sqlx::FromRow)]
struct UserListRow {
    #[sqlx(flatten)]
    user: UserRow,
    given_name: Option<String>,
    family_name: Option<String>,
    display_name: Option<String>,
}

impl UserView {
    fn try_from_row(
        u: &UserRow,
        g: Option<String>,
        f: Option<String>,
        d: Option<String>,
    ) -> Result<UserView, AccountError> {
        u.status()?;
        Ok(UserView::from_parts(u, g, f, d))
    }
}
