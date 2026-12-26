//! Authorization: who may use which application, and what they may do there.
//!
//! * **Application access** (`iam_user_app_access`) is the gate: without an ACTIVE, unexpired row the person gets no token for that
//!   application (when it requires assignment). It is separate from roles: revoking access cuts a person off without touching roles.
//! * **Roles and permissions belong to one application.** The database refuses (composite foreign keys) a role holding another
//!   application's permission, and inheritance never crosses applications. Being an administrator of Manufacturing grants nothing in Finance.
//! * **Effective permissions** = direct roles (unexpired) + the roles of the person's groups + roles reached by explicit inheritance
//!   (depth <= 8, cycles end by themselves), all inside one application and one tenant.
//! * `authz_version` (per person) and `policy_epoch` (per application) change whenever rights change, so an application can tell that
//!   a cached answer is stale.

use std::collections::BTreeSet;

use serde::Serialize;
use sqlx::FromRow;

use crate::audit::{Actor, AuditEntry, Outcome};
use crate::platform::Platform;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Context {
    pub active: bool,
    pub status: String,
    pub app_access: bool,
    pub name: Option<String>,
    pub tenant_id: String,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
    pub authz_version: u64,
    pub policy_epoch: u64,
    pub cache_ttl_seconds: u64,
}

impl Context {
    pub fn inactive() -> Context {
        Context {
            active: false,
            status: "UNKNOWN".into(),
            app_access: false,
            name: None,
            tenant_id: "1".into(),
            roles: vec![],
            permissions: vec![],
            authz_version: 0,
            policy_epoch: 0,
            cache_ttl_seconds: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Check {
    pub permission: String,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum AuthzError {
    #[error("{0}")]
    Invalid(String),
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
}

fn invalid<T>(m: impl Into<String>) -> Result<T, AuthzError> {
    Err(AuthzError::Invalid(m.into()))
}

#[derive(FromRow)]
struct UserRow {
    id: u64,
    status: String,
    authz_version: u64,
    display_name: Option<String>,
}

#[derive(Clone)]
pub struct Authz {
    platform: Platform,
}

impl Authz {
    pub fn new(platform: Platform) -> Authz {
        Authz { platform }
    }

    async fn user(&self, subject: &str) -> Result<Option<UserRow>, sqlx::Error> {
        sqlx::query_as("SELECT u.id, u.status, u.authz_version, p.display_name FROM iam_users u LEFT JOIN iam_user_profiles p ON p.user_id = u.id WHERE u.subject = ?").bind(subject).fetch_optional(&self.platform.pool).await
    }

    /// May this person use this application at all (in this tenant)? A BLOCKED person never may; otherwise
    /// `require_assignment = false` means everyone ACTIVE may, and `true` means only those granted access.
    pub async fn has_app_access(
        &self,
        user_id: u64,
        application_id: u64,
        tenant_id: u64,
        require_assignment: bool,
    ) -> Result<bool, sqlx::Error> {
        let now = self.platform.clock.now().naive_utc();
        let row: Option<(String, bool)> = sqlx::query_as("SELECT status, expires_at IS NULL OR expires_at > ? FROM iam_user_app_access WHERE user_id = ? AND application_id = ? AND tenant_id = ?").bind(now).bind(user_id).bind(application_id).bind(tenant_id).fetch_optional(&self.platform.pool).await?;
        Ok(match row {
            Some((status, _)) if status == "BLOCKED" => false,
            _ if !require_assignment => true,
            Some((status, current)) => status == "ACTIVE" && current,
            None => false,
        })
    }

    async fn app(&self, app_key: &str) -> Result<Option<(u64, bool, u64)>, sqlx::Error> {
        sqlx::query_as("SELECT id, require_user_assignment, policy_epoch FROM iam_applications WHERE app_key = ? AND status = 'ACTIVE'").bind(app_key).fetch_optional(&self.platform.pool).await
    }

    /// Everything an application needs to know about a person, in one call.
    pub async fn context(
        &self,
        subject: &str,
        app_key: &str,
        tenant_id: u64,
    ) -> Result<Context, sqlx::Error> {
        let (Some(user), Some((app_id, require_assignment, epoch))) =
            (self.user(subject).await?, self.app(app_key).await?)
        else {
            return Ok(Context::inactive());
        };
        let active = user.status == "ACTIVE";
        let access = active
            && self
                .has_app_access(user.id, app_id, tenant_id, require_assignment)
                .await?;
        let (roles, permissions) = if access {
            self.effective(user.id, app_id, tenant_id).await?
        } else {
            (BTreeSet::new(), BTreeSet::new())
        };
        Ok(Context {
            active,
            status: user.status,
            app_access: access,
            name: user.display_name,
            tenant_id: tenant_id.to_string(),
            roles: roles.into_iter().collect(),
            permissions: permissions.into_iter().collect(),
            authz_version: user.authz_version,
            policy_epoch: epoch,
            cache_ttl_seconds: 30,
        })
    }

    pub async fn effective(
        &self,
        user_id: u64,
        app_id: u64,
        tenant_id: u64,
    ) -> Result<(BTreeSet<String>, BTreeSet<String>), sqlx::Error> {
        let now = self.platform.clock.now().naive_utc();
        let rows: Vec<(String, Option<String>)> = sqlx::query_as(
            "WITH RECURSIVE eff(role_id, depth) AS ( \
               SELECT ur.role_id, 0 FROM iam_user_roles ur JOIN iam_roles ro ON ro.id = ur.role_id \
                 WHERE ur.user_id = ? AND ur.tenant_id = ? AND ro.application_id = ? AND (ur.expires_at IS NULL OR ur.expires_at > ?) \
               UNION \
               SELECT gr.role_id, 0 FROM iam_group_members gm JOIN iam_groups g ON g.id = gm.group_id AND g.tenant_id = ? \
                 JOIN iam_group_roles gr ON gr.group_id = g.id JOIN iam_roles ro ON ro.id = gr.role_id \
                 WHERE gm.user_id = ? AND ro.application_id = ? \
               UNION \
               SELECT ri.inherited_role_id, eff.depth + 1 FROM eff JOIN iam_role_inheritance ri ON ri.role_id = eff.role_id WHERE eff.depth < 8 \
             ) \
             SELECT DISTINCT ro.role_key, p.permission_key FROM eff JOIN iam_roles ro ON ro.id = eff.role_id \
               LEFT JOIN iam_role_permissions rp ON rp.role_id = ro.id LEFT JOIN iam_permissions p ON p.id = rp.permission_id")
            .bind(user_id).bind(tenant_id).bind(app_id).bind(now)
            .bind(tenant_id).bind(user_id).bind(app_id)
            .fetch_all(&self.platform.pool)
            .await?;
        let (mut roles, mut perms) = (BTreeSet::new(), BTreeSet::new());
        for (role, perm) in rows {
            roles.insert(role);
            if let Some(p) = perm {
                perms.insert(p);
            }
        }
        Ok((roles, perms))
    }

    /// Many permission checks, one round trip. A check may name a resource: then a role permission OR a direct grant on that resource allows it.
    pub async fn check(
        &self,
        subject: &str,
        app_key: &str,
        tenant_id: u64,
        checks: &[Check],
    ) -> Result<Vec<bool>, sqlx::Error> {
        let ctx = self.context(subject, app_key, tenant_id).await?;
        let mut out = Vec::with_capacity(checks.len());
        let user_id = self.user(subject).await?.map(|u| u.id);
        for c in checks {
            let mut ok = ctx.app_access && ctx.permissions.iter().any(|p| p == &c.permission);
            if !ok && ctx.app_access {
                if let (Some(user_id), Some(rt), Some(rid)) =
                    (user_id, &c.resource_type, &c.resource_id)
                {
                    let now = self.platform.clock.now().naive_utc();
                    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iam_resource_permissions rp JOIN iam_permissions p ON p.id = rp.permission_id JOIN iam_applications a ON a.id = rp.application_id WHERE rp.user_id = ? AND a.app_key = ? AND p.permission_key = ? AND rp.tenant_id = ? AND rp.resource_type = ? AND rp.resource_id = ? AND (rp.expires_at IS NULL OR rp.expires_at > ?)")
                        .bind(user_id).bind(app_key).bind(&c.permission).bind(tenant_id).bind(rt).bind(rid).bind(now)
                        .fetch_one(&self.platform.pool).await?;
                    ok = n > 0;
                }
            }
            out.push(ok);
        }
        Ok(out)
    }

    // ------------------------------------------------------------------ administration (CLI and tests)

    async fn find_user(&self, who: &str) -> Result<UserRow, AuthzError> {
        let by_subject = self.user(who).await?;
        if let Some(u) = by_subject {
            return Ok(u);
        }
        let normalized = iam_core::EmailAddress::parse(who)
            .map(|e| e.normalized)
            .unwrap_or_default();
        let u: Option<UserRow> = sqlx::query_as("SELECT u.id, u.status, u.authz_version, p.display_name FROM iam_users u LEFT JOIN iam_user_profiles p ON p.user_id = u.id WHERE u.email_normalized = ?").bind(normalized).fetch_optional(&self.platform.pool).await?;
        u.ok_or_else(|| AuthzError::Invalid(format!("no such user: {who}")))
    }

    async fn app_id(&self, app_key: &str) -> Result<u64, AuthzError> {
        let id: Option<u64> =
            sqlx::query_scalar("SELECT id FROM iam_applications WHERE app_key = ?")
                .bind(app_key)
                .fetch_optional(&self.platform.pool)
                .await?;
        id.ok_or_else(|| AuthzError::Invalid(format!("no application '{app_key}'")))
    }

    pub async fn create_role(
        &self,
        app_key: &str,
        role_key: &str,
        name: &str,
    ) -> Result<(), AuthzError> {
        let app = self.app_id(app_key).await?;
        let r =
            sqlx::query("INSERT INTO iam_roles (application_id, role_key, name) VALUES (?,?,?)")
                .bind(app)
                .bind(role_key)
                .bind(name)
                .execute(&self.platform.pool)
                .await;
        match r {
            Ok(_) => {}
            Err(e)
                if e.as_database_error()
                    .is_some_and(|d| d.is_unique_violation()) =>
            {
                return invalid(format!("role {role_key} already exists in {app_key}"));
            }
            Err(e)
                if e.as_database_error()
                    .is_some_and(|d| d.is_check_violation()) =>
            {
                return invalid("a role key is UPPER_CASE letters, digits and underscores");
            }
            Err(e) => return Err(e.into()),
        }
        sqlx::query("UPDATE iam_applications SET policy_epoch = policy_epoch + 1 WHERE id = ?")
            .bind(app)
            .execute(&self.platform.pool)
            .await?;
        Ok(())
    }

    pub async fn create_permission(
        &self,
        app_key: &str,
        permission: &str,
    ) -> Result<(), AuthzError> {
        let app = self.app_id(app_key).await?;
        if !permission.starts_with(&format!("{app_key}.")) {
            return invalid(format!(
                "a permission of '{app_key}' must start with '{app_key}.'"
            ));
        }
        let r = sqlx::query(
            "INSERT INTO iam_permissions (application_id, permission_key) VALUES (?,?)",
        )
        .bind(app)
        .bind(permission)
        .execute(&self.platform.pool)
        .await;
        match r {
            Ok(_) => {}
            Err(e)
                if e.as_database_error()
                    .is_some_and(|d| d.is_unique_violation()) =>
            {
                return invalid(format!("permission {permission} already exists"));
            }
            Err(e)
                if e.as_database_error()
                    .is_some_and(|d| d.is_check_violation()) =>
            {
                return invalid(
                    "a permission key is lower-case letters, digits, dots, dashes and underscores",
                );
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    pub async fn map_permission(
        &self,
        app_key: &str,
        role_key: &str,
        permission: &str,
    ) -> Result<(), AuthzError> {
        let app = self.app_id(app_key).await?;
        let role: Option<u64> = sqlx::query_scalar(
            "SELECT id FROM iam_roles WHERE application_id = ? AND role_key = ?",
        )
        .bind(app)
        .bind(role_key)
        .fetch_optional(&self.platform.pool)
        .await?;
        let perm: Option<u64> = sqlx::query_scalar(
            "SELECT id FROM iam_permissions WHERE application_id = ? AND permission_key = ?",
        )
        .bind(app)
        .bind(permission)
        .fetch_optional(&self.platform.pool)
        .await?;
        let (Some(role), Some(perm)) = (role, perm) else {
            return invalid("unknown role or permission in this application");
        };
        sqlx::query("INSERT IGNORE INTO iam_role_permissions (application_id, role_id, permission_id) VALUES (?,?,?)").bind(app).bind(role).bind(perm).execute(&self.platform.pool).await?;
        sqlx::query("UPDATE iam_applications SET policy_epoch = policy_epoch + 1 WHERE id = ?")
            .bind(app)
            .execute(&self.platform.pool)
            .await?;
        Ok(())
    }

    /// Gives a person a role of an application. One transaction: assignment + `authz_version` + audit.
    pub async fn assign_role(
        &self,
        actor: Option<&str>,
        who: &str,
        app_key: &str,
        role_key: &str,
        tenant_id: u64,
    ) -> Result<(), AuthzError> {
        let user = self.find_user(who).await?;
        let app = self.app_id(app_key).await?;
        let role: Option<u64> = sqlx::query_scalar(
            "SELECT id FROM iam_roles WHERE application_id = ? AND role_key = ?",
        )
        .bind(app)
        .bind(role_key)
        .fetch_optional(&self.platform.pool)
        .await?;
        let Some(role) = role else {
            return invalid(format!("no role {role_key} in {app_key}"));
        };
        let mut tx = self.platform.pool.begin().await?;
        sqlx::query(
            "INSERT IGNORE INTO iam_user_roles (user_id, role_id, tenant_id) VALUES (?,?,?)",
        )
        .bind(user.id)
        .bind(role)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE iam_users SET authz_version = authz_version + 1 WHERE id = ?")
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
        self.platform
            .audit
            .audit(
                &mut *tx,
                AuditEntry::new(
                    "user.role.assign",
                    Outcome::Success,
                    actor
                        .map(|a| Actor::User(a.into()))
                        .unwrap_or(Actor::System),
                )
                .target("user", who)
                .details(serde_json::json!({"app": app_key, "role": role_key})),
            )
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn unassign_role(
        &self,
        actor: Option<&str>,
        who: &str,
        app_key: &str,
        role_key: &str,
        tenant_id: u64,
    ) -> Result<bool, AuthzError> {
        let user = self.find_user(who).await?;
        let app = self.app_id(app_key).await?;
        let mut tx = self.platform.pool.begin().await?;
        let gone = sqlx::query("DELETE ur FROM iam_user_roles ur JOIN iam_roles r ON r.id = ur.role_id WHERE ur.user_id = ? AND ur.tenant_id = ? AND r.application_id = ? AND r.role_key = ?").bind(user.id).bind(tenant_id).bind(app).bind(role_key).execute(&mut *tx).await?.rows_affected();
        sqlx::query("UPDATE iam_users SET authz_version = authz_version + 1 WHERE id = ?")
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
        self.platform
            .audit
            .audit(
                &mut *tx,
                AuditEntry::new(
                    "user.role.remove",
                    Outcome::Success,
                    actor
                        .map(|a| Actor::User(a.into()))
                        .unwrap_or(Actor::System),
                )
                .target("user", who)
                .details(serde_json::json!({"app": app_key, "role": role_key})),
            )
            .await?;
        tx.commit().await?;
        Ok(gone > 0)
    }

    /// Lets a person use an application.
    pub async fn grant_access(
        &self,
        actor: Option<&str>,
        who: &str,
        app_key: &str,
        tenant_id: u64,
    ) -> Result<(), AuthzError> {
        let user = self.find_user(who).await?;
        let app = self.app_id(app_key).await?;
        let now = self.platform.clock.now().naive_utc();
        let mut tx = self.platform.pool.begin().await?;
        sqlx::query("INSERT INTO iam_user_app_access (user_id, application_id, tenant_id, status, granted_at) VALUES (?,?,?,'ACTIVE',?) ON DUPLICATE KEY UPDATE status = 'ACTIVE', revoked_at = NULL, revoke_reason = NULL, expires_at = NULL, granted_at = VALUES(granted_at)").bind(user.id).bind(app).bind(tenant_id).bind(now).execute(&mut *tx).await?;
        sqlx::query("UPDATE iam_users SET authz_version = authz_version + 1 WHERE id = ?")
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
        self.platform
            .audit
            .audit(
                &mut *tx,
                AuditEntry::new(
                    "user.access.grant",
                    Outcome::Success,
                    actor
                        .map(|a| Actor::User(a.into()))
                        .unwrap_or(Actor::System),
                )
                .target("user", who)
                .details(serde_json::json!({"app": app_key})),
            )
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Cuts a person off from one application: access REVOKED, that application's refresh tokens and authorizations for them end now.
    pub async fn revoke_access(
        &self,
        actor: Option<&str>,
        who: &str,
        app_key: &str,
        tenant_id: u64,
        reason: &str,
    ) -> Result<bool, AuthzError> {
        let user = self.find_user(who).await?;
        let app = self.app_id(app_key).await?;
        let now = self.platform.clock.now().naive_utc();
        let mut tx = self.platform.pool.begin().await?;
        let hit = sqlx::query("UPDATE iam_user_app_access SET status = 'REVOKED', revoked_at = ?, revoke_reason = ? WHERE user_id = ? AND application_id = ? AND tenant_id = ? AND status = 'ACTIVE'").bind(now).bind(reason.chars().take(250).collect::<String>()).bind(user.id).bind(app).bind(tenant_id).execute(&mut *tx).await?.rows_affected();
        cut_off(&mut tx, user.id, app, now).await?;
        self.platform
            .audit
            .audit(
                &mut *tx,
                AuditEntry::new(
                    "user.access.revoke",
                    Outcome::Success,
                    actor
                        .map(|a| Actor::User(a.into()))
                        .unwrap_or(Actor::System),
                )
                .target("user", who)
                .details(serde_json::json!({"app": app_key, "reason": reason})),
            )
            .await?;
        tx.commit().await?;
        Ok(hit > 0)
    }

    /// Shuts a person out of one application, even an open one. Their tokens for it stop at once.
    pub async fn block_access(
        &self,
        actor: Option<&str>,
        who: &str,
        app_key: &str,
        tenant_id: u64,
    ) -> Result<(), AuthzError> {
        let user = self.find_user(who).await?;
        let app = self.app_id(app_key).await?;
        let now = self.platform.clock.now().naive_utc();
        let mut tx = self.platform.pool.begin().await?;
        sqlx::query("INSERT INTO iam_user_app_access (user_id, application_id, tenant_id, status, granted_at, revoked_at) VALUES (?,?,?,'BLOCKED',?,?) ON DUPLICATE KEY UPDATE status = 'BLOCKED', revoked_at = VALUES(revoked_at), revoke_reason = NULL").bind(user.id).bind(app).bind(tenant_id).bind(now).bind(now).execute(&mut *tx).await?;
        cut_off(&mut tx, user.id, app, now).await?;
        self.platform
            .audit
            .audit(
                &mut *tx,
                access_entry("user.access.block", actor, who, app_key),
            )
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Forgets any grant or block: an open application lets the person in again, a restricted one does not.
    pub async fn reset_access(
        &self,
        actor: Option<&str>,
        who: &str,
        app_key: &str,
        tenant_id: u64,
    ) -> Result<(), AuthzError> {
        let user = self.find_user(who).await?;
        let app = self.app_id(app_key).await?;
        let now = self.platform.clock.now().naive_utc();
        let mut tx = self.platform.pool.begin().await?;
        sqlx::query("DELETE FROM iam_user_app_access WHERE user_id = ? AND application_id = ? AND tenant_id = ?").bind(user.id).bind(app).bind(tenant_id).execute(&mut *tx).await?;
        let restricted: bool =
            sqlx::query_scalar("SELECT require_user_assignment FROM iam_applications WHERE id = ?")
                .bind(app)
                .fetch_one(&mut *tx)
                .await?;
        if restricted {
            cut_off(&mut tx, user.id, app, now).await?;
        } else {
            sqlx::query("UPDATE iam_users SET authz_version = authz_version + 1 WHERE id = ?")
                .bind(user.id)
                .execute(&mut *tx)
                .await?;
        }
        self.platform
            .audit
            .audit(
                &mut *tx,
                access_entry("user.access.reset", actor, who, app_key),
            )
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// What has been set for one person, per application key: ACTIVE, REVOKED or BLOCKED. Applications without a row are absent.
    pub async fn access_settings(
        &self,
        who: &str,
        tenant_id: u64,
    ) -> Result<std::collections::BTreeMap<String, String>, AuthzError> {
        let user = self.find_user(who).await?;
        let rows: Vec<(String, String)> = sqlx::query_as("SELECT a.app_key, x.status FROM iam_user_app_access x JOIN iam_applications a ON a.id = x.application_id WHERE x.user_id = ? AND x.tenant_id = ?").bind(user.id).bind(tenant_id).fetch_all(&self.platform.pool).await?;
        Ok(rows.into_iter().collect())
    }
}

/// Ends one application's refresh tokens and authorizations for a person and marks their permissions as changed.
async fn cut_off(
    tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    user_id: u64,
    app_id: u64,
    now: chrono::NaiveDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE iam_refresh_tokens rt JOIN iam_oauth_clients c ON c.id = rt.client_pk SET rt.status = 'REVOKED', rt.revoked_at = ?, rt.revoke_reason = 'APP_ACCESS_REVOKED' WHERE rt.user_id = ? AND c.application_id = ? AND rt.status = 'ACTIVE'").bind(now).bind(user_id).bind(app_id).execute(&mut **tx).await?;
    sqlx::query("UPDATE iam_oauth_authorizations a JOIN iam_oauth_clients c ON c.id = a.client_pk SET a.access_token_invalidated = 1 WHERE a.user_id = ? AND c.application_id = ?").bind(user_id).bind(app_id).execute(&mut **tx).await?;
    sqlx::query("UPDATE iam_users SET authz_version = authz_version + 1 WHERE id = ?")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

fn access_entry(action: &'static str, actor: Option<&str>, who: &str, app_key: &str) -> AuditEntry {
    AuditEntry::new(
        action,
        Outcome::Success,
        actor
            .map(|a| Actor::User(a.into()))
            .unwrap_or(Actor::System),
    )
    .target("user", who)
    .details(serde_json::json!({"app": app_key}))
}
