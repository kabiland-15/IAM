//! The SSO session: what lets a person sign in once and reach every application.
//!
//! The browser holds one host-only cookie on the IAM's own address (`HttpOnly`, `Secure` over https, `SameSite=Lax`). Its value is 256
//! random bits; the database keeps only the SHA-256 (`iam_sessions.token_hash`), so a database leak does not hand out sessions, and the
//! session survives a restart and works behind several IAM instances. The cookie is never given to an application: an application only
//! ever receives a one-time code and then tokens made for it. `sid` is a separate public id (it appears in tokens); it is NOT the
//! cookie value.
//!
//! A session stops working when it is revoked or logged out, when it passes its idle or absolute lifetime, when the person is no longer
//! ACTIVE, or when the person's `tokens_valid_after` is later than the session (password reset, suspension). All of that is checked
//! at every use, so a missed clean-up never leaves access behind.

use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use iam_core::tokens;
use sqlx::FromRow;

use crate::platform::Platform;

#[derive(Debug, Clone)]
pub struct Session {
    pub id: u64,
    pub sid: String,
    pub user_id: u64,
    pub subject: String,
    pub tenant_id: u64,
    pub name: Option<String>,
    pub login_method: String,
    pub amr: String,
    pub auth_time: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub sid: String,
    pub login_method: String,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct Row {
    id: u64,
    sid: String,
    user_id: u64,
    tenant_id: u64,
    login_method: String,
    amr: String,
    auth_time: NaiveDateTime,
    created_at: NaiveDateTime,
    last_seen_at: NaiveDateTime,
    idle_timeout_seconds: u32,
    absolute_expires_at: NaiveDateTime,
    status: String,
    subject: String,
    user_status: String,
    tokens_valid_after: Option<NaiveDateTime>,
    display_name: Option<String>,
}

#[derive(Clone)]
pub struct Sessions {
    platform: Platform,
}

impl Sessions {
    pub fn new(platform: Platform) -> Sessions {
        Sessions { platform }
    }

    /// Starts a session. Returns the raw cookie value (shown once, to the browser) and the session.
    pub async fn create(
        &self,
        user_id: u64,
        subject: &str,
        name: Option<String>,
        tenant_id: u64,
        method: &str,
        amr: &str,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<(String, Session), sqlx::Error> {
        let now = self.platform.clock.now();
        let cfg = &self.platform.config;
        let (cookie, sid) = (tokens::generate(), uuid::Uuid::new_v4().to_string());
        let mut tx = self.platform.pool.begin().await?;
        // concurrency limit: the oldest sessions beyond the limit are ended
        let live: Vec<(u64, String)> = sqlx::query_as("SELECT id, sid FROM iam_sessions WHERE user_id = ? AND status = 'ACTIVE' AND absolute_expires_at > ? ORDER BY created_at ASC, id ASC FOR UPDATE").bind(user_id).bind(now.naive_utc()).fetch_all(&mut *tx).await?;
        let excess = (live.len() as i64 - (cfg.max_sessions_per_user - 1)).max(0) as usize;
        for (id, _) in live.iter().take(excess) {
            self.end_row(&mut tx, *id, "REVOKED", "CONCURRENCY_LIMIT", Some("system"))
                .await?;
        }
        let done = sqlx::query("INSERT INTO iam_sessions (sid, token_hash, user_id, tenant_id, login_method, amr, auth_time, ip_address, user_agent, created_at, last_seen_at, idle_timeout_seconds, absolute_expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind(&sid)
            .bind(tokens::sha256_hex(&cookie))
            .bind(user_id)
            .bind(tenant_id)
            .bind(method)
            .bind(amr)
            .bind(now.naive_utc())
            .bind(ip.map(|v| v.chars().take(45).collect::<String>()))
            .bind(user_agent.map(|v| v.chars().take(512).collect::<String>()))
            .bind(now.naive_utc())
            .bind(now.naive_utc())
            .bind(cfg.session_idle.num_seconds() as u32)
            .bind((now + cfg.session_absolute).naive_utc())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        let session = Session {
            id: done.last_insert_id(),
            sid,
            user_id,
            subject: subject.to_string(),
            tenant_id,
            name,
            login_method: method.to_string(),
            amr: amr.to_string(),
            auth_time: now,
        };
        Ok((cookie, session))
    }

    /// The live session behind a cookie value, or `None` for anything that is not one (unknown, ended, expired, person no longer active).
    pub async fn find(&self, cookie: &str) -> Result<Option<Session>, sqlx::Error> {
        if !tokens::looks_like_token(cookie) {
            return Ok(None);
        }
        let row: Option<Row> = sqlx::query_as(
            "SELECT s.id, s.sid, s.user_id, s.tenant_id, s.login_method, s.amr, s.auth_time, s.created_at, s.last_seen_at, s.idle_timeout_seconds, s.absolute_expires_at, s.status, u.subject, u.status AS user_status, u.tokens_valid_after, p.display_name \
             FROM iam_sessions s JOIN iam_users u ON u.id = s.user_id LEFT JOIN iam_user_profiles p ON p.user_id = u.id WHERE s.token_hash = ?")
            .bind(tokens::sha256_hex(cookie))
            .fetch_optional(&self.platform.pool)
            .await?;
        let Some(r) = row else { return Ok(None) };
        let now = self.platform.clock.now().naive_utc();
        if r.status != "ACTIVE" || r.user_status != "ACTIVE" {
            return Ok(None);
        }
        if r.tokens_valid_after.is_some_and(|t| r.created_at < t) {
            return Ok(None); // the person's tokens were invalidated after this session began (reset, suspension)
        }
        if now >= r.absolute_expires_at {
            self.end(&r.sid, "EXPIRED", "ABSOLUTE_TIMEOUT", Some("system"))
                .await?;
            return Ok(None);
        }
        if now > r.last_seen_at + Duration::seconds(r.idle_timeout_seconds as i64) {
            self.end(&r.sid, "EXPIRED", "IDLE_TIMEOUT", Some("system"))
                .await?;
            return Ok(None);
        }
        if now - r.last_seen_at > Duration::seconds(60) {
            // written at most once a minute: a busy session must not turn every request into a write
            sqlx::query(
                "UPDATE iam_sessions SET last_seen_at = ? WHERE id = ? AND status = 'ACTIVE'",
            )
            .bind(now)
            .bind(r.id)
            .execute(&self.platform.pool)
            .await?;
        }
        Ok(Some(Session {
            id: r.id,
            sid: r.sid,
            user_id: r.user_id,
            subject: r.subject,
            tenant_id: r.tenant_id,
            name: r.display_name,
            login_method: r.login_method,
            amr: r.amr,
            auth_time: r.auth_time.and_utc(),
        }))
    }

    /// Is this session id (from a token's `sid`) still a live session? Used when a token is introspected.
    pub async fn is_live(&self, sid: &str) -> Result<bool, sqlx::Error> {
        let now = self.platform.clock.now().naive_utc();
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iam_sessions s JOIN iam_users u ON u.id = s.user_id WHERE s.sid = ? AND s.status = 'ACTIVE' AND s.absolute_expires_at > ? AND u.status = 'ACTIVE' AND (u.tokens_valid_after IS NULL OR s.created_at >= u.tokens_valid_after)").bind(sid).bind(now).fetch_one(&self.platform.pool).await?;
        Ok(n > 0)
    }

    /// Ends one session and everything that hangs off it: its authorizations and refresh tokens. Idempotent.
    pub async fn end(
        &self,
        sid: &str,
        status: &str,
        reason: &str,
        by: Option<&str>,
    ) -> Result<bool, sqlx::Error> {
        let mut tx = self.platform.pool.begin().await?;
        let id: Option<u64> = sqlx::query_scalar(
            "SELECT id FROM iam_sessions WHERE sid = ? AND status = 'ACTIVE' FOR UPDATE",
        )
        .bind(sid)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(id) = id else {
            // roll back explicitly: a transaction that is merely dropped is rolled back LATER, and until then its connection sits in
            // the pool still holding the locks of the SELECT above
            tx.rollback().await?;
            return Ok(false);
        };
        self.end_row(&mut tx, id, status, reason, by).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// "Sign out everywhere", suspension, password reset: every live session of the person, and their tokens.
    pub async fn end_all_for_user(
        &self,
        user_id: u64,
        reason: &str,
        by: Option<&str>,
    ) -> Result<u64, sqlx::Error> {
        let mut tx = self.platform.pool.begin().await?;
        let ids: Vec<(u64,)> = sqlx::query_as(
            "SELECT id FROM iam_sessions WHERE user_id = ? AND status = 'ACTIVE' FOR UPDATE",
        )
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?;
        for (id,) in &ids {
            self.end_row(&mut tx, *id, "REVOKED", reason, by).await?;
        }
        // tokens that belong to no session (client_credentials) are not touched; refresh tokens of this person all die
        sqlx::query("UPDATE iam_refresh_tokens SET status = 'REVOKED', revoked_at = ?, revoke_reason = ? WHERE user_id = ? AND status = 'ACTIVE'").bind(self.platform.clock.now().naive_utc()).bind(reason).bind(user_id).execute(&mut *tx).await?;
        sqlx::query(
            "UPDATE iam_oauth_authorizations SET access_token_invalidated = 1 WHERE user_id = ?",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(ids.len() as u64)
    }

    /// After a voluntary password change: every OTHER session of the person ends, the one they are using stays.
    pub async fn end_others(
        &self,
        user_id: u64,
        keep_sid: &str,
        reason: &str,
    ) -> Result<u64, sqlx::Error> {
        let sids: Vec<(String,)> = sqlx::query_as(
            "SELECT sid FROM iam_sessions WHERE user_id = ? AND status = 'ACTIVE' AND sid <> ?",
        )
        .bind(user_id)
        .bind(keep_sid)
        .fetch_all(&self.platform.pool)
        .await?;
        let mut n = 0;
        for (sid,) in sids {
            if self.end(&sid, "REVOKED", reason, None).await? {
                n += 1;
            }
        }
        Ok(n)
    }

    async fn end_row(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
        id: u64,
        status: &str,
        reason: &str,
        by: Option<&str>,
    ) -> Result<(), sqlx::Error> {
        let now = self.platform.clock.now().naive_utc();
        sqlx::query("UPDATE iam_sessions SET status = ?, ended_at = ?, ended_reason = ?, ended_by = ? WHERE id = ?").bind(status).bind(now).bind(reason).bind(by).bind(id).execute(&mut **tx).await?;
        sqlx::query("UPDATE iam_refresh_tokens SET status = 'REVOKED', revoked_at = ?, revoke_reason = ? WHERE session_id = ? AND status = 'ACTIVE'").bind(now).bind(reason).bind(id).execute(&mut **tx).await?;
        sqlx::query(
            "UPDATE iam_oauth_authorizations SET access_token_invalidated = 1 WHERE session_id = ?",
        )
        .bind(id)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// "Where am I signed in": the person's live sessions, newest first.
    pub async fn list_for_user(&self, user_id: u64) -> Result<Vec<SessionInfo>, sqlx::Error> {
        let now = self.platform.clock.now().naive_utc();
        let rows: Vec<(String, String, Option<String>, Option<String>, NaiveDateTime, NaiveDateTime)> = sqlx::query_as("SELECT sid, login_method, ip_address, user_agent, created_at, last_seen_at FROM iam_sessions WHERE user_id = ? AND status = 'ACTIVE' AND absolute_expires_at > ? ORDER BY created_at DESC").bind(user_id).bind(now).fetch_all(&self.platform.pool).await?;
        Ok(rows
            .into_iter()
            .map(|(sid, login_method, ip, user_agent, c, l)| SessionInfo {
                sid,
                login_method,
                ip,
                user_agent,
                created_at: c.and_utc(),
                last_seen_at: l.and_utc(),
            })
            .collect())
    }

    /// Housekeeping: sessions past their lifetime are marked EXPIRED, and ended sessions older than `keep` are deleted.
    pub async fn sweep(&self, keep: Duration) -> Result<(u64, u64), sqlx::Error> {
        let now = self.platform.clock.now().naive_utc();
        let expired = sqlx::query("UPDATE iam_sessions SET status = 'EXPIRED', ended_at = ?, ended_reason = 'ABSOLUTE_TIMEOUT', ended_by = 'system' WHERE status = 'ACTIVE' AND absolute_expires_at <= ?").bind(now).bind(now).execute(&self.platform.pool).await?.rows_affected();
        let deleted =
            sqlx::query("DELETE FROM iam_sessions WHERE status <> 'ACTIVE' AND ended_at < ?")
                .bind(now - keep)
                .execute(&self.platform.pool)
                .await?
                .rows_affected();
        Ok((expired, deleted))
    }
}
