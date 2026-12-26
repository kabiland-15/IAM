//! Shared fixture of the `accounts_*` integration tests: one throw-away schema per test, a recording mailer, a clock the test moves.
//! Mirrors the Java `UserTestBase`.
#![allow(dead_code)]

use std::sync::Arc;

use chrono::NaiveDateTime;
use iam_core::{IdentifierHasher, Keyring, ManualClock};
use iam_server::accounts::testing::{RecordingMailer, SentMail};
use iam_server::accounts::{AccountEvent, Accounts, RegistrationRequest, RequestContext};
use iam_server::config::config_from_map;
use iam_server::platform::Platform;
use iam_server::testkit::TestDb;
use sqlx::Row;
use tokio::sync::broadcast;

pub const PW: &str = "correct horse battery staple";
pub const PW2: &str = "another long passphrase 2026";

pub struct Env {
    pub db: TestDb,
    pub platform: Platform,
    pub accounts: Accounts,
    pub mailer: Arc<RecordingMailer>,
    pub clock: Arc<ManualClock>,
    pub events: broadcast::Receiver<AccountEvent>,
}

/// A user row as the tests see it (read straight from the table, not through the service under test).
#[derive(Debug, Clone)]
pub struct DbUser {
    pub id: u64,
    pub subject: String,
    pub email: String,
    pub email_normalized: String,
    pub status: String,
    pub status_reason: Option<String>,
    pub email_verified: bool,
    pub phone_number: Option<String>,
    pub phone_verified: bool,
    pub authz_version: u64,
    pub tokens_valid_after: Option<NaiveDateTime>,
    pub deleted_at: Option<NaiveDateTime>,
}

impl Env {
    pub async fn new() -> Option<Env> {
        Env::with_config(&[]).await
    }

    pub async fn with_config(extra: &[(&str, &str)]) -> Option<Env> {
        let db = TestDb::try_new().await?;
        let mut pairs: Vec<(&str, &str)> = vec![
            ("IAM_DATABASE_URL", &db.schema_url),
            ("IAM_ISSUER", "https://iam.test.example"),
            ("IAM_ARGON2_MEMORY_KIB", "2048"),
            ("IAM_ARGON2_ITERATIONS", "1"),
            ("IAM_ARGON2_MAX_CONCURRENT", "8"),
            ("IAM_MAIL", "off"),
        ];
        pairs.extend_from_slice(extra);
        let config = config_from_map(&pairs).expect("the test configuration is valid");
        let clock = Arc::new(ManualClock::new());
        let platform = Platform::new(
            config,
            db.pool.clone(),
            clock.clone(),
            Keyring::generated("test-kek"),
            IdentifierHasher::new(b"0123456789abcdef0123456789abcdef").unwrap(),
        );
        let mailer = Arc::new(RecordingMailer::new());
        let accounts = Accounts::new(platform.clone(), mailer.clone());
        let events = accounts.subscribe();
        Some(Env {
            db,
            platform,
            accounts,
            mailer,
            clock,
            events,
        })
    }

    pub fn ctx(&self) -> RequestContext {
        RequestContext {
            ip: Some("203.0.113.9".into()),
            user_agent: Some("tests".into()),
            request_id: Some("req-test".into()),
        }
    }

    pub fn request(&self, email: &str, password: &str) -> RegistrationRequest {
        RegistrationRequest {
            given_name: "Ada".into(),
            family_name: "Lovelace".into(),
            email: email.into(),
            password: password.into(),
            phone_number: None,
            custom_attributes: None,
        }
    }

    /// Delivers everything that is due, then returns the newest mail to `address`.
    pub async fn latest_mail(&self, address: &str) -> SentMail {
        self.accounts
            .outbox()
            .dispatch_due()
            .await
            .expect("dispatch");
        self.mailer
            .to(address)
            .pop()
            .unwrap_or_else(|| panic!("no mail to {address}"))
    }

    pub async fn deliver(&self) {
        self.accounts
            .outbox()
            .dispatch_due()
            .await
            .expect("dispatch");
    }

    pub async fn user(&self, email: &str) -> DbUser {
        self.try_user(email)
            .await
            .unwrap_or_else(|| panic!("no user {email}"))
    }

    pub async fn try_user(&self, email: &str) -> Option<DbUser> {
        let row = sqlx::query("SELECT id, subject, email, email_normalized, status, status_reason, email_verified, phone_number, phone_verified, authz_version, tokens_valid_after, deleted_at FROM iam_users WHERE email_normalized = ?")
            .bind(email.to_lowercase())
            .fetch_optional(&self.db.pool)
            .await
            .unwrap()?;
        Some(user_from(&row))
    }

    pub async fn user_by_subject(&self, subject: &str) -> DbUser {
        let row = sqlx::query("SELECT id, subject, email, email_normalized, status, status_reason, email_verified, phone_number, phone_verified, authz_version, tokens_valid_after, deleted_at FROM iam_users WHERE subject = ?")
            .bind(subject)
            .fetch_one(&self.db.pool)
            .await
            .unwrap();
        user_from(&row)
    }

    /// register -> verify; returns the subject of the ACTIVE user.
    pub async fn active_user(&self, email: &str, password: &str) -> String {
        let (challenge, code) = self.registered(email, password).await;
        self.accounts
            .verify_email_code(&challenge, &code, &self.ctx())
            .await
            .expect("verify")
            .subject
    }

    /// Registers and returns the challenge and the mailed code.
    pub async fn registered(&self, email: &str, password: &str) -> (String, String) {
        let challenge = self
            .accounts
            .register(self.request(email, password), &self.ctx())
            .await
            .expect("register");
        (challenge, code_in(&self.latest_mail(email).await))
    }

    pub async fn count(&self, sql: &str, binds: &[&str]) -> i64 {
        let mut q = sqlx::query_scalar::<_, i64>(sql);
        for b in binds {
            q = q.bind(*b);
        }
        q.fetch_one(&self.db.pool).await.unwrap()
    }

    pub async fn text(&self, sql: &str, binds: &[&str]) -> String {
        let mut q = sqlx::query_scalar::<_, String>(sql);
        for b in binds {
            q = q.bind(*b);
        }
        q.fetch_one(&self.db.pool).await.unwrap()
    }

    pub async fn exec(&self, sql: &str, binds: &[&str]) {
        let mut q = sqlx::query(sql);
        for b in binds {
            q = q.bind(*b);
        }
        q.execute(&self.db.pool).await.unwrap();
    }

    pub async fn password_hash(&self, user_id: u64) -> String {
        sqlx::query_scalar("SELECT password_hash FROM iam_user_credentials WHERE user_id = ?")
            .bind(user_id)
            .fetch_one(&self.db.pool)
            .await
            .unwrap()
    }

    pub async fn password_matches(&self, user_id: u64, password: &str) -> bool {
        self.platform
            .hasher
            .verify(password, &self.password_hash(user_id).await)
            .await
            .unwrap()
    }

    /// Events published so far (and not yet drained).
    pub fn drain_events(&mut self) -> Vec<AccountEvent> {
        let mut out = Vec::new();
        while let Ok(e) = self.events.try_recv() {
            out.push(e);
        }
        out
    }

    /// Asserts that none of the needles occurs in ANY text or binary column of ANY table of the schema: no raw password, no raw token.
    pub async fn assert_nowhere_in_database(&self, needles: &[&str]) {
        let columns: Vec<(String, String)> = sqlx::query_as(
            "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND data_type IN ('char','varchar','text','tinytext','mediumtext','longtext','json','binary','varbinary','blob','tinyblob','mediumblob','longblob')",
        )
        .fetch_all(&self.db.pool)
        .await
        .unwrap();
        assert!(columns.len() > 50, "the scan should cover the whole schema");
        for (table, column) in columns {
            for needle in needles {
                let sql = format!(
                    "SELECT COUNT(*) FROM `{table}` WHERE LOCATE(?, CAST(`{column}` AS BINARY)) > 0"
                );
                let n: i64 = sqlx::query_scalar(&sql)
                    .bind(*needle)
                    .fetch_one(&self.db.pool)
                    .await
                    .unwrap();
                assert_eq!(n, 0, "a secret was found in {table}.{column}");
            }
        }
    }
}

fn user_from(row: &sqlx::mysql::MySqlRow) -> DbUser {
    DbUser {
        id: row.get("id"),
        subject: row.get("subject"),
        email: row.get("email"),
        email_normalized: row.get("email_normalized"),
        status: row.get("status"),
        status_reason: row.get("status_reason"),
        email_verified: row.get("email_verified"),
        phone_number: row.get("phone_number"),
        phone_verified: row.get("phone_verified"),
        authz_version: row.get("authz_version"),
        tokens_valid_after: row.get("tokens_valid_after"),
        deleted_at: row.get("deleted_at"),
    }
}

pub fn unique_email() -> String {
    format!(
        "u{}@example.com",
        &uuid::Uuid::new_v4().simple().to_string()[..16]
    )
}

/// The 43-character token of the first `token=` link in a mail.
pub fn token_in(mail: &SentMail) -> String {
    let start = mail
        .text
        .find("token=")
        .unwrap_or_else(|| panic!("no token link in mail: {}", mail.subject))
        + "token=".len();
    mail.text[start..start + 43].to_string()
}

/// The six-digit code of a mail.
pub fn code_in(mail: &SentMail) -> String {
    let start = mail
        .text
        .find("code is: ")
        .unwrap_or_else(|| panic!("no code in mail: {}", mail.subject))
        + "code is: ".len();
    mail.text[start..start + 6].to_string()
}

/// A code that is certainly not `right`.
pub fn wrong(right: &str) -> String {
    format!("{:06}", (right.parse::<u32>().unwrap() + 1) % 1_000_000)
}
