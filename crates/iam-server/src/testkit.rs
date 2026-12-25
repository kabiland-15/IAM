//! A throw-away MySQL schema per test run, migrated from scratch. Uses `IAM_TEST_DATABASE_URL` (a server URL with no database name,
//! e.g. `mysql://iam_app:PW@localhost:3306`) or reads it from `.env.local` at the workspace root. When neither exists a test SKIPS
//! with a printed reason; it never passes silently. The account needs CREATE/DROP on `iam_test_%`.

use std::sync::Arc;

use iam_core::{IdentifierHasher, Keyring, ManualClock};
use rand::RngCore;
use rand::rngs::OsRng;
use sqlx::{Connection, MySqlConnection, MySqlPool};

use crate::config::{Config, config_from_map};
use crate::platform::Platform;

pub struct TestDb {
    pub pool: MySqlPool,
    pub name: String,
    admin_url: String,
    pub schema_url: String,
}

fn server_url() -> Option<String> {
    if let Ok(v) = std::env::var("IAM_TEST_DATABASE_URL") {
        return Some(v.trim().trim_end_matches('/').to_string());
    }
    let env_file = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.env.local");
    let text = std::fs::read_to_string(env_file).ok()?;
    text.lines()
        .find_map(|l| l.strip_prefix("IAM_TEST_DATABASE_URL="))
        .map(|v| v.trim().trim_end_matches('/').to_string())
}

impl TestDb {
    pub async fn try_new() -> Option<TestDb> {
        let Some(admin_url) = server_url() else {
            eprintln!(
                "SKIPPED: no MySQL for tests. Set IAM_TEST_DATABASE_URL=mysql://user:pw@host:3306 (or put it in .env.local)."
            );
            return None;
        };
        let mut suffix = [0u8; 6];
        OsRng.fill_bytes(&mut suffix);
        let name = format!("iam_test_{}", iam_core::tokens::hex(&suffix));
        let mut admin = match MySqlConnection::connect(&admin_url).await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("SKIPPED: cannot reach the test MySQL: {e}");
                return None;
            }
        };
        sqlx::query(&format!(
            "CREATE DATABASE `{name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci"
        ))
        .execute(&mut admin)
        .await
        .expect("create the test database");
        let schema_url = format!("{admin_url}/{name}");
        let pool = crate::db::connect(&schema_url, 8)
            .await
            .expect("connect to the test database");
        crate::db::migrate(&pool)
            .await
            .expect("migrate the test database");
        Some(TestDb {
            pool,
            name,
            admin_url,
            schema_url,
        })
    }

    /// A platform with cheap Argon2 parameters, no mail, a generated KEK and a clock the test moves by hand.
    pub fn platform(&self) -> (Platform, Arc<ManualClock>) {
        let config = test_config(&self.schema_url);
        let clock = Arc::new(ManualClock::new());
        let platform = Platform::new(
            config,
            self.pool.clone(),
            clock.clone(),
            Keyring::generated("test-kek"),
            IdentifierHasher::new(b"0123456789abcdef0123456789abcdef").unwrap(),
        );
        (platform, clock)
    }
}

pub fn test_config(database_url: &str) -> Config {
    config_from_map(&[
        ("IAM_DATABASE_URL", database_url),
        ("IAM_ISSUER", "https://iam.test.example"),
        ("IAM_ARGON2_MEMORY_KIB", "2048"),
        ("IAM_ARGON2_ITERATIONS", "1"),
        ("IAM_ARGON2_MAX_CONCURRENT", "8"),
        ("IAM_MAIL", "off"),
    ])
    .expect("the test configuration is valid")
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let (url, name) = (self.admin_url.clone(), self.name.clone());
        // A separate thread with its own runtime: Drop cannot await, and the test's runtime may already be stopping.
        let _ = std::thread::spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                rt.block_on(async move {
                    if let Ok(mut c) = MySqlConnection::connect(&url).await {
                        // never wait for a lock that a leaked transaction holds: a test must not be able to hang its own clean-up
                        let _ = sqlx::query("SET SESSION lock_wait_timeout = 5")
                            .execute(&mut c)
                            .await;
                        let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS `{name}`"))
                            .execute(&mut c)
                            .await;
                    }
                });
            }
        })
        .join();
    }
}
