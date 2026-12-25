use std::time::Duration;

use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions};
use sqlx::{ConnectOptions, MySqlPool};

/// Opens the pool. Every connection runs in UTC: all DATETIME(6) columns hold UTC, and the `CURRENT_TIMESTAMP(6)` defaults follow the
/// session time zone, so a server in another zone would otherwise disagree with the service's own clock.
pub async fn connect(url: &str, max_connections: u32) -> Result<MySqlPool, sqlx::Error> {
    let options: MySqlConnectOptions = url
        .parse::<MySqlConnectOptions>()?
        .log_statements(tracing::log::LevelFilter::Off);
    MySqlPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(Duration::from_secs(10))
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                sqlx::query("SET time_zone = '+00:00'")
                    .execute(&mut *conn)
                    .await?;
                // READ COMMITTED everywhere: no gap locks, so "lock the row if it exists, else insert" (registration, first session)
                // cannot deadlock under concurrency. This was a real bug found in the Java edition.
                sqlx::query("SET SESSION transaction_isolation = 'READ-COMMITTED'")
                    .execute(&mut *conn)
                    .await?;
                Ok(())
            })
        })
        .connect_with(options)
        .await
}

/// Creates or updates the tables. Run by `iam-server migrate` with the owner account; the running service needs no such right.
pub async fn migrate(pool: &MySqlPool) -> Result<(), sqlx::migrate::MigrateError> {
    sqlx::migrate!("./migrations").run(pool).await
}

/// "mysql://user:pw@host:3306/db" -> "host:3306/db", for logs. Never the password.
pub fn describe(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    rest.rsplit_once('@')
        .map(|(_, r)| r)
        .unwrap_or(rest)
        .to_string()
}

/// Migrations the code expects that the database does not have yet (empty = up to date). The service refuses to start otherwise,
/// instead of failing later on a missing column.
pub async fn pending(pool: &MySqlPool) -> Result<Vec<i64>, sqlx::Error> {
    let applied: Vec<i64> =
        match sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success = 1")
            .fetch_all(pool)
            .await
        {
            Ok(v) => v,
            Err(_) => Vec::new(), // no table yet: nothing applied
        };
    Ok(sqlx::migrate!("./migrations")
        .iter()
        .map(|m| m.version)
        .filter(|v| !applied.contains(v))
        .collect())
}
