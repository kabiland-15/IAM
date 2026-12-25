//! Background work, on every instance (each job is safe to run twice at once: it is a conditional UPDATE or an idempotent DDL).
//! Every run is one line in `iam-jobs.log`.

use std::sync::Arc;
use std::time::Duration;

use chrono::{Datelike, Duration as ChronoDuration, NaiveDate};
use sqlx::MySqlPool;
use tokio::sync::watch;
use tracing::Instrument;

use crate::oauth::keys::SigningKeys;
use crate::oauth::server::OAuth;
use crate::platform::Platform;

const PARTITIONED: [&str; 2] = ["iam_authentication_events", "iam_audit_logs"];

/// `p202612` for the month that ENDS at the given boundary's predecessor, and the boundary itself.
fn month_start(y: i32, m: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(y, m, 1).unwrap_or(NaiveDate::MIN)
}

fn add_months(d: NaiveDate, n: i32) -> NaiveDate {
    let total = d.year() * 12 + d.month0() as i32 + n;
    month_start(total.div_euclid(12), (total.rem_euclid(12) + 1) as u32)
}

fn partition_name(first_day: NaiveDate) -> String {
    format!("p{:04}{:02}", first_day.year(), first_day.month())
}

/// Keeps the audit tables' monthly partitions ahead of the calendar (so rows never pile up in the catch-all) and drops the months
/// beyond retention (an instant DROP PARTITION, not a slow DELETE). Returns a description of what it did.
pub async fn maintain_partitions(
    pool: &MySqlPool,
    today: NaiveDate,
    events_months: i64,
    audit_months: i64,
) -> Result<Vec<String>, sqlx::Error> {
    let mut did = Vec::new();
    for (table, keep) in [
        (PARTITIONED[0], events_months),
        (PARTITIONED[1], audit_months),
    ] {
        let existing: Vec<String> = sqlx::query_scalar("SELECT CAST(partition_name AS CHAR) FROM information_schema.partitions WHERE table_schema = DATABASE() AND table_name = ? AND partition_name <> 'p_max'").bind(table).fetch_all(pool).await?;
        let this_month = month_start(today.year(), today.month());
        // 1. make sure the current month and the next three have a partition of their own
        let missing: Vec<NaiveDate> = (0..4)
            .map(|i| add_months(this_month, i))
            .filter(|m| !existing.contains(&partition_name(*m)))
            .collect();
        if !missing.is_empty() {
            let mut parts: Vec<String> = missing
                .iter()
                .map(|m| {
                    format!(
                        "PARTITION {} VALUES LESS THAN ('{} 00:00:00')",
                        partition_name(*m),
                        add_months(*m, 1)
                    )
                })
                .collect();
            parts.push("PARTITION p_max VALUES LESS THAN (MAXVALUE)".into());
            // REORGANIZE only splits the catch-all, so the months must be added in order and must all lie after the newest existing partition
            let newest_existing = existing
                .iter()
                .filter_map(|n| n.strip_prefix('p')?.parse::<i32>().ok())
                .max()
                .unwrap_or(0);
            let usable: Vec<&String> = parts
                .iter()
                .filter(|p| {
                    p.starts_with("PARTITION p_max")
                        || p.split_whitespace()
                            .nth(1)
                            .and_then(|n| n.strip_prefix('p')?.parse::<i32>().ok())
                            .is_some_and(|n| n > newest_existing)
                })
                .collect();
            if usable.len() > 1 {
                let sql = format!(
                    "ALTER TABLE {table} REORGANIZE PARTITION p_max INTO ({})",
                    usable
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                sqlx::query(&sql).execute(pool).await?;
                did.push(format!("{table}: added {} partition(s)", usable.len() - 1));
            }
        }
        // 2. drop what is older than the retention period
        let cutoff = add_months(this_month, -(keep as i32));
        for name in existing {
            if let Some(n) = name.strip_prefix('p').and_then(|n| n.parse::<i32>().ok()) {
                let (y, m) = (n / 100, (n % 100) as u32);
                if m >= 1 && m <= 12 && month_start(y, m) < cutoff {
                    sqlx::query(&format!("ALTER TABLE {table} DROP PARTITION {name}"))
                        .execute(pool)
                        .await?;
                    did.push(format!(
                        "{table}: dropped {name} (older than {keep} months)"
                    ));
                }
            }
        }
    }
    Ok(did)
}

/// Removes what is expired and no longer needed. Returns the number of rows removed.
pub async fn purge_expired(platform: &Platform) -> Result<u64, sqlx::Error> {
    let cutoff = (platform.clock.now() - ChronoDuration::days(7)).naive_utc();
    let mut n = 0;
    for table in [
        "iam_email_verifications",
        "iam_password_resets",
        "iam_account_link_requests",
    ] {
        n += sqlx::query(&format!("DELETE FROM {table} WHERE expires_at < ?"))
            .bind(cutoff)
            .execute(&platform.pool)
            .await?
            .rows_affected();
    }
    n += sqlx::query(
        "DELETE FROM iam_outbox_messages WHERE status IN ('SENT','DEAD') AND created_at < ?",
    )
    .bind(cutoff)
    .execute(&platform.pool)
    .await?
    .rows_affected();
    Ok(n)
}

pub fn spawn(
    platform: Platform,
    keys: Arc<SigningKeys>,
    oauth: OAuth,
    stop: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut stop = stop;
        // stagger the first run so a restart does not pile everything up at once
        let mut tick = tokio::time::interval(Duration::from_secs(15 * 60));
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = stop.changed() => break,
            }
            let run = logbook::new_id();
            let span = logbook::scope(&run);
            async {
                let max_age = ChronoDuration::days(platform.config.key_rotation_days);
                match keys
                    .rotate_if_due(max_age, ChronoDuration::minutes(10))
                    .await
                {
                    Ok(done) if !done.is_empty() => {
                        logbook::job!(info, "keys", "{}", done.join("; "))
                    }
                    Ok(_) => {}
                    Err(e) => logbook::job!(error, "keys", "rotation check failed: {e}"),
                }
                match oauth.sessions.sweep(ChronoDuration::days(90)).await {
                    Ok((expired, deleted)) if expired + deleted > 0 => {
                        logbook::job!(info, "sessions", "expired={expired} deleted={deleted}")
                    }
                    Ok(_) => {}
                    Err(e) => logbook::job!(error, "sessions", "sweep failed: {e}"),
                }
                match oauth.sweep(ChronoDuration::days(30)).await {
                    Ok(n) if n > 0 => logbook::job!(info, "tokens", "removed={n}"),
                    Ok(_) => {}
                    Err(e) => logbook::job!(error, "tokens", "sweep failed: {e}"),
                }
                match purge_expired(&platform).await {
                    Ok(n) if n > 0 => logbook::job!(info, "purge", "removed={n}"),
                    Ok(_) => {}
                    Err(e) => logbook::job!(error, "purge", "failed: {e}"),
                }
                // Needs ALTER on the audit tables, which the running service's data-only account must NOT have: in production this
                // is run by `iam-server partitions` with the owner account (a timer), and the service's own job is switched off.
                if platform.config.partition_job {
                    let today = platform.clock.now().date_naive();
                    match maintain_partitions(
                        &platform.pool,
                        today,
                        platform.config.retention_events_months,
                        platform.config.retention_audit_months,
                    )
                    .await
                    {
                        Ok(done) if !done.is_empty() => {
                            logbook::job!(info, "partitions", "{}", done.join("; "))
                        }
                        Ok(_) => {}
                        Err(e) => logbook::job!(error, "partitions", "maintenance failed: {e}"),
                    }
                }
            }
            .instrument(span)
            .await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn month_arithmetic_crosses_years_both_ways() {
        let d = NaiveDate::from_ymd_opt(2026, 11, 15).unwrap();
        assert_eq!(
            add_months(month_start(d.year(), d.month()), 3),
            NaiveDate::from_ymd_opt(2027, 2, 1).unwrap()
        );
        assert_eq!(
            add_months(NaiveDate::from_ymd_opt(2027, 1, 1).unwrap(), -2),
            NaiveDate::from_ymd_opt(2026, 11, 1).unwrap()
        );
        assert_eq!(
            add_months(NaiveDate::from_ymd_opt(2026, 12, 1).unwrap(), 1),
            NaiveDate::from_ymd_opt(2027, 1, 1).unwrap()
        );
        assert_eq!(
            partition_name(NaiveDate::from_ymd_opt(2027, 3, 1).unwrap()),
            "p202703"
        );
    }
}
