//! The four logs, through the `logbook` framework (its own repository, next to this one): `iam-access.log`, `iam-app.log`,
//! `iam-jobs.log`, `iam-engine.log` (unused here), every line stamped `ISO-time LEVEL CATEGORY rid=.. component - message`.
//! The console shows the app and jobs logs; the per-request lines stay in their file.

use std::io;
use std::time::Duration;

use logbook::{Category, Console};

use crate::config::Config;

pub fn init(config: &Config) -> io::Result<logbook::Guard> {
    let categories: Vec<Category> = config
        .log_console
        .iter()
        .filter_map(|n| Category::parse(n))
        .collect();
    let console = if categories.is_empty() {
        Console::new().off()
    } else {
        Console::new().categories(&categories)
    };
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string());
    logbook::init(
        logbook::Config::new(&config.log_dir)
            .prefix("iam-")
            .file_filter(&filter)
            .console(console),
    )
}

/// One line per request in `iam-access.log`. Secrets in the query string never reach the file: the framework hides the usual ones
/// (`token`, `code`, `password`, ...); these are the ones this service adds.
pub fn access_log() -> logbook::http::AccessLog {
    logbook::http::AccessLog::new()
        .slow(Duration::from_secs(2))
        .quiet_path("/health")
        .quiet_path("/assets/iam.css")
        .redact_param("refresh_token")
        .redact_param("id_token_hint")
        .redact_param("code_verifier")
        .redact_param("state")
        .redact_param("nonce")
}
