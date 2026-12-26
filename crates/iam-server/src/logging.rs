//! The four logs, through the `logbook` framework (its own repository, next to this one): `iam-access.log`, `iam-app.log`,
//! `iam-jobs.log`, `iam-engine.log` (unused here), every line stamped `ISO-time LEVEL CATEGORY rid=.. component - message`.
//! The console shows the app and jobs logs; the per-request lines stay in their file.

use std::cell::RefCell;
use std::io;
use std::time::Duration;

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use logbook::http::User;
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
        .who(|response| response.extensions().get::<User>().cloned())
        .slow(Duration::from_secs(2))
        .quiet_path("/health")
        .quiet_path("/assets/iam.css")
        .redact_param("refresh_token")
        .redact_param("id_token_hint")
        .redact_param("code_verifier")
        .redact_param("state")
        .redact_param("nonce")
}

tokio::task_local! {
    /// Who the request being handled turned out to be from.
    static WHO: RefCell<Option<User>>;
}

/// Called wherever a request's person becomes known, so the access line carries `user_id` and `user_name`. The id is the
/// token's subject, the same one applications log. Never the e-mail address. Outside a request it does nothing.
pub fn identified(subject: &str, name: Option<&str>) {
    let _ = WHO.try_with(|who| {
        *who.borrow_mut() = Some(User {
            id: subject.to_string(),
            name: name.map(str::to_string),
        });
    });
}

/// Carries what [`identified`] was told from the handler to the response, where the access log reads it.
pub async fn remember_who(request: Request, next: Next) -> Response {
    WHO.scope(RefCell::new(None), async {
        let mut response = next.run(request).await;
        if let Some(user) = WHO.with(|who| who.borrow_mut().take()) {
            response.extensions_mut().insert(user);
        }
        response
    })
    .await
}
