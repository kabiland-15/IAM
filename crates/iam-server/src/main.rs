use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use iam_core::SystemClock;
use iam_server::accounts::{Accounts, mailer_from_config};
use iam_server::cli::Cli;
use iam_server::http::{self, AppState};
use iam_server::oauth::authz::Authz;
use iam_server::oauth::keys::SigningKeys;
use iam_server::oauth::login::Login;
use iam_server::oauth::registry::Registry;
use iam_server::oauth::server::OAuth;
use iam_server::oauth::session::Sessions;
use iam_server::{Config, Platform, db, jobs, logging, platform};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = match Config::from_env() {
        Ok(c) => c,
        Err(problem) => {
            eprintln!("{problem}");
            return ExitCode::from(2);
        }
    };
    let command = args.first().map(String::as_str).unwrap_or("serve");
    if matches!(command, "help" | "--help" | "-h") {
        print!("{}", iam_server::cli::HELP);
        return ExitCode::SUCCESS;
    }
    let pool = match db::connect(&config.database_url, config.db_max_connections).await {
        Ok(p) => p,
        Err(e) => {
            eprintln!(
                "Cannot reach the database {}: {e}",
                db::describe(&config.database_url)
            );
            return ExitCode::from(1);
        }
    };
    if command == "migrate" {
        return match db::migrate(&pool).await {
            Ok(()) => {
                println!("The database tables are up to date.");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Migration failed: {e}");
                ExitCode::from(1)
            }
        };
    }
    if config.db_migrate {
        if let Err(e) = db::migrate(&pool).await {
            eprintln!("Migration failed: {e}");
            return ExitCode::from(1);
        }
    }
    match db::pending(&pool).await {
        Ok(p) if p.is_empty() => {}
        Ok(p) => {
            eprintln!(
                "The database is missing {} migration(s). Run `iam-server migrate` first (with the owner account), or set IAM_DB_MIGRATE=true for development.",
                p.len()
            );
            return ExitCode::from(1);
        }
        Err(e) => {
            eprintln!("Cannot read the migration state: {e}");
            return ExitCode::from(1);
        }
    }
    let _log_guard = match logging::init(&config) {
        Ok(g) => g,
        Err(e) => {
            eprintln!(
                "Cannot write the log files in {}: {e}",
                config.log_dir.display()
            );
            return ExitCode::from(2);
        }
    };
    let (keyring, ident) = match platform::load_secrets(&config) {
        Ok(k) => k,
        Err(problem) => {
            eprintln!("{problem}");
            return ExitCode::from(2);
        }
    };
    let mailer = match mailer_from_config(&config) {
        Ok(m) => m,
        Err(problem) => {
            eprintln!("{problem}");
            return ExitCode::from(2);
        }
    };
    let platform = Platform::new(config.clone(), pool, Arc::new(SystemClock), keyring, ident);
    let keys = Arc::new(SigningKeys::new(
        platform.pool.clone(),
        platform.clock.clone(),
        platform.keyring.clone(),
    ));
    if let Err(e) = keys.ensure_active().await {
        tracing::error!("cannot prepare the signing keys: {e}");
        eprintln!(
            "Cannot prepare the signing keys: {e}\n(If you changed IAM_KEK, the stored keys can no longer be opened.)"
        );
        return ExitCode::from(1);
    }
    let registry = Arc::new(Registry::new(platform.clone()));
    let sessions = Sessions::new(platform.clone());
    let authz = Authz::new(platform.clone());
    let oauth = OAuth::new(
        platform.clone(),
        registry.clone(),
        keys.clone(),
        sessions.clone(),
        authz.clone(),
    );
    let accounts = Accounts::new(platform.clone(), mailer);

    if !matches!(command, "serve") {
        let cli = Cli {
            platform: platform.clone(),
            registry,
            authz,
            keys,
            accounts,
            read_password: Box::new(|| {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line).ok()?;
                let line = line.trim_end_matches(['\n', '\r']).to_string();
                (!line.is_empty()).then_some(line)
            }),
        };
        return match cli.run(&args).await {
            Ok(out) => {
                println!("{out}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        };
    }

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let login = Login::new(platform.clone());
    let state = AppState::new(platform.clone(), accounts.clone(), login, oauth.clone());
    let outbox = tokio::spawn({
        let dispatcher = accounts.outbox();
        let stop = stop_rx.clone();
        async move { dispatcher.run(stop).await }
    });
    let listener_task = http::spawn_event_listener(&accounts, sessions);
    let jobs_task = jobs::spawn(platform.clone(), keys, oauth, stop_rx);
    let app = http::router(state).layer(axum::middleware::from_fn_with_state(
        logging::access_log(),
        logbook::http::handle,
    ));

    let address = format!("{}:{}", config.bind_address, config.port);
    let listener = match tokio::net::TcpListener::bind(&address).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("Cannot listen on {address}: {e}");
            eprintln!("Cannot listen on {address}: {e}");
            return ExitCode::from(1);
        }
    };
    tracing::info!(
        "IAM listening on http://{address}, issuer {}, database {}, mail {:?}",
        config.issuer,
        db::describe(&config.database_url),
        config.mail
    );
    let log_dir = std::path::absolute(&config.log_dir).unwrap_or_else(|_| config.log_dir.clone());
    tracing::info!(
        "Log files in {}: iam-access.log, iam-app.log, iam-jobs.log. Discovery: {}/.well-known/openid-configuration",
        log_dir.display(),
        config.issuer
    );
    if config.mail == iam_server::config::MailMode::Log {
        tracing::warn!(
            "IAM_MAIL=log: mails (with their one-time links) are written to {}. Development only.",
            config.mail_log_file.display()
        );
    }

    let served = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown())
    .await;
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), outbox).await;
    listener_task.abort();
    let _ = jobs_task.await;
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("The server stopped: {e}");
            ExitCode::from(1)
        }
    }
}

async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            term.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {} }
    tracing::info!("Shutting down.");
}
