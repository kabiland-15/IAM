//! Settings, all from environment variables (`IAM_*`), the same style as the chess server. Everything has a default that is safe on
//! this machine alone; nothing that would be unsafe on the internet is allowed once `IAM_PUBLIC_FACING=true` (see `validate`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailMode {
    /// Mails are written to a local file, tokens and all. Development only.
    Log,
    /// Mails are sent through the SMTP server in `IAM_SMTP_URL`.
    Smtp,
    /// Mails are discarded (tests).
    Off,
}

#[derive(Debug, Clone)]
pub struct Argon2Settings {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    /// 0 = one per core (at least 2).
    pub max_concurrent: usize,
    pub acquire_timeout: Duration,
    pub policy_version: u16,
}

#[derive(Debug, Clone)]
pub struct OutboxSettings {
    pub max_attempts: u32,
    pub lease: Duration,
    pub batch_size: i64,
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    pub poll_interval: Duration,
}

/// An external OpenID Connect provider people may sign in with. Another one is another constructor here plus a row in
/// `iam_identity_providers`; the pages, the checks and the account rules are shared.
#[derive(Clone)]
pub struct OidcProvider {
    pub key: &'static str,
    pub name: &'static str,
    pub client_id: String,
    pub client_secret: String,
    pub authorization_url: String,
    pub token_url: String,
    pub jwks_url: String,
    pub issuers: Vec<String>,
}

impl std::fmt::Debug for OidcProvider {
    /// Never prints the secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OidcProvider[{}]", self.key)
    }
}

impl OidcProvider {
    pub fn google(client_id: String, client_secret: String) -> OidcProvider {
        OidcProvider {
            key: "google",
            name: "Google",
            client_id,
            client_secret,
            authorization_url: "https://accounts.google.com/o/oauth2/v2/auth".into(),
            token_url: "https://oauth2.googleapis.com/token".into(),
            jwks_url: "https://www.googleapis.com/oauth2/v3/certs".into(),
            issuers: vec![
                "https://accounts.google.com".into(),
                "accounts.google.com".into(),
            ],
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub bind_address: String,
    pub port: u16,
    /// The public address of this service. It is the token `iss`, the base of every mailed link and of the sign-in pages.
    pub issuer: String,
    pub public_facing: bool,
    pub database_url: String,
    pub db_max_connections: u32,
    /// Run pending migrations at start (development). In production `iam-server migrate` does it, with the owner account.
    pub db_migrate: bool,
    /// Let the service itself keep the audit partitions up to date. Off where its database account is data-only (production).
    pub partition_job: bool,
    pub retention_events_months: i64,
    pub retention_audit_months: i64,
    /// The external sign-ins that are switched on: those whose credentials are set.
    pub providers: Vec<OidcProvider>,
    /// Who may use `/admin`: a JSON list of `{"email", "name"}`. No file, nobody.
    pub admin_users_file: PathBuf,
    pub kek_b64: Option<String>,
    pub kek_id: String,
    pub hmac_key_b64: Option<String>,
    /// Where development keys are kept when none are configured (never used when public facing).
    pub dev_keys_file: PathBuf,
    pub mail: MailMode,
    pub smtp_url: Option<String>,
    pub mail_from: String,
    pub mail_log_file: PathBuf,
    pub verification_ttl: chrono::Duration,
    pub reset_ttl: chrono::Duration,
    pub invite_ttl: chrono::Duration,
    pub password_history_size: i64,
    pub password_min_length: usize,
    pub argon2: Argon2Settings,
    pub outbox: OutboxSettings,
    pub session_idle: chrono::Duration,
    pub session_absolute: chrono::Duration,
    pub max_sessions_per_user: i64,
    pub key_rotation_days: i64,
    pub log_dir: PathBuf,
    pub log_console: Vec<String>,
}

type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;

fn get(env: Lookup, key: &str) -> Option<String> {
    env(key)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn parse<T: std::str::FromStr>(env: Lookup, key: &str, default: T) -> Result<T, String> {
    match get(env, key) {
        None => Ok(default),
        Some(v) => v
            .parse()
            .map_err(|_| format!("{key}='{v}' is not a valid value.")),
    }
}

fn flag(env: Lookup, key: &str, default: bool) -> Result<bool, String> {
    match get(env, key).map(|v| v.to_lowercase()) {
        None => Ok(default),
        Some(v) if matches!(v.as_str(), "true" | "1" | "yes" | "on") => Ok(true),
        Some(v) if matches!(v.as_str(), "false" | "0" | "no" | "off") => Ok(false),
        Some(v) => Err(format!("{key}='{v}' is not true or false.")),
    }
}

fn secs(env: Lookup, key: &str, default: u64) -> Result<Duration, String> {
    Ok(Duration::from_secs(parse(env, key, default)?))
}

fn chrono_secs(env: Lookup, key: &str, default: i64) -> Result<chrono::Duration, String> {
    Ok(chrono::Duration::seconds(parse(env, key, default)?))
}

impl Config {
    pub fn from_env() -> Result<Config, String> {
        Config::from_lookup(&|k| std::env::var(k).ok())
    }

    pub fn from_lookup(env: Lookup) -> Result<Config, String> {
        let bind_address = get(env, "IAM_BIND_ADDRESS").unwrap_or_else(|| "127.0.0.1".into());
        let port: u16 = parse(env, "IAM_PORT", 9000)?;
        let issuer = get(env, "IAM_ISSUER").unwrap_or_else(|| format!("http://localhost:{port}"));
        let mail = match get(env, "IAM_MAIL").map(|v| v.to_lowercase()).as_deref() {
            None | Some("log") => MailMode::Log,
            Some("smtp") => MailMode::Smtp,
            Some("off") => MailMode::Off,
            Some(other) => {
                return Err(format!("IAM_MAIL='{other}' is not one of: log, smtp, off."));
            }
        };
        let cfg = Config {
            bind_address,
            port,
            issuer: issuer.trim_end_matches('/').to_string(),
            public_facing: flag(env, "IAM_PUBLIC_FACING", false)?,
            database_url: get(env, "IAM_DATABASE_URL").ok_or(
                "IAM_DATABASE_URL is not set. Example: mysql://iam_app:PASSWORD@127.0.0.1:3306/iam",
            )?,
            db_max_connections: parse(env, "IAM_DB_MAX_CONNECTIONS", 10)?,
            db_migrate: flag(env, "IAM_DB_MIGRATE", false)?,
            partition_job: flag(env, "IAM_PARTITION_JOB", true)?,
            retention_events_months: parse(env, "IAM_RETENTION_EVENTS_MONTHS", 13)?,
            retention_audit_months: parse(env, "IAM_RETENTION_AUDIT_MONTHS", 84)?,
            providers: match (
                get(env, "IAM_GOOGLE_CLIENT_ID"),
                get(env, "IAM_GOOGLE_CLIENT_SECRET"),
            ) {
                (Some(id), Some(secret)) => vec![OidcProvider::google(id, secret)],
                (None, None) => Vec::new(),
                _ => {
                    return Err(
                        "IAM_GOOGLE_CLIENT_ID and IAM_GOOGLE_CLIENT_SECRET go together: set both or neither."
                            .into(),
                    );
                }
            },
            admin_users_file: get(env, "IAM_ADMIN_USERS_FILE")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("admin-users.json")),
            kek_b64: get(env, "IAM_KEK"),
            kek_id: get(env, "IAM_KEK_ID").unwrap_or_else(|| "kek-1".into()),
            hmac_key_b64: get(env, "IAM_HMAC_KEY"),
            dev_keys_file: get(env, "IAM_DEV_KEYS_FILE")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(".iam-dev-keys")),
            mail,
            smtp_url: get(env, "IAM_SMTP_URL"),
            mail_from: get(env, "IAM_MAIL_FROM")
                .unwrap_or_else(|| "IAM <no-reply@localhost>".into()),
            mail_log_file: get(env, "IAM_MAIL_LOG_FILE")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("logs/iam-mail-dev.log")),
            verification_ttl: chrono_secs(env, "IAM_VERIFICATION_TTL_SECONDS", 10 * 60)?,
            reset_ttl: chrono_secs(env, "IAM_RESET_TTL_SECONDS", 30 * 60)?,
            invite_ttl: chrono_secs(env, "IAM_INVITE_TTL_SECONDS", 72 * 3600)?,
            password_history_size: parse(env, "IAM_PASSWORD_HISTORY", 5)?,
            password_min_length: parse(env, "IAM_PASSWORD_MIN_LENGTH", 12)?,
            argon2: Argon2Settings {
                memory_kib: parse(env, "IAM_ARGON2_MEMORY_KIB", 65536)?,
                iterations: parse(env, "IAM_ARGON2_ITERATIONS", 3)?,
                parallelism: parse(env, "IAM_ARGON2_PARALLELISM", 1)?,
                max_concurrent: parse(env, "IAM_ARGON2_MAX_CONCURRENT", 0)?,
                acquire_timeout: secs(env, "IAM_ARGON2_WAIT_SECONDS", 3)?,
                policy_version: 1,
            },
            outbox: OutboxSettings {
                max_attempts: parse(env, "IAM_OUTBOX_MAX_ATTEMPTS", 8)?,
                lease: secs(env, "IAM_OUTBOX_LEASE_SECONDS", 120)?,
                batch_size: parse(env, "IAM_OUTBOX_BATCH", 50)?,
                backoff_base: secs(env, "IAM_OUTBOX_BACKOFF_SECONDS", 30)?,
                backoff_max: secs(env, "IAM_OUTBOX_BACKOFF_MAX_SECONDS", 3600)?,
                poll_interval: secs(env, "IAM_OUTBOX_POLL_SECONDS", 5)?,
            },
            session_idle: chrono_secs(env, "IAM_SESSION_IDLE_SECONDS", 8 * 3600)?,
            session_absolute: chrono_secs(env, "IAM_SESSION_ABSOLUTE_SECONDS", 7 * 24 * 3600)?,
            max_sessions_per_user: parse(env, "IAM_MAX_SESSIONS_PER_USER", 10)?,
            key_rotation_days: parse(env, "IAM_KEY_ROTATION_DAYS", 90)?,
            log_dir: get(env, "IAM_LOG_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("logs")),
            log_console: get(env, "IAM_LOG_CONSOLE")
                .unwrap_or_else(|| "app,jobs".into())
                .split(',')
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn listens_locally_only(&self) -> bool {
        matches!(
            self.bind_address.as_str(),
            "127.0.0.1" | "::1" | "localhost"
        )
    }

    /// True when sign-in cookies must carry `Secure` (the public address is https).
    pub fn secure_cookies(&self) -> bool {
        self.issuer.starts_with("https://")
    }

    /// Refuses what would leave the service open by accident, so you cannot expose it by mistake.
    pub fn validate(&self) -> Result<(), String> {
        if !(self.issuer.starts_with("https://")
            || self.issuer.starts_with("http://localhost")
            || self.issuer.starts_with("http://127.0.0.1"))
        {
            return Err(format!(
                "IAM_ISSUER='{}' must be https (http is only allowed for localhost).",
                self.issuer
            ));
        }
        if self.argon2.memory_kib < 19 * 1024 && self.public_facing {
            return Err("IAM_ARGON2_MEMORY_KIB is below the OWASP minimum of 19 MiB.".into());
        }
        let exposed = self.public_facing || !self.listens_locally_only();
        if exposed {
            let why = if self.public_facing {
                "IAM_PUBLIC_FACING is set"
            } else {
                "the service listens on a public address"
            };
            if !self.issuer.starts_with("https://") {
                return Err(format!(
                    "{why}, so IAM_ISSUER must be https (it is {}).",
                    self.issuer
                ));
            }
            if self.kek_b64.is_none() || self.hmac_key_b64.is_none() {
                return Err(format!(
                    "{why}, so IAM_KEK and IAM_HMAC_KEY must be set (no development keys file). Make them with: openssl rand -base64 32"
                ));
            }
            if self.mail == MailMode::Log {
                return Err(format!(
                    "{why}, so IAM_MAIL=log is refused: it writes one-time links to a file. Use IAM_MAIL=smtp."
                ));
            }
            if self.mail == MailMode::Smtp && self.smtp_url.is_none() {
                return Err("IAM_MAIL=smtp needs IAM_SMTP_URL.".into());
            }
        }
        Ok(())
    }
}

/// For tests: a config from a map.
pub fn config_from_map(pairs: &[(&str, &str)]) -> Result<Config, String> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    Config::from_lookup(&|k| map.get(k).cloned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DB: (&str, &str) = ("IAM_DATABASE_URL", "mysql://u:p@127.0.0.1/iam");

    #[test]
    fn defaults_are_safe_on_this_machine_alone() {
        let c = config_from_map(&[DB]).unwrap();
        assert_eq!(c.issuer, "http://localhost:9000");
        assert!(c.listens_locally_only());
        assert_eq!(c.mail, MailMode::Log);
        assert!(!c.secure_cookies());
    }

    #[test]
    fn the_database_url_is_required() {
        assert!(
            config_from_map(&[])
                .unwrap_err()
                .contains("IAM_DATABASE_URL")
        );
    }

    #[test]
    fn a_public_address_refuses_everything_that_would_be_open_by_accident() {
        let public = |extra: &[(&str, &str)]| {
            let mut v = vec![DB, ("IAM_PUBLIC_FACING", "true")];
            v.extend_from_slice(extra);
            config_from_map(&v)
        };
        assert!(public(&[]).unwrap_err().contains("https"));
        let https = ("IAM_ISSUER", "https://login.example.com");
        assert!(public(&[https]).unwrap_err().contains("IAM_KEK"));
        let keys = [https, ("IAM_KEK", "a"), ("IAM_HMAC_KEY", "b")];
        assert!(public(&keys).unwrap_err().contains("IAM_MAIL=log"));
        let ok = [
            https,
            ("IAM_KEK", "a"),
            ("IAM_HMAC_KEY", "b"),
            ("IAM_MAIL", "smtp"),
            ("IAM_SMTP_URL", "smtps://u:p@smtp.example.com"),
        ];
        assert!(public(&ok).is_ok());
        assert!(
            public(&[
                https,
                ("IAM_KEK", "a"),
                ("IAM_HMAC_KEY", "b"),
                ("IAM_MAIL", "smtp")
            ])
            .unwrap_err()
            .contains("IAM_SMTP_URL")
        );
    }

    #[test]
    fn listening_on_all_addresses_counts_as_public_even_without_the_flag() {
        let e = config_from_map(&[DB, ("IAM_BIND_ADDRESS", "0.0.0.0")]).unwrap_err();
        assert!(e.contains("listens on a public address"), "{e}");
    }

    #[test]
    fn bad_values_are_named() {
        assert!(
            config_from_map(&[DB, ("IAM_PORT", "http")])
                .unwrap_err()
                .contains("IAM_PORT")
        );
        assert!(
            config_from_map(&[DB, ("IAM_MAIL", "pigeon")])
                .unwrap_err()
                .contains("IAM_MAIL")
        );
        assert!(
            config_from_map(&[DB, ("IAM_ISSUER", "http://example.com")])
                .unwrap_err()
                .contains("https")
        );
    }
}
