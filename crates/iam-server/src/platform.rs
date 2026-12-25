//! The services every part of the IAM shares. Built once at start-up (or by the test kit) and cloned cheaply.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use iam_core::{Clock, IdentifierHasher, Keyring, PasswordPolicy};
use sqlx::MySqlPool;

use crate::audit::Audit;
use crate::config::Config;
use crate::hasher::PasswordHasher;

#[derive(Clone)]
pub struct Platform {
    pub pool: MySqlPool,
    pub clock: Arc<dyn Clock>,
    pub keyring: Arc<Keyring>,
    pub ident: Arc<IdentifierHasher>,
    pub hasher: Arc<PasswordHasher>,
    pub audit: Audit,
    pub password_policy: PasswordPolicy,
    pub config: Arc<Config>,
}

impl Platform {
    pub fn new(
        config: Config,
        pool: MySqlPool,
        clock: Arc<dyn Clock>,
        keyring: Keyring,
        ident: IdentifierHasher,
    ) -> Platform {
        Platform {
            audit: Audit::new(pool.clone(), clock.clone()),
            hasher: Arc::new(PasswordHasher::new(&config.argon2)),
            password_policy: PasswordPolicy::new(config.password_min_length, 128),
            keyring: Arc::new(keyring),
            ident: Arc::new(ident),
            pool,
            clock,
            config: Arc::new(config),
        }
    }
}

/// The key-encryption key and the identifier-HMAC key. From `IAM_KEK` / `IAM_HMAC_KEY` (base64, 32 bytes; `openssl rand -base64 32`).
/// When neither is set and the service is private to this machine, a development keys file is created (mode 0600) and reused, so a
/// restart can still decrypt the signing keys it stored. A public-facing service refuses this (see `Config::validate`).
pub fn load_secrets(config: &Config) -> Result<(Keyring, IdentifierHasher), String> {
    let (kek, hmac) = match (&config.kek_b64, &config.hmac_key_b64) {
        (Some(k), Some(h)) => (k.clone(), h.clone()),
        _ => dev_keys(&config.dev_keys_file)?,
    };
    let keyring =
        Keyring::from_base64(&config.kek_id, &kek).map_err(|e| format!("IAM_KEK: {e}"))?;
    let hmac_bytes = STANDARD
        .decode(hmac.trim())
        .map_err(|_| "IAM_HMAC_KEY is not base64.".to_string())?;
    let ident = IdentifierHasher::new(&hmac_bytes)
        .map_err(|_| "IAM_HMAC_KEY must be at least 32 bytes (base64).".to_string())?;
    Ok((keyring, ident))
}

fn dev_keys(path: &std::path::Path) -> Result<(String, String), String> {
    use rand::RngCore;
    use rand::rngs::OsRng;
    if let Ok(text) = std::fs::read_to_string(path) {
        let v: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if let (Some(k), Some(h)) = (v["kek"].as_str(), v["hmac"].as_str()) {
            return Ok((k.to_string(), h.to_string()));
        }
    }
    let mut kek = [0u8; 32];
    let mut hmac = [0u8; 32];
    OsRng.fill_bytes(&mut kek);
    OsRng.fill_bytes(&mut hmac);
    let (k, h) = (STANDARD.encode(kek), STANDARD.encode(hmac));
    let body = serde_json::json!({"kek": k, "hmac": h, "note": "DEVELOPMENT keys. Never use these on a public service."}).to_string();
    write_private(path, &body).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    tracing::warn!(
        "No IAM_KEK / IAM_HMAC_KEY: created development keys in {} (mode 0600). Fine on this machine, refused on a public service.",
        path.display()
    );
    Ok((k, h))
}

fn write_private(path: &std::path::Path, body: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(body.as_bytes())
}
