//! Signing keys (`iam_signing_keys`): ES256 (ECDSA P-256), generated with `ring`, stored as AES-GCM ciphertext under the key-encryption
//! key that lives outside the database, published as a JWKS, rotated through a lifecycle that never surprises a verifier:
//!
//! ```text
//! PENDING ──(published in the JWKS, not signing: caches learn it BEFORE its first token)──▶ ACTIVE ──(stops signing)──▶ RETIRED
//!    RETIRED ──(still in the JWKS until every token it signed has expired + skew)──▶ DESTROYED (ciphertext wiped)
//!    any ──(compromise)──▶ REVOKED (out of the JWKS at once)
//! ```
//!
//! The database guarantees one ACTIVE key (a unique key on a generated column), so two instances rotating at once cannot both win.
//! Every instance reads the keys from the database, so any instance can sign and verify; there is no key that lives in one process.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Duration as ChronoDuration;
use iam_core::{Clock, Keyring, tokens};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sqlx::MySqlPool;
use tokio::sync::RwLock;

/// How long a key stays in the JWKS after it stopped signing: the longest token it could have signed (an hour) plus clock skew.
pub const RETIRED_KEY_GRACE: ChronoDuration = ChronoDuration::minutes(65);

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
    #[error("there is no active signing key")]
    NoActiveKey,
    #[error("cannot use the signing key: {0}")]
    Crypto(String),
    #[error("the token is not valid: {0}")]
    Token(String),
}

struct Loaded {
    loaded_at: std::time::Instant,
    active: Option<(String, EncodingKey)>,
    verify: HashMap<String, DecodingKey>,
    jwks: Value,
}

pub struct SigningKeys {
    pool: MySqlPool,
    clock: Arc<dyn Clock>,
    keyring: Arc<Keyring>,
    cache: RwLock<Option<Arc<Loaded>>>,
    refresh_every: Duration,
}

fn aad(kid: &str) -> Vec<u8> {
    format!("signing-key:{kid}").into_bytes()
}

struct Generated {
    kid: String,
    pkcs8: Vec<u8>,
    jwk: Value,
}

fn generate() -> Result<Generated, KeyError> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| KeyError::Crypto("key generation failed".into()))?;
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
        .map_err(|_| KeyError::Crypto("generated key is not usable".into()))?;
    let point = pair.public_key().as_ref(); // 0x04 || X (32) || Y (32)
    if point.len() != 65 || point[0] != 4 {
        return Err(KeyError::Crypto("unexpected public key encoding".into()));
    }
    let (x, y) = (
        URL_SAFE_NO_PAD.encode(&point[1..33]),
        URL_SAFE_NO_PAD.encode(&point[33..65]),
    );
    let kid = tokens::sha256_hex(&format!("{x}.{y}"))[..16].to_string();
    let jwk = json!({"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": kid, "x": x, "y": y});
    Ok(Generated {
        kid,
        pkcs8: pkcs8.as_ref().to_vec(),
        jwk,
    })
}

impl SigningKeys {
    pub fn new(pool: MySqlPool, clock: Arc<dyn Clock>, keyring: Arc<Keyring>) -> SigningKeys {
        SigningKeys {
            pool,
            clock,
            keyring,
            cache: RwLock::new(None),
            refresh_every: Duration::from_secs(15),
        }
    }

    async fn insert(&self, status: &str, created_by: &str) -> Result<String, KeyError> {
        let g = generate()?;
        let sealed = self.keyring.seal(&g.pkcs8, &aad(&g.kid));
        let now = self.clock.now().naive_utc();
        let active = status == "ACTIVE";
        sqlx::query("INSERT INTO iam_signing_keys (kid, algorithm, status, public_jwk, private_key_ciphertext, kek_id, created_at, publish_at, activate_at, created_by) VALUES (?, 'ES256', ?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(&g.kid)
            .bind(status)
            .bind(&g.jwk)
            .bind(&sealed.ciphertext)
            .bind(&sealed.kek_id)
            .bind(now)
            .bind(now)
            .bind(active.then_some(now))
            .bind(created_by)
            .execute(&self.pool)
            .await?;
        self.invalidate().await;
        Ok(g.kid)
    }

    /// First start: make the first key (ACTIVE at once, nobody has cached a JWKS yet). Safe to call from several instances at the same
    /// moment: the database lets only one ACTIVE key exist, and the loser simply uses the winner's.
    pub async fn ensure_active(&self) -> Result<(), KeyError> {
        let active: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM iam_signing_keys WHERE status = 'ACTIVE' AND algorithm = 'ES256'",
        )
        .fetch_one(&self.pool)
        .await?;
        if active == 0 {
            match self.insert("ACTIVE", "system").await {
                Ok(_) => {}
                Err(KeyError::Database(e))
                    if e.as_database_error()
                        .is_some_and(|d| d.is_unique_violation()) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Step 1 of a rotation: a new key, PENDING. It is in the JWKS from now on but does not sign yet.
    pub async fn begin_rotation(&self, by: &str) -> Result<Option<String>, KeyError> {
        let pending: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM iam_signing_keys WHERE status = 'PENDING'")
                .fetch_one(&self.pool)
                .await?;
        if pending > 0 {
            return Ok(None);
        }
        self.insert("PENDING", by).await.map(Some)
    }

    /// Step 2: a PENDING key that has been published for at least `lead` takes over. The old key stops signing but stays in the JWKS.
    pub async fn promote_pending(&self, lead: ChronoDuration) -> Result<Option<String>, KeyError> {
        let now = self.clock.now().naive_utc();
        let cutoff = now - lead;
        let mut tx = self.pool.begin().await?;
        let candidate: Option<String> = sqlx::query_scalar("SELECT CAST(kid AS CHAR) FROM iam_signing_keys WHERE status = 'PENDING' AND publish_at <= ? ORDER BY id LIMIT 1 FOR UPDATE").bind(cutoff).fetch_optional(&mut *tx).await?;
        let Some(kid) = candidate else {
            // an early return would only QUEUE the rollback and leave this connection in the pool holding its locks
            tx.rollback().await?;
            return Ok(None);
        };
        sqlx::query("UPDATE iam_signing_keys SET status = 'RETIRED', retire_at = ?, remove_from_jwks_at = ? WHERE status = 'ACTIVE' AND algorithm = 'ES256'").bind(now).bind(now + RETIRED_KEY_GRACE).execute(&mut *tx).await?;
        sqlx::query("UPDATE iam_signing_keys SET status = 'ACTIVE', activate_at = ? WHERE kid = ?")
            .bind(now)
            .bind(&kid)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.invalidate().await;
        Ok(Some(kid))
    }

    /// Step 3: retired keys whose last token has expired are wiped (metadata stays, the private key is gone).
    pub async fn purge_retired(&self) -> Result<u64, KeyError> {
        let now = self.clock.now().naive_utc();
        let done = sqlx::query("UPDATE iam_signing_keys SET status = 'DESTROYED', private_key_ciphertext = NULL WHERE status = 'RETIRED' AND remove_from_jwks_at IS NOT NULL AND remove_from_jwks_at <= ?").bind(now).execute(&self.pool).await?.rows_affected();
        if done > 0 {
            self.invalidate().await;
        }
        Ok(done)
    }

    /// Emergency: the key is out of the JWKS immediately and tokens it signed stop verifying. If it was the active key, a new one is made.
    pub async fn revoke(&self, kid: &str, reason: &str) -> Result<bool, KeyError> {
        let now = self.clock.now().naive_utc();
        let hit = sqlx::query("UPDATE iam_signing_keys SET status = 'REVOKED', revoked_at = ?, revoke_reason = ?, private_key_ciphertext = NULL WHERE kid = ? AND status IN ('PENDING','ACTIVE','RETIRED')").bind(now).bind(reason.chars().take(250).collect::<String>()).bind(kid).execute(&self.pool).await?.rows_affected();
        self.invalidate().await;
        if hit > 0 {
            self.ensure_active().await?;
        }
        Ok(hit > 0)
    }

    /// The whole rotation policy in one call, for the daily job: start a rotation when the active key is older than `max_age`, promote a
    /// published key, wipe expired ones. Returns what happened, for the jobs log.
    pub async fn rotate_if_due(
        &self,
        max_age: ChronoDuration,
        lead: ChronoDuration,
    ) -> Result<Vec<String>, KeyError> {
        let mut did = Vec::new();
        if let Some(kid) = self.promote_pending(lead).await? {
            did.push(format!("promoted {kid}"));
        }
        let now = self.clock.now().naive_utc();
        let too_old: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iam_signing_keys WHERE status = 'ACTIVE' AND algorithm = 'ES256' AND activate_at <= ?").bind(now - max_age).fetch_one(&self.pool).await?;
        if too_old > 0 {
            if let Some(kid) = self.begin_rotation("schedule").await? {
                did.push(format!("published {kid}"));
            }
        }
        let purged = self.purge_retired().await?;
        if purged > 0 {
            did.push(format!("wiped {purged} retired key(s)"));
        }
        Ok(did)
    }

    pub async fn invalidate(&self) {
        *self.cache.write().await = None;
    }

    async fn loaded(&self) -> Result<Arc<Loaded>, KeyError> {
        if let Some(l) = self
            .cache
            .read()
            .await
            .as_ref()
            .filter(|l| l.loaded_at.elapsed() < self.refresh_every)
        {
            return Ok(l.clone());
        }
        let now = self.clock.now().naive_utc();
        let rows: Vec<(String, String, Value, Option<Vec<u8>>, Option<String>)> = sqlx::query_as(
            "SELECT CAST(kid AS CHAR), status, public_jwk, private_key_ciphertext, kek_id FROM iam_signing_keys WHERE algorithm = 'ES256' AND (status IN ('PENDING','ACTIVE') OR (status = 'RETIRED' AND (remove_from_jwks_at IS NULL OR remove_from_jwks_at > ?))) ORDER BY id")
            .bind(now)
            .fetch_all(&self.pool)
            .await?;
        let (mut active, mut verify, mut keys) = (None, HashMap::new(), Vec::new());
        for (kid, status, jwk, cipher, kek) in rows {
            let (x, y) = (
                jwk["x"].as_str().unwrap_or_default(),
                jwk["y"].as_str().unwrap_or_default(),
            );
            verify.insert(
                kid.clone(),
                DecodingKey::from_ec_components(x, y)
                    .map_err(|e| KeyError::Crypto(e.to_string()))?,
            );
            keys.push(jwk);
            if status == "ACTIVE" {
                let (Some(cipher), Some(kek)) = (cipher, kek) else {
                    return Err(KeyError::Crypto(format!(
                        "active key {kid} has no private key"
                    )));
                };
                let der = self
                    .keyring
                    .open(&kek, &cipher, &aad(&kid))
                    .map_err(|e| KeyError::Crypto(e.to_string()))?;
                active = Some((kid, EncodingKey::from_ec_der(&der)));
            }
        }
        let loaded = Arc::new(Loaded {
            loaded_at: std::time::Instant::now(),
            active,
            verify,
            jwks: json!({"keys": keys}),
        });
        *self.cache.write().await = Some(loaded.clone());
        Ok(loaded)
    }

    /// The public keys, for `GET /oauth2/jwks`.
    pub async fn jwks(&self) -> Result<Value, KeyError> {
        Ok(self.loaded().await?.jwks.clone())
    }

    /// Signs claims as a JWT. `typ` is `at+jwt` for access tokens and `JWT` for ID tokens.
    pub async fn sign<C: Serialize>(&self, typ: &str, claims: &C) -> Result<String, KeyError> {
        let loaded = self.loaded().await?;
        let (kid, key) = loaded.active.as_ref().ok_or(KeyError::NoActiveKey)?;
        let mut header = Header::new(Algorithm::ES256);
        header.typ = Some(typ.to_string());
        header.kid = Some(kid.clone());
        jsonwebtoken::encode(&header, claims, key).map_err(|e| KeyError::Crypto(e.to_string()))
    }

    /// Verifies a token this service issued (signature by a published key, `iss`, expiry unless `allow_expired`). The caller checks
    /// `aud` and the rest. Algorithm is pinned to ES256; the `kid` only chooses among OUR published keys.
    pub async fn verify<C: DeserializeOwned>(
        &self,
        token: &str,
        issuer: &str,
        allow_expired: bool,
    ) -> Result<(C, Header), KeyError> {
        let header =
            jsonwebtoken::decode_header(token).map_err(|_| KeyError::Token("not a JWT".into()))?;
        if header.alg != Algorithm::ES256 {
            return Err(KeyError::Token("unexpected algorithm".into()));
        }
        let kid = header
            .kid
            .clone()
            .ok_or_else(|| KeyError::Token("no key id".into()))?;
        let loaded = self.loaded().await?;
        let key = loaded
            .verify
            .get(&kid)
            .ok_or_else(|| KeyError::Token("unknown key".into()))?;
        let mut v = Validation::new(Algorithm::ES256);
        v.set_issuer(&[issuer]);
        v.validate_aud = false;
        v.validate_exp = !allow_expired;
        v.leeway = 30;
        v.required_spec_claims = ["iss", "sub", "exp"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let data = jsonwebtoken::decode::<C>(token, key, &v)
            .map_err(|e| KeyError::Token(e.to_string()))?;
        Ok((data.claims, header))
    }

    /// Never-cached view for the CLI: kid, status, dates.
    pub async fn list(
        &self,
    ) -> Result<Vec<(String, String, Option<chrono::NaiveDateTime>)>, KeyError> {
        Ok(sqlx::query_as(
            "SELECT CAST(kid AS CHAR), status, activate_at FROM iam_signing_keys ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?)
    }
}
