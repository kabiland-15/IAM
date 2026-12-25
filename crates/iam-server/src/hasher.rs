//! Argon2id (the `argon2` crate). Passwords are NFKC-normalised first so the same visible password always verifies. A semaphore
//! bounds concurrent hashing: every Argon2 run allocates `memory_kib`, so an unbounded sign-in or registration flood would otherwise
//! be a memory-exhaustion attack. The work runs on blocking threads so it never stalls the async runtime.

use std::sync::Arc;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use tokio::sync::{OnceCell, Semaphore};
use unicode_normalization::UnicodeNormalization;

use crate::config::Argon2Settings;

/// Hashing capacity is exhausted. Answer 429/503: protecting memory matters more than serving a flood.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("too many concurrent password operations")]
pub struct Busy;

pub struct PasswordHasher {
    params: Params,
    permits: Arc<Semaphore>,
    wait: std::time::Duration,
    policy_version: u16,
    dummy: OnceCell<String>,
}

fn normalize(p: &str) -> String {
    p.nfkc().collect()
}

impl PasswordHasher {
    pub fn new(s: &Argon2Settings) -> PasswordHasher {
        let params = Params::new(s.memory_kib, s.iterations, s.parallelism, Some(32))
            .expect("valid Argon2 parameters");
        let max = if s.max_concurrent > 0 {
            s.max_concurrent
        } else {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(2)
                .max(2)
        };
        PasswordHasher {
            params,
            permits: Arc::new(Semaphore::new(max)),
            wait: s.acquire_timeout,
            policy_version: s.policy_version,
            dummy: OnceCell::new(),
        }
    }

    pub fn policy_version(&self) -> u16 {
        self.policy_version
    }

    fn argon(params: Params) -> Argon2<'static> {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
    }

    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Busy> {
        let permit = tokio::time::timeout(self.wait, self.permits.clone().acquire_owned())
            .await
            .map_err(|_| Busy)?
            .map_err(|_| Busy)?;
        let out = tokio::task::spawn_blocking(work).await.map_err(|_| Busy)?;
        drop(permit);
        Ok(out)
    }

    /// `$argon2id$v=19$m=65536,t=3,p=1$<salt>$<hash>`
    pub async fn hash(&self, password: &str) -> Result<String, Busy> {
        let (pw, params) = (normalize(password), self.params.clone());
        self.run(move || {
            let salt = SaltString::generate(&mut OsRng);
            Self::argon(params)
                .hash_password(pw.as_bytes(), &salt)
                .expect("Argon2 hashing does not fail for valid parameters")
                .to_string()
        })
        .await
    }

    /// False for anything that is not a well-formed Argon2id hash (a bcrypt hash, plain text, garbage) - never an error.
    pub async fn verify(&self, password: &str, encoded: &str) -> Result<bool, Busy> {
        let (pw, enc, params) = (
            normalize(password),
            encoded.to_string(),
            self.params.clone(),
        );
        self.run(move || match PasswordHash::new(&enc) {
            Ok(parsed) if parsed.algorithm.as_str() == "argon2id" => Self::argon(params)
                .verify_password(pw.as_bytes(), &parsed)
                .is_ok(),
            _ => false,
        })
        .await
    }

    /// Burns the same time as a real verification. Call it on "no such account" paths so response time does not reveal existence.
    pub async fn verify_dummy(&self, password: &str) -> Result<(), Busy> {
        let dummy = match self.dummy.get() {
            Some(d) => d.clone(),
            None => {
                let d = self.hash("dummy-password-for-timing-equalisation").await?;
                self.dummy.get_or_init(|| async { d }).await.clone()
            }
        };
        self.verify(password, &dummy).await.map(|_| ())
    }

    /// True when the stored hash uses weaker parameters than the current policy (re-hash after a successful sign-in).
    pub fn needs_rehash(&self, encoded: &str) -> bool {
        match PasswordHash::new(encoded)
            .ok()
            .filter(|h| h.algorithm.as_str() == "argon2id")
            .and_then(|h| Params::try_from(&h).ok())
        {
            Some(p) => {
                p.m_cost() != self.params.m_cost()
                    || p.t_cost() != self.params.t_cost()
                    || p.p_cost() != self.params.p_cost()
            }
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn settings(m: u32, t: u32, max: usize, wait_ms: u64) -> Argon2Settings {
        Argon2Settings {
            memory_kib: m,
            iterations: t,
            parallelism: 1,
            max_concurrent: max,
            acquire_timeout: Duration::from_millis(wait_ms),
            policy_version: 1,
        }
    }

    #[tokio::test]
    async fn production_defaults_are_argon2id_above_the_owasp_minimum() {
        let h = PasswordHasher::new(&settings(65536, 3, 0, 3000));
        let enc = h.hash("correct horse battery staple").await.unwrap();
        assert!(enc.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"), "{enc}");
        assert!(
            h.verify("correct horse battery staple", &enc)
                .await
                .unwrap()
        );
        assert!(!h.verify("correct horse battery stapl", &enc).await.unwrap());
        assert_ne!(
            h.hash("correct horse battery staple").await.unwrap(),
            enc,
            "random salt"
        );
    }

    #[tokio::test]
    async fn visually_identical_passwords_verify_because_input_is_normalised() {
        let h = PasswordHasher::new(&settings(2048, 1, 0, 3000));
        let enc = h.hash("caf\u{e9} passphrase long").await.unwrap();
        assert!(h.verify("cafe\u{301} passphrase long", &enc).await.unwrap());
    }

    #[tokio::test]
    async fn garbage_and_foreign_hashes_never_verify() {
        let h = PasswordHasher::new(&settings(2048, 1, 0, 3000));
        for bad in [
            "",
            "plaintext",
            "$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ0123",
            "$argon2i$v=19$m=16,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
        ] {
            assert!(!h.verify("x", bad).await.unwrap(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn weaker_stored_parameters_are_detected_for_transparent_rehash() {
        let weak = PasswordHasher::new(&settings(2048, 1, 0, 3000));
        let strong = PasswordHasher::new(&settings(4096, 2, 0, 3000));
        let old = weak.hash("correct horse battery staple").await.unwrap();
        assert!(!weak.needs_rehash(&old));
        assert!(strong.needs_rehash(&old));
        assert!(strong.needs_rehash("$2a$10$whatever"));
        assert!(strong.needs_rehash(""));
    }

    #[tokio::test]
    async fn dummy_verification_takes_roughly_as_long_as_a_real_one() {
        let h = PasswordHasher::new(&settings(32768, 2, 0, 5000));
        let real = h.hash("a real password for the test").await.unwrap();
        h.verify_dummy("warm up").await.unwrap();
        let t0 = std::time::Instant::now();
        h.verify("a real password for the test", &real)
            .await
            .unwrap();
        let real_t = t0.elapsed().as_secs_f64();
        let t1 = std::time::Instant::now();
        h.verify_dummy("some other password").await.unwrap();
        let ratio = t1.elapsed().as_secs_f64() / real_t;
        assert!((0.3..3.0).contains(&ratio), "dummy/real = {ratio}");
    }

    #[tokio::test]
    async fn capacity_is_bounded_so_a_flood_cannot_exhaust_memory() {
        let h = Arc::new(PasswordHasher::new(&settings(131072, 4, 1, 30)));
        let first = {
            let h = h.clone();
            tokio::spawn(async move { h.hash("first caller holds the only permit").await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(h.hash("second caller must be turned away").await, Err(Busy));
        assert!(first.await.unwrap().unwrap().starts_with("$argon2id$"));
        assert!(
            h.hash("capacity is released afterwards")
                .await
                .unwrap()
                .starts_with("$argon2id$")
        );
    }
}
