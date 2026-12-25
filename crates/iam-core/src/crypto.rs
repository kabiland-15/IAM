//! Envelope encryption for secrets that must be recoverable (signing keys, IdP client secrets, outbox payloads) and the keyed hash
//! used to log identifiers without storing them.
//!
//! The key-encryption key (KEK) lives OUTSIDE the database (an environment variable or a file the service reads at start); the
//! database holds ciphertext and the KEK's id. `aad` binds a ciphertext to its row/context, so a ciphertext copied to another row
//! fails to open. AES-256-GCM from the `aes-gcm` crate; the 96-bit nonce is random per message and stored in front of it.

use std::collections::HashMap;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;

use crate::tokens::hex;

/// Ciphertext plus the id of the KEK that produced it (stored next to it, so KEKs can be rotated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub kek_id: String,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("unknown key-encryption key id: {0}")]
    UnknownKek(String),
    #[error("decryption failed (wrong key, tampered data or wrong context)")]
    Open,
    #[error("a key must be 32 bytes, base64 encoded")]
    BadKey,
}

/// Several KEKs may be loaded (old ones stay available to `open`); `seal` always uses the current one.
pub struct Keyring {
    current: String,
    keys: HashMap<String, Aes256Gcm>,
}

impl Keyring {
    pub fn new(current: &str, keys: Vec<(String, [u8; 32])>) -> Keyring {
        let keys: HashMap<String, Aes256Gcm> = keys
            .into_iter()
            .map(|(id, k)| (id, Aes256Gcm::new(&k.into())))
            .collect();
        assert!(
            keys.contains_key(current),
            "the current KEK must be among the loaded keys"
        );
        Keyring {
            current: current.to_string(),
            keys,
        }
    }

    /// One KEK from its base64 text (32 random bytes). `id` is a label that is stored next to every ciphertext.
    pub fn from_base64(id: &str, b64: &str) -> Result<Keyring, CryptoError> {
        let bytes = STANDARD
            .decode(b64.trim())
            .map_err(|_| CryptoError::BadKey)?;
        let key: [u8; 32] = bytes.try_into().map_err(|_| CryptoError::BadKey)?;
        Ok(Keyring::new(id, vec![(id.to_string(), key)]))
    }

    /// A fresh random KEK, for tests and first-run development only.
    pub fn generated(id: &str) -> Keyring {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        Keyring::new(id, vec![(id.to_string(), key)])
    }

    pub fn current_id(&self) -> &str {
        &self.current
    }

    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Sealed {
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let aead = &self.keys[&self.current];
        let mut out = nonce.to_vec();
        out.extend(
            aead.encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("AES-GCM encryption does not fail"),
        );
        Sealed {
            kek_id: self.current.clone(),
            ciphertext: out,
        }
    }

    pub fn open(
        &self,
        kek_id: &str,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let aead = self
            .keys
            .get(kek_id)
            .ok_or_else(|| CryptoError::UnknownKek(kek_id.to_string()))?;
        if ciphertext.len() < 12 + 16 {
            return Err(CryptoError::Open);
        }
        let (nonce, body) = ciphertext.split_at(12);
        aead.decrypt(Nonce::from_slice(nonce), Payload { msg: body, aad })
            .map_err(|_| CryptoError::Open)
    }
}

/// Keyed HMAC-SHA-256 of an identifier (e.g. the e-mail typed at a failed sign-in). It lets us correlate attacks against unknown
/// accounts without writing attacker-supplied personal data into the log, and because it is keyed the values cannot be reversed
/// by dictionary from a leaked table.
#[derive(Clone)]
pub struct IdentifierHasher {
    key: Vec<u8>,
}

impl IdentifierHasher {
    pub fn new(key: &[u8]) -> Result<IdentifierHasher, CryptoError> {
        if key.len() < 32 {
            return Err(CryptoError::BadKey);
        }
        Ok(IdentifierHasher { key: key.to_vec() })
    }

    pub fn hash(&self, normalized_identifier: &str) -> String {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&self.key).expect("HMAC accepts any key length");
        mac.update(normalized_identifier.as_bytes());
        hex(&mac.finalize().into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AAD: &[u8] = b"iam_outbox_messages:42";

    #[test]
    fn round_trips() {
        let k = Keyring::generated("kek-1");
        let sealed = k.seal(b"JBSWY3DPEHPK3PXP", AAD);
        assert_eq!(sealed.kek_id, "kek-1");
        assert_ne!(sealed.ciphertext, b"JBSWY3DPEHPK3PXP");
        assert_eq!(
            k.open(&sealed.kek_id, &sealed.ciphertext, AAD).unwrap(),
            b"JBSWY3DPEHPK3PXP"
        );
    }

    #[test]
    fn ciphertext_is_randomised_and_hides_the_plaintext() {
        let k = Keyring::generated("kek-1");
        let a = k.seal(b"super-secret-seed", AAD).ciphertext;
        let b = k.seal(b"super-secret-seed", AAD).ciphertext;
        assert_ne!(a, b);
        assert!(!String::from_utf8_lossy(&a).contains("super-secret-seed"));
    }

    #[test]
    fn wrong_context_tampering_and_foreign_key_are_rejected() {
        let k = Keyring::generated("kek-1");
        let sealed = k.seal(b"x", AAD);
        assert_eq!(
            k.open("kek-1", &sealed.ciphertext, b"iam_outbox_messages:43"),
            Err(CryptoError::Open),
            "moved to another row"
        );
        let mut tampered = sealed.ciphertext.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(k.open("kek-1", &tampered, AAD), Err(CryptoError::Open));
        assert_eq!(
            k.open("kek-1", &sealed.ciphertext[..10], AAD),
            Err(CryptoError::Open)
        );
        assert_eq!(
            Keyring::generated("kek-1").open("kek-1", &sealed.ciphertext, AAD),
            Err(CryptoError::Open)
        );
        assert_eq!(
            k.open("nope", &sealed.ciphertext, AAD),
            Err(CryptoError::UnknownKek("nope".into()))
        );
    }

    #[test]
    fn old_keks_still_open_after_rotation_but_new_data_uses_the_current_one() {
        let (mut k1, mut k2) = ([0u8; 32], [0u8; 32]);
        OsRng.fill_bytes(&mut k1);
        OsRng.fill_bytes(&mut k2);
        let before = Keyring::new("kek-1", vec![("kek-1".into(), k1)]);
        let old = before.seal(b"old", AAD);
        let after = Keyring::new("kek-2", vec![("kek-1".into(), k1), ("kek-2".into(), k2)]);
        assert_eq!(
            after.open(&old.kek_id, &old.ciphertext, AAD).unwrap(),
            b"old"
        );
        assert_eq!(after.seal(b"new", AAD).kek_id, "kek-2");
    }

    #[test]
    fn keys_must_be_32_bytes_of_base64() {
        assert!(Keyring::from_base64("k", &STANDARD.encode([7u8; 32])).is_ok());
        assert!(matches!(
            Keyring::from_base64("k", &STANDARD.encode([7u8; 16])),
            Err(CryptoError::BadKey)
        ));
        assert!(matches!(
            Keyring::from_base64("k", "not base64!!"),
            Err(CryptoError::BadKey)
        ));
    }

    #[test]
    fn identifier_hash_is_keyed_deterministic_and_rejects_short_keys() {
        let h1 = IdentifierHasher::new(b"0123456789abcdef0123456789abcdef").unwrap();
        let h2 = IdentifierHasher::new(b"fedcba9876543210fedcba9876543210").unwrap();
        assert_eq!(h1.hash("ada@example.com").len(), 64);
        assert_eq!(h1.hash("ada@example.com"), h1.hash("ada@example.com"));
        assert_ne!(h1.hash("ada@example.com"), h2.hash("ada@example.com"));
        assert_ne!(h1.hash("ada@example.com"), h1.hash("bob@example.com"));
        assert!(IdentifierHasher::new(&[0u8; 16]).is_err());
    }
}
