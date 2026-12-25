//! One-time tokens (e-mail verification, password reset, authorization codes, refresh tokens) and the public user id.
//!
//! The raw value is 256 random bits and exists only where it is handed to its owner (a mail, a redirect, a response). The database
//! keeps [`sha256_hex`] of it. An unsalted fast digest is right here precisely because the input is 256-bit random, not a
//! human-chosen secret: it cannot be guessed, and lookup needs a deterministic value.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// 43 URL-safe characters (256 bits).
pub fn generate() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Lower-case hex SHA-256, 64 characters.
pub fn sha256_hex(value: &str) -> String {
    hex(&Sha256::digest(value.as_bytes()))
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}

/// A syntactically possible raw token: exactly what [`generate`] makes. Checked before touching the database.
pub fn looks_like_token(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Compares two secrets without leaking, through timing, how much of them matched.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// The public, immutable user id (OIDC `sub`): a random version-4 UUID. It carries no information (not the e-mail, not the
/// database id, not a creation time) and is not guessable. A subject is never reused.
pub fn new_subject() -> String {
    uuid::Uuid::new_v4().to_string()
}

pub fn is_well_formed_subject(subject: &str) -> bool {
    subject.len() == 36
        && uuid::Uuid::parse_str(subject)
            .map(|u| u.to_string() == subject)
            .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn tokens_are_256_bit_url_safe_and_unique() {
        let mut seen = HashSet::new();
        for _ in 0..2000 {
            let t = generate();
            assert_eq!(t.len(), 43);
            assert!(looks_like_token(&t));
            assert!(seen.insert(t), "collision");
        }
    }

    #[test]
    fn digest_is_deterministic_lower_hex_sha256() {
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn subjects_are_random_uuids_and_the_check_is_strict() {
        let s = new_subject();
        assert!(is_well_formed_subject(&s));
        assert_ne!(s, new_subject());
        assert!(!is_well_formed_subject("not-a-uuid"));
        assert!(!is_well_formed_subject(&s.to_uppercase()));
        assert!(!is_well_formed_subject(""));
    }

    #[test]
    fn token_shape_check_rejects_garbage() {
        for bad in [
            "",
            "short",
            &"x".repeat(44),
            &format!("{}!", "x".repeat(42)),
            "../../etc/passwd/................................",
        ] {
            assert!(!looks_like_token(bad), "{bad:?}");
        }
    }

    #[test]
    fn constant_time_equality_is_equality() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "abcd"));
    }
}
