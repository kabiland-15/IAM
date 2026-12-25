//! The IAM service's public keys: fetching, filtering, and keeping them.
//!
//! The rules (CONTRACT.md):
//!
//! * Only EC P-256 keys for ES256 (`alg` ES256 or absent, `use` `sig` or absent) are ever used, whatever else the set holds.
//! * The set is kept for the response's `Cache-Control: max-age` (else a default).
//! * An unknown `kid` makes us fetch again, but a fetch of any kind (first, expired, unknown `kid`, after a failure) is
//!   made at most once per `min_refetch`. Garbage tokens with random `kid`s therefore cost one request a minute, not one
//!   each.
//! * If a fetch fails and keys are cached, the cached keys keep working (stale-if-error). With nothing cached the answer
//!   is "unavailable", never "allow".

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::DecodingKey;
use reqwest::Url;
use serde::Deserialize;
use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::http::read_limited;

/// The most a key set response may weigh.
pub(crate) const MAX_JWKS_BYTES: usize = 64 * 1024;
/// A `max-age` longer than this is treated as this.
const MAX_TTL: Duration = Duration::from_secs(24 * 3600);

pub(crate) type Keys = HashMap<String, Arc<DecodingKey>>;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyError {
    /// The key set is known and has no key with this id.
    Unknown,
    /// Nothing is known about the key and the key set cannot be had right now.
    Unavailable(String),
}

struct State {
    keys: Keys,
    /// Until when the keys count as fresh. `None` before the first successful fetch.
    fresh_until: Option<Instant>,
    /// When a fetch was last started (successful or not).
    last_attempt: Option<Instant>,
    /// Why the last fetch failed. Cleared by a successful one.
    last_error: Option<String>,
}

pub(crate) struct JwksCache {
    http: reqwest::Client,
    url: Url,
    min_refetch: Duration,
    default_ttl: Duration,
    state: Mutex<State>,
}

impl JwksCache {
    pub fn new(
        http: reqwest::Client,
        url: Url,
        min_refetch: Duration,
        default_ttl: Duration,
    ) -> Self {
        JwksCache {
            http,
            url,
            min_refetch,
            default_ttl,
            state: Mutex::new(State {
                keys: HashMap::new(),
                fresh_until: None,
                last_attempt: None,
                last_error: None,
            }),
        }
    }

    /// The key to check a token signed with `kid`. May fetch the key set. Only one fetch runs at a time: requests that
    /// arrive meanwhile wait for it and then use its result, so a burst of tokens is one call to the IAM service.
    pub async fn key_for(&self, kid: &str) -> Result<Arc<DecodingKey>, KeyError> {
        let mut state = self.state.lock().await;
        let now = Instant::now();
        let fresh = state.fresh_until.is_some_and(|until| now < until);
        if fresh && let Some(key) = state.keys.get(kid) {
            return Ok(key.clone());
        }

        let may_fetch = state
            .last_attempt
            .is_none_or(|at| now.saturating_duration_since(at) >= self.min_refetch);
        if may_fetch {
            state.last_attempt = Some(now);
            match self.fetch().await {
                Ok((keys, ttl)) => {
                    tracing::debug!(
                        keys = keys.len(),
                        ttl_seconds = ttl.as_secs(),
                        "IAM key set fetched"
                    );
                    state.keys = keys;
                    state.fresh_until = Some(now + ttl);
                    state.last_error = None;
                }
                Err(why) => {
                    tracing::warn!("Could not fetch the IAM key set from {}: {why}", self.url);
                    state.last_error = Some(why);
                }
            }
        }

        // Here a key is either fresh, or stale and kept on purpose (the fetch failed, or is not allowed yet).
        if let Some(key) = state.keys.get(kid) {
            return Ok(key.clone());
        }
        match (&state.last_error, state.keys.is_empty()) {
            (Some(why), _) => Err(KeyError::Unavailable(format!(
                "the signing key is not known and the key set could not be fetched: {why}"
            ))),
            (None, true) => Err(KeyError::Unavailable(
                "no signing keys are known yet".into(),
            )),
            (None, false) => Err(KeyError::Unknown),
        }
    }

    /// Fetches the set. A reply that is not usable (no usable key, too big, an error status) is an error and leaves the
    /// cached keys alone.
    async fn fetch(&self) -> Result<(Keys, Duration), String> {
        // A plain GET: no credentials, no cookies, no redirects.
        let response = self
            .http
            .get(self.url.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| format!("no answer ({})", e.without_url()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("the answer was HTTP {}", status.as_u16()));
        }
        let ttl = response
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .and_then(max_age)
            .unwrap_or(self.default_ttl)
            .min(MAX_TTL);
        let body = read_limited(response, MAX_JWKS_BYTES).await?;
        let keys = parse_key_set(&body)?;
        Ok((keys, ttl))
    }
}

/// `max-age` from a `Cache-Control` value.
fn max_age(header: &str) -> Option<Duration> {
    header.split(',').find_map(|directive| {
        let (name, value) = directive.split_once('=')?;
        if !name.trim().eq_ignore_ascii_case("max-age") {
            return None;
        }
        let seconds = value.trim().trim_matches('"').parse::<u64>().ok()?;
        Some(Duration::from_secs(seconds))
    })
}

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct Jwk {
    kty: Option<String>,
    crv: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    kid: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

/// The usable keys of a JWKS document. Anything that is not an EC P-256 signing key for ES256 is skipped, so a set with
/// an RSA key next to the good one still works, and an `HS256` "key" can never be used.
pub(crate) fn parse_key_set(body: &[u8]) -> Result<Keys, String> {
    let set: KeySet =
        serde_json::from_slice(body).map_err(|_| "the key set is not valid JSON".to_string())?;
    let mut keys = Keys::new();
    let mut points: HashMap<String, Vec<u8>> = HashMap::new();
    let mut ambiguous = Vec::new();
    for value in set.keys {
        let Ok(jwk) = serde_json::from_value::<Jwk>(value) else {
            continue;
        };
        let usable = jwk.kty.as_deref() == Some("EC")
            && jwk.crv.as_deref() == Some("P-256")
            && jwk.alg.as_deref().is_none_or(|a| a == "ES256")
            && jwk.usage.as_deref().is_none_or(|u| u == "sig");
        let (true, Some(kid), Some(x), Some(y)) = (usable, jwk.kid, jwk.x, jwk.y) else {
            continue;
        };
        if kid.is_empty() {
            continue;
        }
        // Each coordinate of P-256 is exactly 32 bytes.
        let coordinate = |text: &str| URL_SAFE_NO_PAD.decode(text).ok().filter(|b| b.len() == 32);
        let (Some(xb), Some(yb)) = (coordinate(&x), coordinate(&y)) else {
            continue;
        };
        let point: Vec<u8> = [&[0x04][..], &xb, &yb].concat();
        match points.get(&kid) {
            // The same key twice is harmless. Two different keys under one id is a mistake we cannot resolve: use neither.
            Some(existing) if *existing == point => continue,
            Some(_) => {
                ambiguous.push(kid);
                continue;
            }
            None => {}
        }
        match DecodingKey::from_ec_components(&x, &y) {
            Ok(key) => {
                points.insert(kid.clone(), point);
                keys.insert(kid, Arc::new(key));
            }
            Err(_) => continue,
        }
    }
    for kid in ambiguous {
        keys.remove(&kid);
    }
    if keys.is_empty() {
        return Err("the key set has no usable ES256 key".to_string());
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jwk(kid: &str, extra: &str) -> String {
        // x and y are 32 bytes each ("A" * 43 decodes to 32 bytes)
        let a = "A".repeat(43);
        format!(r#"{{"kty":"EC","crv":"P-256","kid":"{kid}","x":"{a}","y":"{a}"{extra}}}"#)
    }

    fn set(entries: &[String]) -> Vec<u8> {
        format!(r#"{{"keys":[{}]}}"#, entries.join(",")).into_bytes()
    }

    #[test]
    fn max_age_is_read_from_cache_control() {
        assert_eq!(
            max_age("public, max-age=300"),
            Some(Duration::from_secs(300))
        );
        assert_eq!(max_age("max-age=0"), Some(Duration::ZERO));
        assert_eq!(
            max_age("MAX-AGE=\"60\", public"),
            Some(Duration::from_secs(60))
        );
        assert_eq!(max_age("no-store"), None);
        assert_eq!(max_age("max-age=soon"), None);
        assert_eq!(max_age("s-maxage=60"), None);
    }

    #[test]
    fn only_es256_p256_signing_keys_are_used() {
        let a = "A".repeat(43);
        let body = set(&[
            jwk("good", r#","alg":"ES256","use":"sig""#),
            jwk("no-alg", ""),
            jwk("wrong-alg", r#","alg":"ES384""#),
            jwk("hs", r#","alg":"HS256""#),
            jwk("encryption", r#","use":"enc""#),
            format!(r#"{{"kty":"RSA","kid":"rsa","n":"{a}","e":"AQAB","alg":"RS256"}}"#),
            format!(r#"{{"kty":"EC","crv":"P-384","kid":"p384","x":"{a}","y":"{a}"}}"#),
            format!(r#"{{"kty":"oct","kid":"secret","k":"{a}"}}"#),
            format!(r#"{{"kty":"EC","crv":"P-256","x":"{a}","y":"{a}"}}"#),
            format!(r#"{{"kty":"EC","crv":"P-256","kid":"short","x":"AAAA","y":"{a}"}}"#),
            "42".to_string(),
        ]);
        let keys = parse_key_set(&body).unwrap();
        let mut kids: Vec<_> = keys.keys().cloned().collect();
        kids.sort();
        assert_eq!(kids, ["good", "no-alg"]);
    }

    #[test]
    fn two_different_keys_under_one_id_are_both_refused() {
        let a = "A".repeat(43);
        let b = "Q".repeat(43);
        let body = set(&[
            jwk("dup", ""),
            format!(r#"{{"kty":"EC","crv":"P-256","kid":"dup","x":"{b}","y":"{a}"}}"#),
            jwk("fine", ""),
            jwk("fine", ""),
        ]);
        let keys = parse_key_set(&body).unwrap();
        assert_eq!(keys.keys().collect::<Vec<_>>(), ["fine"]);
    }

    #[test]
    fn a_set_with_nothing_usable_is_an_error() {
        assert!(parse_key_set(br#"{"keys":[]}"#).is_err());
        assert!(parse_key_set(b"not json").is_err());
        assert!(parse_key_set(&set(&[jwk("hs", r#","alg":"HS256""#)])).is_err());
    }
}
