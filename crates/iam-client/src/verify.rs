//! Checking one access token against one key. No network here.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;

use crate::VerifiedToken;
use crate::error::VerifyError;

/// A token longer than this is refused unread. Real ones are under 1 KiB.
pub(crate) const MAX_TOKEN_BYTES: usize = 8 * 1024;
/// A `sub` longer than this is not an IAM user id.
const MAX_SUBJECT_BYTES: usize = 255;

fn invalid(why: &str) -> VerifyError {
    VerifyError::Invalid(why.to_string())
}

#[derive(Deserialize)]
struct Header {
    alg: Option<String>,
    typ: Option<String>,
    kid: Option<String>,
    crit: Option<serde_json::Value>,
}

/// What the header says, after the checks that need no key. This is the gate: a token whose header does not pass never
/// gets as far as a key.
pub(crate) struct CheckedHeader {
    pub kid: String,
}

/// Reads the header and refuses everything but `alg` = `ES256`, `typ` = `at+jwt` and a `kid`.
///
/// The algorithm is **pinned**: it is compared with the one allowed value, and nothing in the header is ever used to
/// choose how to verify. That is what makes the classic attacks fail: `none` (no signature), `HS256` signed with the
/// public key as the secret, and `RS256`.
pub(crate) fn check_header(token: &str) -> Result<CheckedHeader, VerifyError> {
    if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
        return Err(invalid("the token is malformed"));
    }
    let mut parts = token.split('.');
    let (Some(header), Some(_payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid("the token is malformed"));
    };
    let header: Header = URL_SAFE_NO_PAD
        .decode(header)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or_else(|| invalid("the token is malformed"))?;
    if header.alg.as_deref() != Some("ES256") {
        return Err(invalid(UNSUPPORTED_ALGORITHM));
    }
    if !header
        .typ
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("at+jwt"))
    {
        return Err(invalid("the token is not an access token"));
    }
    // RFC 7515: a header extension we do not understand and that is marked critical must make us refuse.
    if header.crit.is_some() {
        return Err(invalid(
            "the token uses a header extension that is not supported",
        ));
    }
    if signature.is_empty() {
        return Err(invalid("the token is not signed"));
    }
    match header.kid {
        Some(kid) if !kid.is_empty() && kid.len() <= 200 => Ok(CheckedHeader { kid }),
        _ => Err(invalid("the token names no signing key")),
    }
}

const UNSUPPORTED_ALGORITHM: &str =
    "the token uses an unsupported signing algorithm (only ES256 is accepted)";

/// The claims we read. Everything is optional here so that a missing one is our message, not a parser's.
#[derive(Deserialize)]
struct Claims {
    sub: Option<String>,
    aud: Option<Audience>,
    exp: Option<i64>,
    iat: Option<i64>,
    jti: Option<String>,
    scope: Option<String>,
    client_id: Option<String>,
    sid: Option<String>,
    tenant_id: Option<serde_json::Value>,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

pub(crate) struct Verifier {
    validation: Validation,
}

impl Verifier {
    pub fn new(issuer: &str, audience: &str, leeway_seconds: u64) -> Verifier {
        // The one algorithm is the only one the library will accept as well: a second line of defence behind check_header.
        let mut validation = Validation::new(Algorithm::ES256);
        validation.leeway = leeway_seconds;
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.validate_aud = true;
        validation.set_issuer(&[issuer]);
        validation.set_audience(&[audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        Verifier { validation }
    }

    /// Checks the signature with `key`, then `iss`, `aud`, `exp`, `nbf`, and that the claims the application relies on
    /// are there.
    pub fn verify(&self, token: &str, key: &DecodingKey) -> Result<VerifiedToken, VerifyError> {
        let data =
            jsonwebtoken::decode::<Claims>(token, key, &self.validation).map_err(map_error)?;
        let claims = data.claims;

        let missing =
            |claim: &str| VerifyError::Invalid(format!("the token has no '{claim}' claim"));
        let subject = claims
            .sub
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| missing("sub"))?;
        if subject.len() > MAX_SUBJECT_BYTES || subject.chars().any(char::is_control) {
            return Err(invalid("the token's subject is not valid"));
        }
        let jti = claims
            .jti
            .filter(|s| !s.is_empty())
            .ok_or_else(|| missing("jti"))?;
        let client_id = claims
            .client_id
            .filter(|s| !s.is_empty())
            .ok_or_else(|| missing("client_id"))?;
        let issued_at = claims.iat.ok_or_else(|| missing("iat"))?;
        let expires_at = claims.exp.ok_or_else(|| missing("exp"))?;
        let audience = match claims.aud {
            Some(Audience::One(one)) => vec![one],
            Some(Audience::Many(many)) => many,
            None => return Err(missing("aud")),
        };
        Ok(VerifiedToken {
            subject,
            name: claims
                .name
                .map(|n| n.trim().to_string())
                .filter(|n| !n.is_empty()),
            scopes: claims
                .scope
                .unwrap_or_default()
                .split_whitespace()
                .map(str::to_string)
                .collect(),
            client_id,
            session_id: claims.sid.filter(|s| !s.is_empty()),
            tenant_id: match claims.tenant_id {
                Some(serde_json::Value::String(s)) if !s.is_empty() => Some(s),
                Some(serde_json::Value::Number(n)) => Some(n.to_string()),
                _ => None,
            },
            audience,
            jti,
            issued_at,
            expires_at,
        })
    }
}

/// The messages are fixed text: nothing from the token is repeated back.
fn map_error(error: jsonwebtoken::errors::Error) -> VerifyError {
    match error.kind() {
        ErrorKind::ExpiredSignature => VerifyError::Expired,
        ErrorKind::InvalidSignature | ErrorKind::InvalidEcdsaKey | ErrorKind::Crypto(_) => {
            invalid("the token's signature is not valid")
        }
        ErrorKind::InvalidIssuer => {
            invalid("the token was not issued by the sign-in service this application trusts")
        }
        ErrorKind::InvalidAudience => invalid("the token is for another application"),
        ErrorKind::ImmatureSignature => {
            invalid("the token is not valid yet (its start time is in the future)")
        }
        // The names come from the list this module asked for, never from the token.
        ErrorKind::MissingRequiredClaim(claim) => {
            VerifyError::Invalid(format!("the token has no '{claim}' claim"))
        }
        ErrorKind::InvalidAlgorithm
        | ErrorKind::InvalidAlgorithmName
        | ErrorKind::MissingAlgorithm => invalid(UNSUPPORTED_ALGORITHM),
        _ => invalid("the token is malformed"),
    }
}
