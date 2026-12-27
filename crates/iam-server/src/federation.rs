//! Talking to an external OpenID Connect provider: the authorization-code flow with PKCE, `state` and `nonce`, and the checks on the
//! identity token. What the answer means for accounts is decided in `accounts::federated`.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use iam_core::tokens;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::accounts::ExternalProfile;
use crate::config::OidcProvider;
use crate::oauth::server::urlencode;

/// What must be remembered in the browser between leaving for the provider and coming back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    pub return_to: Option<String>,
}

impl Pending {
    fn write(&self) -> String {
        format!(
            "{}.{}.{}.{}",
            self.state,
            self.nonce,
            self.verifier,
            URL_SAFE_NO_PAD.encode(self.return_to.as_deref().unwrap_or(""))
        )
    }

    pub fn read(cookie: &str) -> Option<Pending> {
        let mut parts = cookie.split('.');
        let (state, nonce, verifier, back) =
            (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some()
            || ![state, nonce, verifier]
                .iter()
                .all(|t| tokens::looks_like_token(t))
        {
            return None;
        }
        let back = String::from_utf8(URL_SAFE_NO_PAD.decode(back).ok()?).ok()?;
        Some(Pending {
            state: state.into(),
            nonce: nonce.into(),
            verifier: verifier.into(),
            return_to: (!back.is_empty()).then_some(back),
        })
    }
}

pub struct Start {
    pub redirect_to: String,
    pub cookie: String,
}

fn redirect_uri(provider: &OidcProvider, issuer: &str) -> String {
    format!("{issuer}/login/{}/callback", provider.key)
}

pub fn start(provider: &OidcProvider, issuer: &str, return_to: Option<&str>) -> Start {
    let pending = Pending {
        state: tokens::generate(),
        nonce: tokens::generate(),
        verifier: tokens::generate(),
        return_to: return_to.map(String::from),
    };
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(pending.verifier.as_bytes()));
    let redirect_to = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope=openid%20email%20profile&state={}&nonce={}&code_challenge={challenge}&code_challenge_method=S256&prompt=select_account",
        provider.authorization_url,
        urlencode(&provider.client_id),
        urlencode(&redirect_uri(provider, issuer)),
        pending.state,
        pending.nonce,
    );
    Start {
        redirect_to,
        cookie: pending.write(),
    }
}

/// Exchanges the code and returns what the provider vouches for. The error text is for the log, never for the person.
pub async fn finish(
    provider: &OidcProvider,
    issuer: &str,
    code: &str,
    pending: &Pending,
) -> Result<ExternalProfile, String> {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    let redirect = redirect_uri(provider, issuer);
    let answer = http
        .post(&provider.token_url)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect.as_str()),
            ("client_id", provider.client_id.as_str()),
            ("client_secret", provider.client_secret.as_str()),
            ("code_verifier", pending.verifier.as_str()),
        ])
        .send()
        .await
        .map_err(|e| format!("token request: {e}"))?;
    if !answer.status().is_success() {
        return Err(format!("token endpoint answered {}", answer.status()));
    }
    let body: Value = answer
        .json()
        .await
        .map_err(|e| format!("token answer: {e}"))?;
    let id_token = body["id_token"].as_str().ok_or("no id_token")?;
    let keys: JwkSet = http
        .get(&provider.jwks_url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("key set: {e}"))?
        .json()
        .await
        .map_err(|e| format!("key set: {e}"))?;
    let kid = decode_header(id_token)
        .map_err(|e| format!("id_token: {e}"))?
        .kid
        .ok_or("id_token without a key id")?;
    let key = keys
        .find(&kid)
        .ok_or("id_token signed with an unknown key")?;
    let key = DecodingKey::from_jwk(key).map_err(|e| format!("key: {e}"))?;
    let mut rules = Validation::new(Algorithm::RS256);
    rules.set_audience(&[&provider.client_id]);
    rules.set_issuer(&provider.issuers);
    rules.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    let claims = decode::<Value>(id_token, &key, &rules)
        .map_err(|e| format!("id_token: {e}"))?
        .claims;
    if claims["nonce"].as_str() != Some(pending.nonce.as_str()) {
        return Err("id_token for another sign-in (nonce)".into());
    }
    let text = |name: &str| claims[name].as_str().map(String::from);
    Ok(ExternalProfile {
        subject: text("sub").ok_or("no subject")?,
        email: text("email").ok_or("no e-mail address")?,
        email_verified: claims["email_verified"] == Value::Bool(true)
            || claims["email_verified"] == Value::String("true".into()),
        given_name: text("given_name"),
        family_name: text("family_name"),
    })
}
