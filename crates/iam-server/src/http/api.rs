//! The API an application's adapter calls (docs/CONTRACT.md): is this token still good, and what may this person do here.
//!
//! The caller is a confidential client (HTTP Basic) that holds `iam.token.introspect` / `iam.authz.read`. **The IAM derives the
//! application from WHO IS CALLING**: a client may only ask about tokens and people of its own application. Asking about another
//! application is a 403, not an empty answer, so a leaked Finance credential cannot be used to read Manufacturing's permissions.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::Deserialize;
use serde_json::{Value, json};

use super::AppState;
use super::protocol::oauth_error;
use super::util::{basic_credentials, json as json_response};
use crate::oauth::authz::Check;
use crate::oauth::registry::Client;

fn forbidden(message: &str) -> Response {
    json_response(
        StatusCode::FORBIDDEN,
        json!({"error": "forbidden", "error_description": message}),
    )
}

async fn caller(state: &AppState, headers: &HeaderMap, scope: &str) -> Result<Client, Response> {
    let client = state
        .oauth
        .authenticate_confidential(&basic_credentials(headers))
        .await
        .map_err(oauth_error)?;
    if client.scope(scope).is_none() {
        return Err(json_response(
            StatusCode::FORBIDDEN,
            json!({"error": "insufficient_scope", "error_description": format!("this client does not hold {scope}")}),
        ));
    }
    Ok(client)
}

fn tenant_of(v: &Option<Value>) -> u64 {
    match v {
        Some(Value::String(s)) => s.parse().unwrap_or(1),
        Some(Value::Number(n)) => n.as_u64().unwrap_or(1),
        _ => 1,
    }
}

#[derive(Deserialize)]
pub struct IntrospectBody {
    token: String,
    expected_audience: Option<String>,
    #[serde(default)]
    include_context: bool,
}

/// RFC 7662 answer for a token made for the caller's application; with `include_context` the person's roles and permissions in the
/// same response (validation + identity + permissions in ONE call). Anything else is exactly `{"active":false}`.
pub async fn introspect(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<IntrospectBody>,
) -> Response {
    let client = match caller(&state, &headers, "iam.token.introspect").await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if body
        .expected_audience
        .as_deref()
        .is_some_and(|a| a != client.audience)
    {
        return forbidden("you may only ask about tokens made for your own application");
    }
    let result = state
        .oauth
        .introspect(&body.token, Some(&client.audience))
        .await;
    let mut out = serde_json::to_value(&result).unwrap_or_else(|_| json!({"active": false}));
    if result.active && body.include_context {
        let claims = result.claims.as_ref();
        let sub = claims.and_then(|c| c["sub"].as_str()).unwrap_or_default();
        if claims.is_some_and(|c| c.get("sid").is_some()) {
            let tenant = claims
                .and_then(|c| c["tenant_id"].as_str())
                .and_then(|t| t.parse().ok())
                .unwrap_or(1);
            match state
                .oauth
                .authz
                .context(sub, &client.app_key, tenant)
                .await
            {
                Ok(ctx) => out["context"] = serde_json::to_value(ctx).unwrap_or_default(),
                Err(e) => {
                    tracing::error!("authorization context failed: {e}");
                    return json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({"error": "temporarily_unavailable"}),
                    );
                }
            }
        }
    }
    json_response(StatusCode::OK, out)
}

#[derive(Deserialize)]
pub struct ContextBody {
    subject: String,
    application: String,
    tenant_id: Option<Value>,
}

pub async fn context(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ContextBody>,
) -> Response {
    let client = match caller(&state, &headers, "iam.authz.read").await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if body.application != client.app_key {
        return forbidden("you may only ask about your own application");
    }
    match state
        .oauth
        .authz
        .context(&body.subject, &client.app_key, tenant_of(&body.tenant_id))
        .await
    {
        Ok(ctx) => json_response(
            StatusCode::OK,
            serde_json::to_value(ctx).unwrap_or_default(),
        ),
        Err(e) => {
            tracing::error!("authorization context failed: {e}");
            json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "temporarily_unavailable"}),
            )
        }
    }
}

#[derive(Deserialize)]
pub struct CheckItem {
    permission: String,
    resource_type: Option<String>,
    resource_id: Option<String>,
}

#[derive(Deserialize)]
pub struct CheckBody {
    subject: String,
    application: String,
    tenant_id: Option<Value>,
    checks: Vec<CheckItem>,
}

pub async fn check(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CheckBody>,
) -> Response {
    let client = match caller(&state, &headers, "iam.authz.read").await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if body.application != client.app_key {
        return forbidden("you may only ask about your own application");
    }
    if body.checks.is_empty() || body.checks.len() > 100 {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_request", "error_description": "send between 1 and 100 checks"}),
        );
    }
    let checks: Vec<Check> = body
        .checks
        .iter()
        .map(|c| Check {
            permission: c.permission.clone(),
            resource_type: c.resource_type.clone(),
            resource_id: c.resource_id.clone(),
        })
        .collect();
    match state
        .oauth
        .authz
        .check(
            &body.subject,
            &client.app_key,
            tenant_of(&body.tenant_id),
            &checks,
        )
        .await
    {
        Ok(results) => {
            let list: Vec<Value> = body
                .checks
                .iter()
                .zip(results)
                .map(|(c, ok)| json!({"permission": c.permission, "authorized": ok}))
                .collect();
            json_response(StatusCode::OK, json!({"results": list}))
        }
        Err(e) => {
            tracing::error!("authorization check failed: {e}");
            json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "temporarily_unavailable"}),
            )
        }
    }
}
