//! The application registry: applications, OAuth clients, scopes, client secrets. Every consuming application is registered here
//! independently; IAM knows an application only as a name, an audience, scopes and clients (it knows nothing of its internals).

use iam_core::tokens;
use sqlx::{FromRow, MySqlPool};

use crate::platform::Platform;

#[derive(Debug, Clone)]
pub struct Scope {
    pub name: String,
    /// `None` = a standard OIDC scope (openid, profile, email, ...). Otherwise the scope belongs to one application.
    pub application_id: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct Client {
    pub pk: u64,
    pub client_id: String,
    pub application_id: u64,
    pub app_key: String,
    pub audience: String,
    pub app_active: bool,
    pub app_is_system: bool,
    pub require_user_assignment: bool,
    pub mfa_required: bool,
    pub max_auth_age_seconds: Option<u32>,
    pub public: bool,
    pub active: bool,
    pub first_party: bool,
    pub require_consent: bool,
    pub single_audience: bool,
    pub access_ttl_seconds: u32,
    pub id_token_ttl_seconds: u32,
    pub refresh_ttl_seconds: u32,
    pub refresh_idle_ttl_seconds: Option<u32>,
    pub redirect_uris: Vec<String>,
    pub post_logout_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub scopes: Vec<Scope>,
}

impl Client {
    pub fn allows_grant(&self, grant: &str) -> bool {
        self.grant_types.iter().any(|g| g == grant)
    }
    pub fn scope(&self, name: &str) -> Option<&Scope> {
        self.scopes.iter().find(|s| s.name == name)
    }
    /// Exact string match against the registered list: no wildcards, no prefix match, no normalisation (open-redirect defence).
    pub fn has_redirect_uri(&self, uri: &str) -> bool {
        self.redirect_uris.iter().any(|r| r == uri)
    }
    pub fn has_post_logout_uri(&self, uri: &str) -> bool {
        self.post_logout_uris.iter().any(|r| r == uri)
    }
}

#[derive(FromRow)]
struct ClientRow {
    pk: u64,
    client_id: String,
    application_id: u64,
    app_key: String,
    audience: String,
    app_status: String,
    app_is_system: bool,
    require_user_assignment: bool,
    mfa_required: bool,
    max_auth_age_seconds: Option<u32>,
    client_type: String,
    status: String,
    first_party: bool,
    require_consent: bool,
    single_audience: bool,
    access_ttl: u32,
    id_ttl: u32,
    refresh_ttl: u32,
    refresh_idle_ttl: Option<u32>,
}

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("{0}")]
    Invalid(String),
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
}

fn invalid<T>(m: impl Into<String>) -> Result<T, RegistryError> {
    Err(RegistryError::Invalid(m.into()))
}

#[derive(Debug, Clone)]
pub struct NewClient {
    pub app_key: String,
    pub client_id: String,
    pub name: String,
    /// A browser/mobile app (no secret, PKCE) or a back end (authenticates with a secret).
    pub public: bool,
    pub redirect_uris: Vec<String>,
    pub post_logout_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub access_ttl_seconds: u32,
    pub refresh_ttl_seconds: u32,
    /// Only for a confidential back end that acts as itself (no user): the `client_credentials` grant.
    pub allow_client_credentials: bool,
}

pub struct AppSummary {
    pub key: String,
    pub name: String,
    pub restricted: bool,
    pub clients: Vec<Client>,
}

/// A redirect URI must be absolute, https (or http on loopback), with no fragment, no user-info and no wildcard.
pub fn validate_redirect_uri(uri: &str) -> Result<(), String> {
    let (scheme, rest) = uri
        .split_once("://")
        .ok_or("a redirect URI must be absolute (https://...)")?;
    if uri.len() > 2000
        || uri.contains('#')
        || uri.contains('*')
        || uri.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("a redirect URI cannot contain a fragment, a wildcard, spaces or be longer than 2000 characters".into());
    }
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("a redirect URI needs a host and no user-info".into());
    }
    let host = authority
        .rsplit_once(':')
        .map(|(h, p)| {
            if p.chars().all(|c| c.is_ascii_digit()) {
                h
            } else {
                authority
            }
        })
        .unwrap_or(authority);
    let loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    match scheme {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        "http" => Err("http redirect URIs are only allowed for localhost (use https)".into()),
        _ => Err("a redirect URI must be https (or http on localhost)".into()),
    }
}

/// The only IAM-owned scopes an application's client may hold.
pub const RESOURCE_SERVER_SCOPES: [&str; 2] = ["iam.token.introspect", "iam.authz.read"];

pub struct Registry {
    platform: Platform,
}

impl Registry {
    pub fn new(platform: Platform) -> Registry {
        Registry { platform }
    }

    fn pool(&self) -> &MySqlPool {
        &self.platform.pool
    }

    pub async fn find_client(&self, client_id: &str) -> Result<Option<Client>, sqlx::Error> {
        let row: Option<ClientRow> = sqlx::query_as(
            "SELECT c.id AS pk, c.client_id, c.application_id, a.app_key, a.audience, a.status AS app_status, a.is_system AS app_is_system, a.require_user_assignment, a.mfa_required, a.max_auth_age_seconds, \
             c.client_type, c.status, c.first_party, c.require_consent, c.single_audience, c.access_token_ttl_seconds AS access_ttl, c.id_token_ttl_seconds AS id_ttl, c.refresh_token_ttl_seconds AS refresh_ttl, c.refresh_token_idle_ttl_seconds AS refresh_idle_ttl \
             FROM iam_oauth_clients c JOIN iam_applications a ON a.id = c.application_id WHERE c.client_id = ?")
            .bind(client_id)
            .fetch_optional(self.pool())
            .await?;
        let Some(r) = row else { return Ok(None) };
        let redirect_uris: Vec<(String,)> = sqlx::query_as("SELECT redirect_uri FROM iam_oauth_client_redirect_uris WHERE client_pk = ? ORDER BY id").bind(r.pk).fetch_all(self.pool()).await?;
        let post_logout: Vec<(String,)> = sqlx::query_as("SELECT redirect_uri FROM iam_oauth_client_post_logout_uris WHERE client_pk = ? ORDER BY id").bind(r.pk).fetch_all(self.pool()).await?;
        let grants: Vec<(String,)> = sqlx::query_as(
            "SELECT grant_type FROM iam_oauth_client_grant_types WHERE client_pk = ?",
        )
        .bind(r.pk)
        .fetch_all(self.pool())
        .await?;
        let scopes: Vec<(String, Option<u64>)> = sqlx::query_as("SELECT s.name, s.application_id FROM iam_oauth_client_scopes cs JOIN iam_scopes s ON s.id = cs.scope_id WHERE cs.client_pk = ?").bind(r.pk).fetch_all(self.pool()).await?;
        Ok(Some(Client {
            pk: r.pk,
            client_id: r.client_id,
            application_id: r.application_id,
            app_key: r.app_key,
            audience: r.audience,
            app_active: r.app_status == "ACTIVE",
            app_is_system: r.app_is_system,
            require_user_assignment: r.require_user_assignment,
            mfa_required: r.mfa_required,
            max_auth_age_seconds: r.max_auth_age_seconds,
            public: r.client_type == "PUBLIC",
            active: r.status == "ACTIVE",
            first_party: r.first_party,
            require_consent: r.require_consent,
            single_audience: r.single_audience,
            access_ttl_seconds: r.access_ttl,
            id_token_ttl_seconds: r.id_ttl,
            refresh_ttl_seconds: r.refresh_ttl,
            refresh_idle_ttl_seconds: r.refresh_idle_ttl,
            redirect_uris: redirect_uris.into_iter().map(|t| t.0).collect(),
            post_logout_uris: post_logout.into_iter().map(|t| t.0).collect(),
            grant_types: grants.into_iter().map(|t| t.0).collect(),
            scopes: scopes
                .into_iter()
                .map(|(name, application_id)| Scope {
                    name,
                    application_id,
                })
                .collect(),
        }))
    }

    /// The origins of every active client's redirect URIs: the only origins that may call the token endpoint from a browser (CORS).
    pub async fn allowed_origins(&self) -> Result<Vec<String>, sqlx::Error> {
        let rows: Vec<(String,)> = sqlx::query_as("SELECT r.redirect_uri FROM iam_oauth_client_redirect_uris r JOIN iam_oauth_clients c ON c.id = r.client_pk WHERE c.status = 'ACTIVE'").fetch_all(self.pool()).await?;
        let mut origins: Vec<String> = rows.into_iter().filter_map(|(u,)| origin_of(&u)).collect();
        origins.sort();
        origins.dedup();
        Ok(origins)
    }

    /// Client secrets are 256-bit random values: stored as keyed HMAC-SHA-256 (the HMAC key lives outside the database) and compared in
    /// constant time. A slow hash would add nothing against 256 random bits and would let anyone burn CPU by calling the endpoint.
    pub async fn verify_client_secret(
        &self,
        client_pk: u64,
        secret: &str,
    ) -> Result<bool, sqlx::Error> {
        let now = self.platform.clock.now().naive_utc();
        let digest = self.platform.ident.hash(secret);
        let rows: Vec<(String,)> = sqlx::query_as("SELECT secret_hash FROM iam_oauth_client_secrets WHERE client_pk = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)").bind(client_pk).bind(now).fetch_all(self.pool()).await?;
        let mut ok = false;
        for (stored,) in rows {
            ok |= tokens::constant_time_eq(&stored, &digest);
        }
        Ok(ok)
    }

    // ------------------------------------------------------------------ administration (used by the CLI and the tests)

    pub async fn register_application(
        &self,
        key: &str,
        name: &str,
        audience: &str,
        require_user_assignment: bool,
    ) -> Result<u64, RegistryError> {
        if key.is_empty() || audience.is_empty() || name.trim().is_empty() {
            return invalid("an application needs a key, a name and an audience");
        }
        let r = sqlx::query("INSERT INTO iam_applications (app_key, name, audience, require_user_assignment) VALUES (?,?,?,?)").bind(key).bind(name).bind(audience).bind(require_user_assignment).execute(self.pool()).await;
        match r {
            Ok(done) => Ok(done.last_insert_id()),
            Err(e)
                if e.as_database_error()
                    .is_some_and(|d| d.is_unique_violation()) =>
            {
                invalid(format!(
                    "an application with key or audience '{key}' already exists"
                ))
            }
            Err(e)
                if e.as_database_error()
                    .is_some_and(|d| d.is_check_violation()) =>
            {
                invalid(
                    "the application key must be lower-case letters, digits and dashes, starting with a letter",
                )
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Single sign-on for everybody (`restricted = false`) or only for the people granted access. Returns `false` when nothing
    /// changed. The IAM's own application stays as it is.
    pub async fn set_restricted(
        &self,
        app_key: &str,
        restricted: bool,
    ) -> Result<bool, RegistryError> {
        let row: Option<(bool, bool)> = sqlx::query_as(
            "SELECT is_system, require_user_assignment FROM iam_applications WHERE app_key = ?",
        )
        .bind(app_key)
        .fetch_optional(self.pool())
        .await?;
        match row {
            None => invalid(format!("no application '{app_key}'")),
            Some((true, _)) => invalid("the IAM's own application cannot be changed"),
            Some((false, current)) if current == restricted => Ok(false),
            Some(_) => {
                sqlx::query("UPDATE iam_applications SET require_user_assignment = ?, policy_epoch = policy_epoch + 1 WHERE app_key = ?")
                    .bind(restricted)
                    .bind(app_key)
                    .execute(self.pool())
                    .await?;
                Ok(true)
            }
        }
    }

    /// Every application except the IAM's own, with the clients that sign people in or act for it.
    pub async fn list_applications(&self) -> Result<Vec<AppSummary>, sqlx::Error> {
        let apps: Vec<(u64, String, String, bool)> = sqlx::query_as("SELECT id, app_key, name, require_user_assignment FROM iam_applications WHERE is_system = 0 ORDER BY app_key")
            .fetch_all(self.pool())
            .await?;
        let mut out = Vec::with_capacity(apps.len());
        for (id, key, name, restricted) in apps {
            let ids: Vec<String> = sqlx::query_scalar("SELECT client_id FROM iam_oauth_clients WHERE application_id = ? ORDER BY client_id")
                .bind(id)
                .fetch_all(self.pool())
                .await?;
            let mut clients = Vec::new();
            for client_id in ids {
                clients.extend(self.find_client(&client_id).await?);
            }
            out.push(AppSummary {
                key,
                name,
                restricted,
                clients,
            });
        }
        Ok(out)
    }

    pub async fn add_scope(
        &self,
        app_key: &str,
        scope: &str,
        description: &str,
    ) -> Result<(), RegistryError> {
        if scope != app_key && !scope.starts_with(&format!("{app_key}.")) {
            return invalid(format!(
                "a scope of application '{app_key}' must be '{app_key}' or start with '{app_key}.'"
            ));
        }
        let app: Option<u64> =
            sqlx::query_scalar("SELECT id FROM iam_applications WHERE app_key = ?")
                .bind(app_key)
                .fetch_optional(self.pool())
                .await?;
        let Some(app) = app else {
            return invalid(format!("no application '{app_key}'"));
        };
        sqlx::query("INSERT INTO iam_scopes (name, application_id, display_name, description) VALUES (?,?,?,?) ON DUPLICATE KEY UPDATE description = VALUES(description)").bind(scope).bind(app).bind(scope).bind(description).execute(self.pool()).await?;
        Ok(())
    }

    pub async fn register_client(&self, c: &NewClient) -> Result<u64, RegistryError> {
        if c.public && c.redirect_uris.is_empty() {
            return invalid(
                "a public client (a browser or mobile app) needs at least one redirect URI",
            );
        }
        for u in c.redirect_uris.iter().chain(&c.post_logout_uris) {
            validate_redirect_uri(u).map_err(RegistryError::Invalid)?;
        }
        if c.public && c.allow_client_credentials {
            return invalid("a public client can never use client_credentials (it has no secret)");
        }
        let app: Option<(u64, bool)> =
            sqlx::query_as("SELECT id, is_system FROM iam_applications WHERE app_key = ?")
                .bind(&c.app_key)
                .fetch_optional(self.pool())
                .await?;
        let Some((app_id, app_is_system)) = app else {
            return invalid(format!("no application '{}'", c.app_key));
        };
        // scopes: must exist, and the system application's scopes (IAM administration) can only be held by the system application's clients
        let mut scope_ids = Vec::new();
        for name in &c.scopes {
            let s: Option<(u64, Option<u64>, bool)> = sqlx::query_as("SELECT s.id, s.application_id, COALESCE(a.is_system, 0) FROM iam_scopes s LEFT JOIN iam_applications a ON a.id = s.application_id WHERE s.name = ?").bind(name).fetch_optional(self.pool()).await?;
            let Some((id, owner, owner_is_system)) = s else {
                return invalid(format!("unknown scope '{name}'"));
            };
            // IAM's own scopes (administration) belong to IAM's own clients. The two below are the exception: they let an application's
            // BACK END ask the IAM about its own tokens and people, and the API answers only for the caller's own application.
            if owner_is_system && !app_is_system && !RESOURCE_SERVER_SCOPES.contains(&name.as_str())
            {
                return invalid(format!(
                    "scope '{name}' belongs to the IAM itself; an application's client may not hold it"
                ));
            }
            if let Some(owner) = owner {
                if owner != app_id && !owner_is_system {
                    return invalid(format!("scope '{name}' belongs to another application"));
                }
            }
            scope_ids.push(id);
        }
        let mut tx = self.pool().begin().await?;
        let (kind, auth) = if c.public {
            ("PUBLIC", "none")
        } else {
            ("CONFIDENTIAL", "client_secret_basic")
        };
        let inserted = sqlx::query("INSERT INTO iam_oauth_clients (application_id, client_id, client_name, client_type, token_endpoint_auth_method, access_token_ttl_seconds, refresh_token_ttl_seconds) VALUES (?,?,?,?,?,?,?)")
            .bind(app_id).bind(&c.client_id).bind(&c.name).bind(kind).bind(auth).bind(c.access_ttl_seconds).bind(c.refresh_ttl_seconds)
            .execute(&mut *tx).await;
        let pk = match inserted {
            Ok(done) => done.last_insert_id(),
            Err(e) => {
                // explicit rollback: a dropped transaction would hold its locks until the pooled connection is next used
                tx.rollback().await?;
                return match e {
                    e if e
                        .as_database_error()
                        .is_some_and(|d| d.is_unique_violation()) =>
                    {
                        invalid(format!("a client '{}' already exists", c.client_id))
                    }
                    e if e
                        .as_database_error()
                        .is_some_and(|d| d.is_check_violation()) =>
                    {
                        invalid("token lifetimes must be 30 s to 1 h")
                    }
                    e => Err(e.into()),
                };
            }
        };
        for u in &c.redirect_uris {
            sqlx::query(
                "INSERT INTO iam_oauth_client_redirect_uris (client_pk, redirect_uri) VALUES (?,?)",
            )
            .bind(pk)
            .bind(u)
            .execute(&mut *tx)
            .await?;
        }
        for u in &c.post_logout_uris {
            sqlx::query("INSERT INTO iam_oauth_client_post_logout_uris (client_pk, redirect_uri) VALUES (?,?)").bind(pk).bind(u).execute(&mut *tx).await?;
        }
        let mut grants = Vec::new();
        if !c.redirect_uris.is_empty() {
            grants.extend(["authorization_code", "refresh_token"]);
        }
        if c.allow_client_credentials {
            grants.push("client_credentials");
        }
        for g in grants {
            sqlx::query(
                "INSERT INTO iam_oauth_client_grant_types (client_pk, grant_type) VALUES (?,?)",
            )
            .bind(pk)
            .bind(g)
            .execute(&mut *tx)
            .await?;
        }
        for id in scope_ids {
            sqlx::query("INSERT INTO iam_oauth_client_scopes (client_pk, scope_id) VALUES (?,?)")
                .bind(pk)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        self.platform
            .audit
            .audit(
                &mut *tx,
                crate::audit::AuditEntry::new(
                    "client.register",
                    crate::audit::Outcome::Success,
                    crate::audit::Actor::System,
                )
                .target("client", &c.client_id),
            )
            .await?;
        tx.commit().await?;
        Ok(pk)
    }

    /// Replaces the redirect addresses of a public client, for when an application moves to another address. Returns `false` when
    /// they were already these.
    pub async fn set_redirect_uris(
        &self,
        client_id: &str,
        redirects: &[String],
        post_logout: &[String],
    ) -> Result<bool, RegistryError> {
        let Some(client) = self.find_client(client_id).await? else {
            return invalid(format!("no client '{client_id}'"));
        };
        if client.redirect_uris.is_empty() || redirects.is_empty() {
            return invalid(
                "only a client that signs people in has redirect URIs, and it needs at least one",
            );
        }
        for u in redirects.iter().chain(post_logout) {
            validate_redirect_uri(u).map_err(RegistryError::Invalid)?;
        }
        if client.redirect_uris == redirects && client.post_logout_uris == post_logout {
            return Ok(false);
        }
        let mut tx = self.pool().begin().await?;
        sqlx::query("DELETE FROM iam_oauth_client_redirect_uris WHERE client_pk = ?")
            .bind(client.pk)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM iam_oauth_client_post_logout_uris WHERE client_pk = ?")
            .bind(client.pk)
            .execute(&mut *tx)
            .await?;
        for u in redirects {
            sqlx::query(
                "INSERT INTO iam_oauth_client_redirect_uris (client_pk, redirect_uri) VALUES (?,?)",
            )
            .bind(client.pk)
            .bind(u)
            .execute(&mut *tx)
            .await?;
        }
        for u in post_logout {
            sqlx::query("INSERT INTO iam_oauth_client_post_logout_uris (client_pk, redirect_uri) VALUES (?,?)")
                .bind(client.pk)
                .bind(u)
                .execute(&mut *tx)
                .await?;
        }
        self.platform
            .audit
            .audit(
                &mut *tx,
                crate::audit::AuditEntry::new(
                    "client.redirects",
                    crate::audit::Outcome::Success,
                    crate::audit::Actor::System,
                )
                .target("client", client_id),
            )
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Makes a new secret for a confidential client and returns it. **This is the only time it exists in the clear.**
    pub async fn create_client_secret(
        &self,
        client_id: &str,
        description: &str,
    ) -> Result<String, RegistryError> {
        let client = self.find_client(client_id).await?;
        let Some(client) = client else {
            return invalid(format!("no client '{client_id}'"));
        };
        if client.public {
            return invalid("a public client has no secret (and must never be given one)");
        }
        let secret = tokens::generate();
        sqlx::query("INSERT INTO iam_oauth_client_secrets (client_pk, secret_hash, description) VALUES (?,?,?)").bind(client.pk).bind(self.platform.ident.hash(&secret)).bind(description).execute(self.pool()).await?;
        Ok(secret)
    }

    pub async fn set_client_status(
        &self,
        client_id: &str,
        active: bool,
    ) -> Result<bool, sqlx::Error> {
        Ok(
            sqlx::query("UPDATE iam_oauth_clients SET status = ? WHERE client_id = ?")
                .bind(if active { "ACTIVE" } else { "DISABLED" })
                .bind(client_id)
                .execute(self.pool())
                .await?
                .rows_affected()
                > 0,
        )
    }
}

/// `https://chess.example.com/play?x=1` -> `https://chess.example.com`
pub fn origin_of(uri: &str) -> Option<String> {
    let (scheme, rest) = uri.split_once("://")?;
    let authority = rest.split(['/', '?']).next()?;
    (!authority.is_empty()).then(|| format!("{scheme}://{authority}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uris_must_be_https_or_loopback_without_fragments_wildcards_or_userinfo() {
        for ok in [
            "https://chess.example.com/",
            "https://chess.example.com/callback?x=1",
            "http://localhost:8080/",
            "http://127.0.0.1:3000/cb",
            "https://a.example.com:8443/",
        ] {
            assert!(validate_redirect_uri(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://chess.example.com/",
            "chess://callback",
            "https://chess.example.com/#frag",
            "https://*.example.com/",
            "https://user:pw@chess.example.com/",
            "/relative",
            "https:///nohost",
            "javascript:alert(1)",
            "https://a b.example.com/",
            "http://localhost.evil.example/",
        ] {
            assert!(validate_redirect_uri(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_origin_is_scheme_and_authority_only() {
        assert_eq!(
            origin_of("https://chess.example.com/play?x=1").as_deref(),
            Some("https://chess.example.com")
        );
        assert_eq!(
            origin_of("http://localhost:8080/").as_deref(),
            Some("http://localhost:8080")
        );
        assert_eq!(origin_of("nonsense"), None);
    }
}
