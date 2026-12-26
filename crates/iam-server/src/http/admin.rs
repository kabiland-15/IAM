//! `/admin`: add applications to the single sign-on and decide who may use them.
//!
//! Who is an administrator is a file (`IAM_ADMIN_USERS_FILE`), not a database role, so nothing reachable over the web can make one.
//! It is read at every request; a missing or unreadable file means there is no administrator. To everyone else the pages do not exist.

use std::path::Path;

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::Deserialize;

use super::AppState;
use super::html::{self, escape, field, hidden, notice, simple};
use super::pages::current_session;
use super::util::{self, csrf_for_form, csrf_ok, html as html_response, see_other};
use crate::audit::{Actor, AuditEntry, Outcome};
use crate::oauth::registry::{NewClient, validate_redirect_uri};
use crate::oauth::session::Session;

#[derive(Debug, Deserialize)]
pub struct AdminUser {
    pub email: String,
    /// When given, the account's name must contain it too. The e-mail address is what protects: people choose their own name.
    #[serde(default)]
    pub name: Option<String>,
}

/// The administrators named in the file. Anything wrong with it: none.
pub fn load_admins(path: &Path) -> Vec<AdminUser> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            tracing::warn!("cannot read {}: {e}", path.display());
            return Vec::new();
        }
    };
    serde_json::from_str(&text).unwrap_or_else(|e| {
        tracing::warn!("{} is not a list of administrators: {e}", path.display());
        Vec::new()
    })
}

/// `email` is the account's normalised, verified address; `names` are its given and display names.
pub fn is_admin(admins: &[AdminUser], email: &str, names: &[&str]) -> bool {
    admins.iter().any(|a| {
        let listed = iam_core::EmailAddress::parse(&a.email).map(|e| e.normalized);
        let same_email = listed.is_ok_and(|l| l == email);
        let same_name = a.name.as_deref().is_none_or(|wanted| {
            names
                .iter()
                .flat_map(|n| n.split_whitespace())
                .any(|word| word.eq_ignore_ascii_case(wanted.trim()))
        });
        same_email && same_name
    })
}

/// Address, given name, display name.
type Person = (String, Option<String>, Option<String>);

/// The signed-in administrator, or the answer for everybody else.
async fn admin(state: &AppState, headers: &HeaderMap) -> Result<Session, Response> {
    let Some(session) = current_session(state, headers).await else {
        return Err(see_other(&util::login_url("/admin")));
    };
    let row: Result<Option<Person>, sqlx::Error> = sqlx::query_as(
        "SELECT u.email_normalized, p.given_name, p.display_name FROM iam_users u LEFT JOIN iam_user_profiles p ON p.user_id = u.id \
         WHERE u.id = ? AND u.status = 'ACTIVE' AND u.email_verified = 1",
    )
    .bind(session.user_id)
    .fetch_optional(&state.platform.pool)
    .await;
    let allowed = match row {
        Ok(Some((email, given, display))) => is_admin(
            &load_admins(&state.platform.config.admin_users_file),
            &email,
            &[
                given.as_deref().unwrap_or(""),
                display.as_deref().unwrap_or(""),
            ],
        ),
        Ok(None) => false,
        Err(e) => {
            tracing::error!("administrator check failed: {e}");
            false
        }
    };
    if allowed {
        Ok(session)
    } else {
        Err(html_response(
            StatusCode::NOT_FOUND,
            simple(
                "Not found",
                "error",
                "There is no such page.",
                Some(("/account", "Your account")),
            ),
            None,
        ))
    }
}

/// [`admin`] plus the CSRF check every change needs.
async fn admin_post(
    state: &AppState,
    headers: &HeaderMap,
    csrf: &str,
) -> Result<Session, Response> {
    let session = admin(state, headers).await?;
    if !csrf_ok(headers, csrf, &state.platform.config) {
        return Err(html_response(
            StatusCode::FORBIDDEN,
            simple(
                "Nothing was changed",
                "error",
                "The page was open too long or the request came from somewhere else.",
                Some(("/admin", "Back")),
            ),
            None,
        ));
    }
    Ok(session)
}

/// `("ok" | "error", text)`
type Message = (&'static str, String);

fn failed(text: impl std::fmt::Display) -> Message {
    ("error", text.to_string())
}

async fn audit(state: &AppState, session: &Session, action: &'static str, app_key: &str) {
    let entry = AuditEntry::new(
        action,
        Outcome::Success,
        Actor::User(session.subject.clone()),
    )
    .target("application", app_key);
    if let Err(e) = state
        .platform
        .audit
        .audit(&state.platform.pool, entry)
        .await
    {
        tracing::error!("could not record {action} for {app_key}: {e}");
    }
}

fn check(name: &str, label: &str) -> String {
    format!(
        "<label class=\"check\"><input type=\"checkbox\" name=\"{name}\" value=\"1\">{label}</label>"
    )
}

fn button(label: &str) -> String {
    format!("<button type=\"submit\">{label}</button>")
}

fn form(action: &str, csrf: &str, fields: &[(&str, &str)], rest: &str) -> String {
    let mut f = format!(
        "<form method=\"post\" action=\"{action}\">{}",
        hidden("csrf", csrf)
    );
    for (name, value) in fields {
        f.push_str(&hidden(name, value));
    }
    f.push_str(rest);
    f.push_str("</form>");
    f
}

/// The front page: the applications, the form that adds one, and the look-up of a person.
async fn front(
    state: &AppState,
    headers: &HeaderMap,
    status: StatusCode,
    message: Option<Message>,
) -> Response {
    let apps = match state.oauth.registry.list_applications().await {
        Ok(apps) => apps,
        Err(e) => {
            tracing::error!("cannot list the applications: {e}");
            return html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                simple("Something went wrong", "error", "Please try again.", None),
                None,
            );
        }
    };
    let (csrf, cookie) = csrf_for_form(headers, &state.platform.config);
    let mut b = String::from("<h1>Administration</h1>");
    if let Some((kind, text)) = &message {
        b.push_str(&notice(kind, text));
    }

    b.push_str("<h2>A person's access</h2>");
    b.push_str(&form(
        "/admin/users",
        &csrf,
        &[],
        &(field("E-mail address", "email", "email", "off", "") + &button("Show their access")),
    ));

    b.push_str("<h2>Applications</h2>");
    if apps.is_empty() {
        b.push_str("<p class=\"muted\">None yet.</p>");
    }
    for app in &apps {
        let (who, to, change) = if app.restricted {
            (
                "Only people you allow.",
                "open",
                "Open to everyone who signs in",
            )
        } else {
            (
                "Everyone who signs in, except blocked people.",
                "restricted",
                "Allow only chosen people",
            )
        };
        b.push_str(&format!(
            "<section><h2>{}</h2><p class=\"muted\"><code>{}</code> · {who}</p>",
            escape(&app.name),
            escape(&app.key)
        ));
        b.push_str(&form(
            "/admin/apps/access",
            &csrf,
            &[("app", &app.key), ("mode", to)],
            &format!("<button class=\"secondary\" type=\"submit\">{change}</button>"),
        ));
        for client in &app.clients {
            b.push_str(&format!(
                "<p class=\"muted\">{} client <code>{}</code></p>",
                if client.public { "Browser" } else { "Back-end" },
                escape(&client.client_id)
            ));
            if client.public {
                b.push_str(&form(
                    "/admin/apps/redirects",
                    &csrf,
                    &[("client_id", &client.client_id)],
                    &(field(
                        "Sign-in return addresses (space separated)",
                        "redirects",
                        "text",
                        "off",
                        &client.redirect_uris.join(" "),
                    ) + &field(
                        "Sign-out return addresses",
                        "post_logout",
                        "text",
                        "off",
                        &client.post_logout_uris.join(" "),
                    ) + "<button class=\"secondary\" type=\"submit\">Save addresses</button>"),
                ));
            }
        }
        b.push_str("</section>");
    }

    b.push_str("<section><h2>Add an application</h2>");
    let fields = field("Name", "name", "text", "off", "")
        + &field(
            "Key (lower-case letters, digits, dashes)",
            "key",
            "text",
            "off",
            "",
        )
        + &field(
            "Address people return to after signing in",
            "redirect",
            "text",
            "off",
            "",
        )
        + &check("restricted", "Only people I allow may use it")
        + &check("backend", "It has a server that needs its own secret")
        + &button("Add application");
    b.push_str(&form("/admin/apps", &csrf, &[], &fields));
    b.push_str("</section><p class=\"links\"><a href=\"/account\">Your account</a></p>");
    html_response(status, html::wide_page("Administration", &b), cookie)
}

fn answer(message: Message) -> (StatusCode, Option<Message>) {
    let status = if message.0 == "ok" {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (status, Some(message))
}

pub async fn home(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = admin(&state, &headers).await {
        return r;
    }
    front(&state, &headers, StatusCode::OK, None).await
}

#[derive(Deserialize)]
pub struct AddApp {
    csrf: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    key: String,
    #[serde(default)]
    redirect: String,
    #[serde(default)]
    restricted: Option<String>,
    #[serde(default)]
    backend: Option<String>,
}

/// Everything is checked before the first write, so a typing mistake leaves nothing half made.
async fn create(state: &AppState, f: &AddApp) -> Result<String, String> {
    let (name, key, redirect) = (f.name.trim(), f.key.trim(), f.redirect.trim());
    if name.is_empty() || name.len() > 100 {
        return Err("Give the application a name (at most 100 characters).".into());
    }
    let well_formed = key.len() <= 40
        && key.starts_with(|c: char| c.is_ascii_lowercase())
        && key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !well_formed {
        return Err(
            "The key is 1 to 40 lower-case letters, digits and dashes, starting with a letter."
                .into(),
        );
    }
    validate_redirect_uri(redirect)?;
    let registry = &state.oauth.registry;
    let (web, api) = (format!("{key}-web"), format!("{key}-api"));
    for id in [&web, &api] {
        if registry
            .find_client(id)
            .await
            .map_err(|e| e.to_string())?
            .is_some()
        {
            return Err(format!("A client '{id}' already exists."));
        }
    }
    let say = |e: crate::oauth::registry::RegistryError| e.to_string();
    registry
        .register_application(key, name, key, f.restricted.is_some())
        .await
        .map_err(say)?;
    registry.add_scope(key, key, name).await.map_err(say)?;
    let public = NewClient {
        app_key: key.into(),
        client_id: web.clone(),
        name: name.into(),
        public: true,
        redirect_uris: vec![redirect.into()],
        post_logout_uris: vec![redirect.into()],
        scopes: vec!["openid".into(), "profile".into(), key.into()],
        access_ttl_seconds: 300,
        refresh_ttl_seconds: 14 * 24 * 3600,
        allow_client_credentials: false,
    };
    registry.register_client(&public).await.map_err(say)?;
    let mut done = format!("Added {name}. Its sign-in client is {web}, audience {key}.");
    if f.backend.is_some() {
        registry
            .register_client(&NewClient {
                client_id: api.clone(),
                public: false,
                redirect_uris: vec![],
                post_logout_uris: vec![],
                scopes: vec![
                    key.into(),
                    "iam.token.introspect".into(),
                    "iam.authz.read".into(),
                ],
                refresh_ttl_seconds: 3600,
                ..public
            })
            .await
            .map_err(say)?;
        let secret = registry
            .create_client_secret(&api, "admin page")
            .await
            .map_err(say)?;
        done.push_str(&format!(
            " Back-end client {api}, secret {secret} — copy it now, it is not shown again."
        ));
    }
    Ok(done)
}

pub async fn add_app(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<AddApp>,
) -> Response {
    let session = match admin_post(&state, &headers, &f.csrf).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let message = match create(&state, &f).await {
        Ok(done) => {
            audit(&state, &session, "admin.app.add", f.key.trim()).await;
            ("ok", done)
        }
        Err(e) => failed(e),
    };
    let (status, message) = answer(message);
    front(&state, &headers, status, message).await
}

#[derive(Deserialize)]
pub struct Mode {
    csrf: String,
    app: String,
    mode: String,
}

pub async fn set_mode(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<Mode>,
) -> Response {
    let session = match admin_post(&state, &headers, &f.csrf).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let restricted = match f.mode.as_str() {
        "restricted" => true,
        "open" => false,
        _ => {
            let (status, message) = answer(failed("Unknown setting."));
            return front(&state, &headers, status, message).await;
        }
    };
    let message = match state
        .oauth
        .registry
        .set_restricted(&f.app, restricted)
        .await
    {
        Ok(changed) => {
            if changed {
                audit(&state, &session, "admin.app.access", &f.app).await;
            }
            ("ok", format!("{} is now {}.", f.app, f.mode))
        }
        Err(e) => failed(e),
    };
    let (status, message) = answer(message);
    front(&state, &headers, status, message).await
}

#[derive(Deserialize)]
pub struct Redirects {
    csrf: String,
    client_id: String,
    #[serde(default)]
    redirects: String,
    #[serde(default)]
    post_logout: String,
}

fn words(s: &str) -> Vec<String> {
    s.split_whitespace().map(String::from).collect()
}

pub async fn set_redirects(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<Redirects>,
) -> Response {
    let session = match admin_post(&state, &headers, &f.csrf).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let registry = &state.oauth.registry;
    let message = match registry.find_client(&f.client_id).await {
        Ok(Some(client)) if !client.app_is_system => {
            match registry
                .set_redirect_uris(&f.client_id, &words(&f.redirects), &words(&f.post_logout))
                .await
            {
                Ok(changed) => {
                    if changed {
                        audit(&state, &session, "admin.app.redirects", &client.app_key).await;
                    }
                    ("ok", format!("Addresses of {} saved.", f.client_id))
                }
                Err(e) => failed(e),
            }
        }
        Ok(_) => failed("No such client."),
        Err(e) => failed(e),
    };
    let (status, message) = answer(message);
    front(&state, &headers, status, message).await
}

/// One person's access, application by application.
async fn person(
    state: &AppState,
    headers: &HeaderMap,
    email: &str,
    message: Option<Message>,
) -> Response {
    let settings = match state.oauth.authz.access_settings(email, 1).await {
        Ok(s) => s,
        Err(e) => {
            let (status, message) = answer(failed(e));
            return front(state, headers, status, message).await;
        }
    };
    let apps = state
        .oauth
        .registry
        .list_applications()
        .await
        .unwrap_or_default();
    let (csrf, cookie) = csrf_for_form(headers, &state.platform.config);
    let mut b = format!("<h1>Access</h1><p class=\"muted\">{}</p>", escape(email));
    if let Some((kind, text)) = &message {
        b.push_str(&notice(kind, text));
    }
    b.push_str("<table><tr><th>Application</th><th>Now</th><th>Change</th></tr>");
    for app in &apps {
        let now = match (settings.get(&app.key).map(String::as_str), app.restricted) {
            (Some("BLOCKED"), _) => "Blocked",
            (Some("ACTIVE"), _) => "Allowed",
            (_, true) => "No access",
            (_, false) => "Allowed (open to all)",
        };
        b.push_str(&format!(
            "<tr><td>{}</td><td>{now}</td><td>",
            escape(&app.name)
        ));
        for (action, label) in [("allow", "Allow"), ("block", "Block"), ("reset", "Default")] {
            b.push_str(&format!(
                "<form class=\"inline\" method=\"post\" action=\"/admin/users/access\">{}{}{}{}<button class=\"secondary\" type=\"submit\">{label}</button></form> ",
                hidden("csrf", &csrf),
                hidden("email", email),
                hidden("app", &app.key),
                hidden("action", action),
            ));
        }
        b.push_str("</td></tr>");
    }
    b.push_str("</table><p class=\"links\"><a href=\"/admin\">Back to administration</a></p>");
    html_response(StatusCode::OK, html::wide_page("Access", &b), cookie)
}

#[derive(Deserialize)]
pub struct Lookup {
    csrf: String,
    #[serde(default)]
    email: String,
}

/// A POST, so that addresses stay out of access logs and browser history.
pub async fn find_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<Lookup>,
) -> Response {
    if let Err(r) = admin_post(&state, &headers, &f.csrf).await {
        return r;
    }
    person(&state, &headers, f.email.trim(), None).await
}

#[derive(Deserialize)]
pub struct Access {
    csrf: String,
    email: String,
    app: String,
    action: String,
}

pub async fn set_access(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<Access>,
) -> Response {
    let session = match admin_post(&state, &headers, &f.csrf).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let apps = state
        .oauth
        .registry
        .list_applications()
        .await
        .unwrap_or_default();
    let message = if !apps.iter().any(|a| a.key == f.app) {
        failed("No such application.")
    } else {
        let authz = &state.oauth.authz;
        let actor = Some(session.subject.as_str());
        let done = match f.action.as_str() {
            "allow" => authz.grant_access(actor, &f.email, &f.app, 1).await,
            "block" => authz.block_access(actor, &f.email, &f.app, 1).await,
            "reset" => authz.reset_access(actor, &f.email, &f.app, 1).await,
            _ => Err(crate::oauth::authz::AuthzError::Invalid(
                "Unknown action.".into(),
            )),
        };
        match done {
            Ok(()) => ("ok", format!("Saved for {}.", f.app)),
            Err(e) => failed(e),
        }
    };
    person(&state, &headers, &f.email, Some(message)).await
}
