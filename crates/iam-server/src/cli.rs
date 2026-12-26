//! The administration commands, run on the IAM machine: `iam-server <area> <command> --flag value`.
//!
//! This is the way applications, clients, people and rights are set up for now (an admin API and UI are not built yet: see the README).
//! Running it needs the database and the keys, i.e. it is for whoever runs the machine. Secrets are shown once, at creation, and are
//! never accepted on the command line (a password is read from standard input), so they do not land in the shell history or `ps`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use iam_core::{EmailAddress, PasswordContext, tokens};

use crate::accounts::{Accounts, RequestContext};
use crate::audit::{Actor, AuditEntry, Outcome};
use crate::oauth::authz::Authz;
use crate::oauth::keys::SigningKeys;
use crate::oauth::registry::{NewClient, Registry};
use crate::platform::Platform;

/// What the commands work with. `read_password` is where a password comes from (standard input in the binary, a closure in tests).
pub struct Cli {
    pub platform: Platform,
    pub registry: Arc<Registry>,
    pub authz: Authz,
    pub keys: Arc<SigningKeys>,
    pub accounts: Accounts,
    pub read_password: Box<dyn Fn() -> Option<String> + Send + Sync>,
}

#[derive(Debug, Default)]
pub struct Args {
    pub words: Vec<String>,
    flags: HashMap<String, Vec<String>>,
}

impl Args {
    /// `["client", "register", "--id", "x", "--redirect", "a", "--redirect", "b", "--open"]`. A flag followed by another flag or by nothing
    /// is a switch.
    pub fn parse(raw: &[String]) -> Args {
        let mut a = Args::default();
        let mut i = 0;
        while i < raw.len() {
            if let Some(name) = raw[i].strip_prefix("--") {
                let value = raw.get(i + 1).filter(|v| !v.starts_with("--")).cloned();
                if value.is_some() {
                    i += 1;
                }
                a.flags
                    .entry(name.to_string())
                    .or_default()
                    .push(value.unwrap_or_default());
            } else {
                a.words.push(raw[i].clone());
            }
            i += 1;
        }
        a
    }

    pub fn one(&self, name: &str) -> Option<&str> {
        self.flags
            .get(name)
            .and_then(|v| v.last())
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }
    pub fn many(&self, name: &str) -> Vec<String> {
        self.flags
            .get(name)
            .map(|v| v.iter().filter(|s| !s.is_empty()).cloned().collect())
            .unwrap_or_default()
    }
    pub fn switch(&self, name: &str) -> bool {
        self.flags.contains_key(name)
    }
    fn need(&self, name: &str) -> Result<&str, String> {
        self.one(name)
            .ok_or_else(|| format!("--{name} is required"))
    }
}

pub const HELP: &str = "\
iam-server                                  run the service
iam-server migrate                          create or update the database tables (use the owner account)
iam-server keys list | rotate | promote | revoke --kid K --reason R
iam-server app register --key K --name N [--audience A] [--restricted]   (by default every signed-in person may use it)
iam-server app access --app K --open|--restricted    (--restricted: only people given `access grant`)
iam-server app scope --app K --name S [--description D]
iam-server client register --app K --id ID --name N --type public|confidential --redirect URI [--redirect URI]
        [--post-logout URI] --scope S [--scope S] [--access-ttl SECONDS] [--refresh-ttl SECONDS] [--client-credentials]
iam-server client set-redirects --id ID --redirect URI [--redirect URI] [--post-logout URI]   (after an address change)
iam-server client secret --id ID            make a secret for a confidential client (shown once)
iam-server client enable|disable --id ID
iam-server user create --email E --name \"Given Family\" --password-stdin
iam-server user list | suspend --email E --reason R | reactivate --email E
iam-server access grant|revoke|block|reset --user E --app K   (block: shut out even of an open application)
iam-server role create --app K --key ROLE --name N
iam-server permission create --app K --key PERMISSION
iam-server role map --app K --role ROLE --permission PERMISSION
iam-server role assign|unassign --user E --app K --role ROLE
iam-server partitions                       add next months' audit partitions, drop those past retention (needs the OWNER account)
iam-server dev-users [--out .iam-dev] [--chess-origin URL]
        development only: registers chess and makes two test people who may play it; writes their passwords and chess's
        settings into the --out folder (never on a service that is public or listens beyond this machine)
iam-server setup-chess [--chess-origin http://localhost:8080] [--rotate-secret]
";

impl Cli {
    pub async fn run(&self, raw: &[String]) -> Result<String, String> {
        let a = Args::parse(raw);
        let w: Vec<&str> = a.words.iter().map(String::as_str).collect();
        match w.as_slice() {
            ["keys", "list"] => self.keys_list().await,
            ["keys", "rotate"] => {
                let began = self.keys.begin_rotation("cli").await.map_err(s)?;
                Ok(match began {
                    Some(kid) => format!(
                        "Published a new key {kid}. It starts signing in about 10 minutes (the running service promotes it), so every application has time to learn it first."
                    ),
                    None => "A rotation is already under way.".into(),
                })
            }
            ["keys", "promote"] => Ok(
                match self
                    .keys
                    .promote_pending(chrono::Duration::zero())
                    .await
                    .map_err(s)?
                {
                    Some(kid) => format!(
                        "{kid} now signs. The old key stays in the key list for about an hour."
                    ),
                    None => "There is no pending key. Run `keys rotate` first.".into(),
                },
            ),
            ["keys", "revoke"] => {
                let kid = a.need("kid")?;
                Ok(
                    if self.keys.revoke(kid, a.need("reason")?).await.map_err(s)? {
                        format!(
                            "Key {kid} is revoked and out of the key list. A new key was made if it was the signing key."
                        )
                    } else {
                        format!("No live key {kid}.")
                    },
                )
            }
            ["app", "register"] => {
                let key = a.need("key")?;
                self.registry
                    .register_application(
                        key,
                        a.need("name")?,
                        a.one("audience").unwrap_or(key),
                        a.switch("restricted"),
                    )
                    .await
                    .map_err(s)?;
                Ok(format!(
                    "Application {key} registered (audience {}).",
                    a.one("audience").unwrap_or(key)
                ))
            }
            ["app", "access"] => {
                let app = a.need("app")?;
                let restricted = match (a.switch("open"), a.switch("restricted")) {
                    (true, false) => false,
                    (false, true) => true,
                    _ => return Err("say --open or --restricted".into()),
                };
                self.registry
                    .set_restricted(app, restricted)
                    .await
                    .map_err(s)?;
                Ok(format!(
                    "Application {app} is now {}.",
                    if restricted {
                        "only for people given access"
                    } else {
                        "open to every signed-in person"
                    }
                ))
            }
            ["app", "scope"] => {
                self.registry
                    .add_scope(
                        a.need("app")?,
                        a.need("name")?,
                        a.one("description").unwrap_or(""),
                    )
                    .await
                    .map_err(s)?;
                Ok(format!("Scope {} added.", a.need("name")?))
            }
            ["client", "register"] => self.client_register(&a).await,
            ["client", "set-redirects"] => {
                let redirects = a.many("redirect");
                let mut post_logout = a.many("post-logout");
                if post_logout.is_empty() {
                    post_logout = redirects.clone();
                }
                let id = a.need("id")?;
                let changed = self
                    .registry
                    .set_redirect_uris(id, &redirects, &post_logout)
                    .await
                    .map_err(s)?;
                Ok(if changed {
                    format!("Client {id} now signs in at {}.", redirects.join(", "))
                } else {
                    format!("Client {id} already had these addresses.")
                })
            }
            ["client", "secret"] => {
                let secret = self
                    .registry
                    .create_client_secret(a.need("id")?, "cli")
                    .await
                    .map_err(s)?;
                Ok(format!(
                    "Secret for {}: {secret}\nThis is the only time it is shown. Put it in the application's settings now.",
                    a.need("id")?
                ))
            }
            ["client", "enable"] | ["client", "disable"] => {
                let on = w[1] == "enable";
                Ok(
                    if self
                        .registry
                        .set_client_status(a.need("id")?, on)
                        .await
                        .map_err(s)?
                    {
                        format!(
                            "Client {} is {}.",
                            a.need("id")?,
                            if on { "enabled" } else { "disabled" }
                        )
                    } else {
                        "No such client.".into()
                    },
                )
            }
            ["user", "create"] => self.user_create(&a).await,
            ["user", "list"] => self.user_list().await,
            ["user", "suspend"] => {
                let subject = self.subject_of(a.need("email")?).await?;
                self.accounts
                    .suspend(
                        None,
                        &subject,
                        a.need("reason")?,
                        &RequestContext::default(),
                    )
                    .await
                    .map_err(s)?;
                Ok("Suspended. Their sessions and tokens end now.".into())
            }
            ["user", "reactivate"] => {
                let subject = self.subject_of(a.need("email")?).await?;
                self.accounts
                    .reactivate(None, &subject, &RequestContext::default())
                    .await
                    .map_err(s)?;
                Ok("Reactivated. They sign in again.".into())
            }
            ["access", "grant"] => {
                self.authz
                    .grant_access(None, a.need("user")?, a.need("app")?, 1)
                    .await
                    .map_err(s)?;
                Ok(format!(
                    "{} may now use {}.",
                    a.need("user")?,
                    a.need("app")?
                ))
            }
            ["access", "revoke"] => {
                let hit = self
                    .authz
                    .revoke_access(
                        None,
                        a.need("user")?,
                        a.need("app")?,
                        1,
                        a.one("reason").unwrap_or("revoked by the administrator"),
                    )
                    .await
                    .map_err(s)?;
                Ok(if hit {
                    format!(
                        "{} can no longer use {}; their tokens for it stop at once.",
                        a.need("user")?,
                        a.need("app")?
                    )
                } else {
                    "They had no access.".into()
                })
            }
            ["access", "block"] => {
                self.authz
                    .block_access(None, a.need("user")?, a.need("app")?, 1)
                    .await
                    .map_err(s)?;
                Ok(format!(
                    "{} is blocked from {}; their tokens for it stop at once.",
                    a.need("user")?,
                    a.need("app")?
                ))
            }
            ["access", "reset"] => {
                self.authz
                    .reset_access(None, a.need("user")?, a.need("app")?, 1)
                    .await
                    .map_err(s)?;
                Ok(format!(
                    "{} has the default access to {} again.",
                    a.need("user")?,
                    a.need("app")?
                ))
            }
            ["role", "create"] => {
                self.authz
                    .create_role(a.need("app")?, a.need("key")?, a.need("name")?)
                    .await
                    .map_err(s)?;
                Ok("Role created.".into())
            }
            ["permission", "create"] => {
                self.authz
                    .create_permission(a.need("app")?, a.need("key")?)
                    .await
                    .map_err(s)?;
                Ok("Permission created.".into())
            }
            ["role", "map"] => {
                self.authz
                    .map_permission(a.need("app")?, a.need("role")?, a.need("permission")?)
                    .await
                    .map_err(s)?;
                Ok("Permission added to the role.".into())
            }
            ["role", "assign"] => {
                self.authz
                    .assign_role(None, a.need("user")?, a.need("app")?, a.need("role")?, 1)
                    .await
                    .map_err(s)?;
                Ok("Role assigned.".into())
            }
            ["role", "unassign"] => {
                let hit = self
                    .authz
                    .unassign_role(None, a.need("user")?, a.need("app")?, a.need("role")?, 1)
                    .await
                    .map_err(s)?;
                Ok(if hit {
                    "Role removed.".into()
                } else {
                    "They did not have it.".into()
                })
            }
            ["partitions"] => {
                let done = crate::jobs::maintain_partitions(
                    &self.platform.pool,
                    self.platform.clock.now().date_naive(),
                    self.platform.config.retention_events_months,
                    self.platform.config.retention_audit_months,
                )
                .await
                .map_err(s)?;
                Ok(if done.is_empty() {
                    "The audit partitions are up to date.".to_string()
                } else {
                    done.join("\n")
                })
            }
            ["setup-chess"] => self.setup_chess(&a).await,
            ["dev-users"] => self.dev_users(&a).await,
            [] | ["help"] => Ok(HELP.to_string()),
            other => Err(format!("unknown command: {}\n\n{HELP}", other.join(" "))),
        }
    }

    async fn keys_list(&self) -> Result<String, String> {
        let rows = self.keys.list().await.map_err(s)?;
        Ok(rows
            .into_iter()
            .map(|(kid, status, at)| {
                format!(
                    "{kid}  {status:<9}  signing since {}",
                    at.map(|t| t.to_string()).unwrap_or_else(|| "-".into())
                )
            })
            .collect::<Vec<_>>()
            .join("\n"))
    }

    async fn client_register(&self, a: &Args) -> Result<String, String> {
        let public = match a.need("type")? {
            "public" => true,
            "confidential" => false,
            other => return Err(format!("--type is public or confidential, not {other}")),
        };
        let client = NewClient {
            app_key: a.need("app")?.to_string(),
            client_id: a.need("id")?.to_string(),
            name: a.one("name").unwrap_or(a.need("id")?).to_string(),
            public,
            redirect_uris: a.many("redirect"),
            post_logout_uris: a.many("post-logout"),
            scopes: a.many("scope"),
            access_ttl_seconds: a
                .one("access-ttl")
                .map(|v| {
                    v.parse()
                        .map_err(|_| "--access-ttl must be a number of seconds".to_string())
                })
                .transpose()?
                .unwrap_or(300),
            refresh_ttl_seconds: a
                .one("refresh-ttl")
                .map(|v| {
                    v.parse()
                        .map_err(|_| "--refresh-ttl must be a number of seconds".to_string())
                })
                .transpose()?
                .unwrap_or(14 * 24 * 3600),
            allow_client_credentials: a.switch("client-credentials"),
        };
        self.registry.register_client(&client).await.map_err(s)?;
        Ok(format!(
            "Client {} registered.{}",
            client.client_id,
            if public {
                ""
            } else {
                " Make its secret with: iam-server client secret --id "
            }
            .to_string()
                + if public { "" } else { &client.client_id }
        ))
    }

    async fn subject_of(&self, email: &str) -> Result<String, String> {
        let normalized = EmailAddress::parse(email)
            .map_err(|e| e.message)?
            .normalized;
        sqlx::query_scalar("SELECT subject FROM iam_users WHERE email_normalized = ?")
            .bind(normalized)
            .fetch_optional(&self.platform.pool)
            .await
            .map_err(s)?
            .ok_or_else(|| format!("no user {email}"))
    }

    /// An ACTIVE person with a verified address, made by the administrator (who vouches for the address). The password comes from standard
    /// input, goes through the same strength rules and Argon2id as everyone's, and is audited.
    async fn user_create(&self, a: &Args) -> Result<String, String> {
        let email = EmailAddress::parse(a.need("email")?).map_err(|e| e.message)?;
        let name = a.need("name")?.trim().to_string();
        if !a.switch("password-stdin") {
            return Err("--password-stdin is required (the password is read from standard input, never from the command line)".into());
        }
        let password = (self.read_password)().ok_or("no password on standard input")?;
        self.create_account(&email.display, &name, &password).await
    }

    async fn create_account(
        &self,
        email: &str,
        name: &str,
        password: &str,
    ) -> Result<String, String> {
        let email = EmailAddress::parse(email).map_err(|e| e.message)?;
        let (given, family) = name
            .split_once(' ')
            .map(|(g, f)| (g.trim().to_string(), f.trim().to_string()))
            .unwrap_or((name.to_string(), String::new()));
        self.platform
            .password_policy
            .require(
                password,
                &PasswordContext {
                    email: Some(email.normalized.clone()),
                    given_name: Some(given.clone()),
                    family_name: Some(family.clone()),
                },
            )
            .map_err(|e| e.message)?;
        let hash = self
            .platform
            .hasher
            .hash(password)
            .await
            .map_err(|e| e.to_string())?;
        let now = self.platform.clock.now().naive_utc();
        let subject = tokens::new_subject();
        let mut tx = self.platform.pool.begin().await.map_err(s)?;
        let created = sqlx::query("INSERT INTO iam_users (subject, email, email_normalized, email_verified, email_verified_at, status, status_changed_at, created_at) VALUES (?,?,?,1,?,'ACTIVE',?,?)").bind(&subject).bind(&email.display).bind(&email.normalized).bind(now).bind(now).bind(now).execute(&mut *tx).await;
        let id = match created {
            Ok(r) => r.last_insert_id(),
            Err(e)
                if e.as_database_error()
                    .is_some_and(|d| d.is_unique_violation()) =>
            {
                return Err(format!("{} already has an account", email.display));
            }
            Err(e) => return Err(s(e)),
        };
        sqlx::query("INSERT INTO iam_user_credentials (user_id, password_hash, hash_policy_version, password_changed_at, created_at) VALUES (?,?,?,?,?)").bind(id).bind(&hash).bind(self.platform.hasher.policy_version()).bind(now).bind(now).execute(&mut *tx).await.map_err(s)?;
        sqlx::query(
            "INSERT INTO iam_password_history (user_id, password_hash, created_at) VALUES (?,?,?)",
        )
        .bind(id)
        .bind(&hash)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(s)?;
        sqlx::query("INSERT INTO iam_user_profiles (user_id, given_name, family_name, display_name, created_at) VALUES (?,?,?,?,?)").bind(id).bind(&given).bind(&family).bind(name).bind(now).execute(&mut *tx).await.map_err(s)?;
        self.platform
            .audit
            .audit(
                &mut *tx,
                AuditEntry::new("user.create.cli", Outcome::Success, Actor::System)
                    .target("user", &subject),
            )
            .await
            .map_err(s)?;
        tx.commit().await.map_err(s)?;
        Ok(format!(
            "Created {} ({}). They can sign in now.",
            email.display, subject
        ))
    }

    /// Everything two people need to try the whole thing on one machine. Safe to run again: it keeps the same passwords.
    async fn dev_users(&self, a: &Args) -> Result<String, String> {
        let config = &self.platform.config;
        let local = config.issuer.starts_with("http://localhost:")
            || config.issuer.starts_with("http://127.0.0.1:");
        if config.public_facing || !config.listens_locally_only() || !local {
            return Err("dev-users makes throw-away accounts, so it only runs on a service that listens on this machine and has a localhost issuer".into());
        }
        let out = PathBuf::from(a.one("out").unwrap_or(".iam-dev"));
        std::fs::create_dir_all(&out).map_err(s)?;
        let users_file = out.join("test-users.txt");
        let env_file = out.join("chess-iam.env");

        let mut known: HashMap<String, String> = std::fs::read_to_string(&users_file)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| l.split_once(' '))
            .map(|(e, p)| (e.to_string(), p.to_string()))
            .collect();
        let mut lines =
            vec!["# Test accounts for this machine only: e-mail, then password.".to_string()];
        let mut report = Vec::new();

        // chess first: the access grants below need the application to exist.
        let mut setup = Args::default();
        setup
            .flags
            .insert("chess-origin".into(), a.many("chess-origin"));
        if !env_file.exists() {
            setup
                .flags
                .insert("rotate-secret".into(), vec![String::new()]);
        }
        let printed = self.setup_chess(&setup).await?;

        for (email, name) in [
            ("alice@example.test", "Alice Test"),
            ("bob@example.test", "Bob Test"),
        ] {
            let exists: Option<u64> =
                sqlx::query_scalar("SELECT id FROM iam_users WHERE email_normalized = ?")
                    .bind(
                        EmailAddress::parse(email)
                            .map_err(|e| e.message)?
                            .normalized,
                    )
                    .fetch_optional(&self.platform.pool)
                    .await
                    .map_err(s)?;
            let password = match (exists, known.remove(email)) {
                (Some(_), Some(password)) => password,
                (Some(_), None) => {
                    return Err(format!(
                        "{email} already exists but its password is not in {}. Use \"forgot password\" on the sign-in page, or start from an empty IAM database.",
                        users_file.display()
                    ));
                }
                (None, _) => {
                    let password = tokens::generate();
                    self.create_account(email, name, &password).await?;
                    password
                }
            };
            self.authz
                .grant_access(None, email, "chess", 1)
                .await
                .map_err(s)?;
            lines.push(format!("{email} {password}"));
            report.push(format!("  {email} ({name}) may play"));
        }
        write_private(&users_file, &(lines.join("\n") + "\n"))?;

        if !env_file.exists() {
            let settings: Vec<&str> = printed
                .lines()
                .map(str::trim)
                .filter(|l| l.starts_with("CHESS_"))
                .collect();
            write_private(&env_file, &(settings.join("\n") + "\n"))?;
        }
        report.push(format!("Passwords: {}", users_file.display()));
        report.push(format!(
            "Settings for the chess server: {}",
            env_file.display()
        ));
        Ok(report.join("\n"))
    }

    async fn user_list(&self) -> Result<String, String> {
        let rows: Vec<(String, String, String)> =
            sqlx::query_as("SELECT email, status, subject FROM iam_users ORDER BY id")
                .fetch_all(&self.platform.pool)
                .await
                .map_err(s)?;
        Ok(rows
            .into_iter()
            .map(|(e, st, sub)| format!("{e:<40} {st:<20} {sub}"))
            .collect::<Vec<_>>()
            .join("\n"))
    }

    /// Everything the chess application needs, in one go, safe to run again. Prints the settings to give the chess server.
    async fn setup_chess(&self, a: &Args) -> Result<String, String> {
        let origins = {
            let o = a.many("chess-origin");
            if o.is_empty() {
                vec!["http://localhost:8080".to_string()]
            } else {
                o
            }
        };
        let mut out = Vec::new();
        let app_exists: Option<u64> =
            sqlx::query_scalar("SELECT id FROM iam_applications WHERE app_key = 'chess'")
                .fetch_optional(&self.platform.pool)
                .await
                .map_err(s)?;
        if app_exists.is_none() {
            self.registry
                .register_application("chess", "Chess", "chess", false)
                .await
                .map_err(s)?;
            out.push("registered application chess".to_string());
        }
        self.registry
            .add_scope("chess", "chess", "Play chess")
            .await
            .map_err(s)?;
        for (role, name, perm) in [("CHESS_PLAYER", "Chess player", "chess.game.play")] {
            let _ = self.authz.create_role("chess", role, name).await;
            let _ = self.authz.create_permission("chess", perm).await;
            self.authz
                .map_permission("chess", role, perm)
                .await
                .map_err(s)?;
        }
        let redirects: Vec<String> = origins
            .iter()
            .map(|o| format!("{}/", o.trim_end_matches('/')))
            .collect();
        if self
            .registry
            .find_client("chess-web")
            .await
            .map_err(s)?
            .is_none()
        {
            self.registry
                .register_client(&NewClient {
                    app_key: "chess".into(),
                    client_id: "chess-web".into(),
                    name: "Chess board".into(),
                    public: true,
                    redirect_uris: redirects.clone(),
                    post_logout_uris: redirects.clone(),
                    scopes: vec!["openid".into(), "profile".into(), "chess".into()],
                    access_ttl_seconds: 300,
                    refresh_ttl_seconds: 14 * 24 * 3600,
                    allow_client_credentials: false,
                })
                .await
                .map_err(s)?;
            out.push(format!(
                "registered browser client chess-web for {}",
                redirects.join(", ")
            ));
        } else if !a.many("chess-origin").is_empty()
            && self
                .registry
                .set_redirect_uris("chess-web", &redirects, &redirects)
                .await
                .map_err(s)?
        {
            out.push(format!(
                "browser client chess-web now signs in at {}",
                redirects.join(", ")
            ));
        } else {
            out.push(
                "browser client chess-web already exists (its redirect addresses were not changed)"
                    .into(),
            );
        }
        let mut secret_line = String::from(
            "CHESS_IAM_API_CLIENT_SECRET=<unchanged: use --rotate-secret to make a new one>",
        );
        let api_new = self
            .registry
            .find_client("chess-api")
            .await
            .map_err(s)?
            .is_none();
        if api_new {
            self.registry
                .register_client(&NewClient {
                    app_key: "chess".into(),
                    client_id: "chess-api".into(),
                    name: "Chess back end".into(),
                    public: false,
                    redirect_uris: vec![],
                    post_logout_uris: vec![],
                    scopes: vec![
                        "chess".into(),
                        "iam.token.introspect".into(),
                        "iam.authz.read".into(),
                    ],
                    access_ttl_seconds: 300,
                    refresh_ttl_seconds: 3600,
                    allow_client_credentials: false,
                })
                .await
                .map_err(s)?;
            out.push("registered back-end client chess-api".into());
        }
        if api_new || a.switch("rotate-secret") {
            secret_line = format!(
                "CHESS_IAM_API_CLIENT_SECRET={}",
                self.registry
                    .create_client_secret("chess-api", "setup-chess")
                    .await
                    .map_err(s)?
            );
        }
        let issuer = &self.platform.config.issuer;
        out.push(String::new());
        out.push("Give the chess server these settings (the secret is shown only now):".into());
        out.push("  CHESS_AUTH=iam".into());
        out.push(format!("  CHESS_IAM_ISSUER={issuer}"));
        out.push("  CHESS_IAM_AUDIENCE=chess".into());
        out.push("  CHESS_IAM_CLIENT_ID=chess-web".into());
        out.push("  CHESS_IAM_API_CLIENT_ID=chess-api".into());
        out.push(format!("  {secret_line}"));
        out.push(String::new());
        out.push(
            "Everyone who signs in may play. To limit it: iam-server app access --app chess --restricted, then access grant."
                .into(),
        );
        Ok(out.join("\n"))
    }
}

/// Writes a file only its owner can read.
fn write_private(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn s(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn flags_repeat_switches_work_and_words_are_kept_apart() {
        let a = Args::parse(&v(
            "client register --id web --redirect a --redirect b --client-credentials --type public",
        ));
        assert_eq!(a.words, vec!["client", "register"]);
        assert_eq!(a.one("id"), Some("web"));
        assert_eq!(a.many("redirect"), vec!["a", "b"]);
        assert!(a.switch("client-credentials"));
        assert_eq!(a.one("client-credentials"), None, "a switch has no value");
        assert_eq!(a.one("type"), Some("public"));
        assert!(
            a.need("missing")
                .unwrap_err()
                .contains("--missing is required")
        );
    }
}
