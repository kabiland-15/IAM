mod common;

use common::*;
use iam_server::oauth::authz::Check;
use iam_server::oauth::registry::NewClient;

fn chk(p: &str) -> Check {
    Check {
        permission: p.into(),
        resource_type: None,
        resource_id: None,
    }
}

async fn chess_roles(w: &World) {
    w.authz
        .create_role("chess", "CHESS_PLAYER", "Player")
        .await
        .unwrap();
    w.authz
        .create_role("chess", "CHESS_ADMIN", "Administrator")
        .await
        .unwrap();
    for p in ["chess.game.play", "chess.game.delete", "chess.admin.users"] {
        w.authz.create_permission("chess", p).await.unwrap();
    }
    w.authz
        .map_permission("chess", "CHESS_PLAYER", "chess.game.play")
        .await
        .unwrap();
    w.authz
        .map_permission("chess", "CHESS_ADMIN", "chess.game.delete")
        .await
        .unwrap();
    w.authz
        .map_permission("chess", "CHESS_ADMIN", "chess.admin.users")
        .await
        .unwrap();
}

#[tokio::test]
async fn a_persons_context_is_their_roles_and_permissions_in_that_application_only() {
    let w = world!();
    chess_roles(&w).await;
    let (_, ada) = w.add_player("ada@example.com", "Ada Lovelace").await;
    w.authz
        .assign_role(Some("admin"), &ada, "chess", "CHESS_PLAYER", 1)
        .await
        .unwrap();
    let c = w.authz.context(&ada, "chess", 1).await.unwrap();
    assert!(c.active && c.app_access);
    assert_eq!(c.roles, vec!["CHESS_PLAYER"]);
    assert_eq!(c.permissions, vec!["chess.game.play"]);
    assert_eq!(
        (c.name.as_deref(), c.tenant_id.as_str(), c.cache_ttl_seconds),
        (Some("Ada Lovelace"), "1", 30)
    );

    // being a chess administrator grants nothing in another application
    w.registry
        .register_application("finance", "Finance", "finance", true)
        .await
        .unwrap();
    w.authz
        .assign_role(None, &ada, "chess", "CHESS_ADMIN", 1)
        .await
        .unwrap();
    w.authz
        .grant_access(None, &ada, "finance", 1)
        .await
        .unwrap();
    let f = w.authz.context(&ada, "finance", 1).await.unwrap();
    assert!(f.app_access && f.roles.is_empty() && f.permissions.is_empty());
    assert!(
        w.authz
            .context(&ada, "chess", 1)
            .await
            .unwrap()
            .permissions
            .contains(&"chess.admin.users".to_string())
    );
}

#[tokio::test]
async fn without_application_access_a_context_is_empty_and_unknown_people_and_apps_are_inactive() {
    let w = world!();
    chess_roles(&w).await;
    let (_, bob) = w.add_user("bob@example.com", PASSWORD, "Bob Builder").await;
    w.authz
        .assign_role(None, &bob, "chess", "CHESS_ADMIN", 1)
        .await
        .unwrap(); // a role without access is nothing
    let c = w.authz.context(&bob, "chess", 1).await.unwrap();
    assert!(c.active && !c.app_access && c.roles.is_empty() && c.permissions.is_empty());
    assert!(
        !w.authz
            .context("00000000-0000-4000-8000-000000000000", "chess", 1)
            .await
            .unwrap()
            .active
    );
    assert!(
        !w.authz
            .context(&bob, "no-such-app", 1)
            .await
            .unwrap()
            .active
    );
}

#[tokio::test]
async fn group_roles_inheritance_expiry_and_cycles() {
    let w = world!();
    chess_roles(&w).await;
    let (uid, ada) = w.add_player("ada@example.com", "Ada Lovelace").await;
    let pool = &w.db.pool;
    // a group that carries CHESS_PLAYER
    let g =
        sqlx::query("INSERT INTO iam_groups (tenant_id, group_key, name) VALUES (1,'club','Club')")
            .execute(pool)
            .await
            .unwrap()
            .last_insert_id();
    let role = |k: &str| format!("(SELECT id FROM iam_roles WHERE role_key = '{k}')");
    sqlx::query(&format!(
        "INSERT INTO iam_group_roles (group_id, role_id) VALUES ({g}, {})",
        role("CHESS_PLAYER")
    ))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO iam_group_members (group_id, user_id) VALUES (?,?)")
        .bind(g)
        .bind(uid)
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(
        w.authz.context(&ada, "chess", 1).await.unwrap().permissions,
        vec!["chess.game.play"]
    );

    // explicit inheritance: ADMIN inherits PLAYER, so an admin may play
    let app: u64 = sqlx::query_scalar("SELECT id FROM iam_applications WHERE app_key = 'chess'")
        .fetch_one(pool)
        .await
        .unwrap();
    sqlx::query(&format!("INSERT INTO iam_role_inheritance (application_id, role_id, inherited_role_id) VALUES ({app}, {}, {})", role("CHESS_ADMIN"), role("CHESS_PLAYER"))).execute(pool).await.unwrap();
    let (_, bob) = w.add_player("bob@example.com", "Bob Builder").await;
    w.authz
        .assign_role(None, &bob, "chess", "CHESS_ADMIN", 1)
        .await
        .unwrap();
    let c = w.authz.context(&bob, "chess", 1).await.unwrap();
    assert!(
        c.permissions.contains(&"chess.game.play".to_string())
            && c.permissions.contains(&"chess.game.delete".to_string())
    );

    // a cycle (PLAYER also inherits ADMIN) terminates and gives the same set
    sqlx::query(&format!("INSERT INTO iam_role_inheritance (application_id, role_id, inherited_role_id) VALUES ({app}, {}, {})", role("CHESS_PLAYER"), role("CHESS_ADMIN"))).execute(pool).await.unwrap();
    let again = w.authz.context(&bob, "chess", 1).await.unwrap();
    assert_eq!(again.permissions, c.permissions);

    // a time-boxed role stops counting
    let (cid, carol) = w.add_player("carol@example.com", "Carol Chess").await;
    sqlx::query(&format!("INSERT INTO iam_user_roles (user_id, role_id, tenant_id, expires_at) VALUES ({cid}, {}, 1, ?)", role("CHESS_ADMIN"))).bind(w.clock_now() + chrono::Duration::hours(1)).execute(pool).await.unwrap();
    assert!(
        w.authz
            .context(&carol, "chess", 1)
            .await
            .unwrap()
            .roles
            .contains(&"CHESS_ADMIN".to_string())
    );
    w.clock.advance(chrono::Duration::hours(2));
    assert!(
        !w.authz
            .context(&carol, "chess", 1)
            .await
            .unwrap()
            .roles
            .contains(&"CHESS_ADMIN".to_string())
    );
}

#[tokio::test]
async fn roles_are_per_tenant() {
    let w = world!();
    chess_roles(&w).await;
    sqlx::query("INSERT INTO iam_tenants (id, tenant_key, name) VALUES (2, 'second', 'Second')")
        .execute(&w.db.pool)
        .await
        .unwrap();
    let (_, ada) = w.add_player("ada@example.com", "Ada Lovelace").await;
    w.authz.grant_access(None, &ada, "chess", 2).await.unwrap();
    w.authz
        .assign_role(None, &ada, "chess", "CHESS_ADMIN", 2)
        .await
        .unwrap();
    assert!(
        w.authz
            .context(&ada, "chess", 1)
            .await
            .unwrap()
            .roles
            .is_empty()
    );
    assert_eq!(
        w.authz.context(&ada, "chess", 2).await.unwrap().roles,
        vec!["CHESS_ADMIN"]
    );
}

#[tokio::test]
async fn bulk_checks_include_resource_level_grants() {
    let w = world!();
    chess_roles(&w).await;
    let (uid, ada) = w.add_player("ada@example.com", "Ada Lovelace").await;
    w.authz
        .assign_role(None, &ada, "chess", "CHESS_PLAYER", 1)
        .await
        .unwrap();
    let (app, perm): (u64, u64) = (
        sqlx::query_scalar("SELECT id FROM iam_applications WHERE app_key='chess'")
            .fetch_one(&w.db.pool)
            .await
            .unwrap(),
        sqlx::query_scalar(
            "SELECT id FROM iam_permissions WHERE permission_key='chess.game.delete'",
        )
        .fetch_one(&w.db.pool)
        .await
        .unwrap(),
    );
    sqlx::query("INSERT INTO iam_resource_permissions (user_id, application_id, permission_id, tenant_id, resource_type, resource_id) VALUES (?,?,?,1,'game','g-17')").bind(uid).bind(app).bind(perm).execute(&w.db.pool).await.unwrap();
    let r = w
        .authz
        .check(
            &ada,
            "chess",
            1,
            &[
                chk("chess.game.play"),
                chk("chess.game.delete"),
                Check {
                    permission: "chess.game.delete".into(),
                    resource_type: Some("game".into()),
                    resource_id: Some("g-17".into()),
                },
                Check {
                    permission: "chess.game.delete".into(),
                    resource_type: Some("game".into()),
                    resource_id: Some("g-18".into()),
                },
                chk("chess.nonexistent"),
            ],
        )
        .await
        .unwrap();
    assert_eq!(r, vec![true, false, true, false, false]);
    // no access to the application: nothing, not even the resource grant
    w.authz
        .revoke_access(None, &ada, "chess", 1, "x")
        .await
        .unwrap();
    assert_eq!(
        w.authz
            .check(&ada, "chess", 1, &[chk("chess.game.play")])
            .await
            .unwrap(),
        vec![false]
    );
}

#[tokio::test]
async fn every_change_of_rights_moves_the_version_an_application_caches_by() {
    let w = world!();
    chess_roles(&w).await;
    let (_, ada) = w.add_player("ada@example.com", "Ada Lovelace").await;
    let v = |c: iam_server::oauth::authz::Context| (c.authz_version, c.policy_epoch);
    let v0 = v(w.authz.context(&ada, "chess", 1).await.unwrap());
    w.authz
        .assign_role(None, &ada, "chess", "CHESS_PLAYER", 1)
        .await
        .unwrap();
    let v1 = v(w.authz.context(&ada, "chess", 1).await.unwrap());
    assert!(v1.0 > v0.0);
    assert!(
        w.authz
            .unassign_role(None, &ada, "chess", "CHESS_PLAYER", 1)
            .await
            .unwrap()
    );
    let v2 = v(w.authz.context(&ada, "chess", 1).await.unwrap());
    assert!(v2.0 > v1.0);
    w.authz
        .create_permission("chess", "chess.extra")
        .await
        .unwrap();
    w.authz
        .map_permission("chess", "CHESS_PLAYER", "chess.extra")
        .await
        .unwrap();
    assert!(
        v(w.authz.context(&ada, "chess", 1).await.unwrap()).1 > v2.1,
        "changing a role's definition moves the application's epoch"
    );
    let audited: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iam_audit_logs WHERE action LIKE 'user.role.%' OR action LIKE 'user.access.%'").fetch_one(&w.db.pool).await.unwrap();
    assert!(audited >= 3, "every assignment is in the audit trail");
}

#[tokio::test]
async fn bad_administration_requests_are_refused_clearly() {
    let w = world!();
    chess_roles(&w).await;
    assert!(
        w.authz
            .create_role("chess", "lower_case", "x")
            .await
            .unwrap_err()
            .to_string()
            .contains("UPPER_CASE")
    );
    assert!(
        w.authz
            .create_role("chess", "CHESS_PLAYER", "x")
            .await
            .unwrap_err()
            .to_string()
            .contains("already exists")
    );
    assert!(
        w.authz
            .create_permission("chess", "finance.invoice.read")
            .await
            .unwrap_err()
            .to_string()
            .contains("must start with 'chess.'")
    );
    assert!(
        w.authz
            .map_permission("chess", "CHESS_PLAYER", "chess.unknown")
            .await
            .is_err()
    );
    assert!(
        w.authz
            .assign_role(None, "nobody@example.com", "chess", "CHESS_PLAYER", 1)
            .await
            .unwrap_err()
            .to_string()
            .contains("no such user")
    );
    assert!(
        w.authz
            .assign_role(None, "nobody", "no-app", "X", 1)
            .await
            .is_err()
    );
}

fn client(app: &str, id: &str) -> NewClient {
    NewClient {
        app_key: app.into(),
        client_id: id.into(),
        name: id.into(),
        public: true,
        redirect_uris: vec!["https://app.example.com/".into()],
        post_logout_uris: vec![],
        scopes: vec!["openid".into()],
        access_ttl_seconds: 300,
        refresh_ttl_seconds: 3600,
        allow_client_credentials: false,
    }
}

#[tokio::test]
async fn the_registry_refuses_unsafe_registrations() {
    let w = world!();
    w.registry
        .register_application("inventory", "Inventory", "inventory", true)
        .await
        .unwrap();
    w.registry
        .add_scope("inventory", "inventory.read", "")
        .await
        .unwrap();
    let refused = |r: Result<u64, iam_server::oauth::registry::RegistryError>, needle: &str| {
        let e = r.expect_err(needle).to_string();
        assert!(e.contains(needle), "{e}");
    };
    refused(
        w.registry
            .register_client(&NewClient {
                redirect_uris: vec!["http://app.example.com/".into()],
                ..client("chess", "c1")
            })
            .await,
        "http redirect URIs are only allowed for localhost",
    );
    refused(
        w.registry
            .register_client(&NewClient {
                redirect_uris: vec!["https://*.example.com/".into()],
                ..client("chess", "c2")
            })
            .await,
        "wildcard",
    );
    refused(
        w.registry
            .register_client(&NewClient {
                redirect_uris: vec![],
                ..client("chess", "c3")
            })
            .await,
        "redirect URI",
    );
    refused(
        w.registry
            .register_client(&NewClient {
                scopes: vec!["inventory.read".into()],
                ..client("chess", "c4")
            })
            .await,
        "belongs to another application",
    );
    refused(
        w.registry
            .register_client(&NewClient {
                scopes: vec!["iam.admin".into()],
                ..client("chess", "c5")
            })
            .await,
        "belongs to the IAM itself",
    );
    refused(
        w.registry
            .register_client(&NewClient {
                scopes: vec!["nonsense".into()],
                ..client("chess", "c6")
            })
            .await,
        "unknown scope",
    );
    refused(
        w.registry
            .register_client(&NewClient {
                allow_client_credentials: true,
                ..client("chess", "c7")
            })
            .await,
        "public client can never use client_credentials",
    );
    refused(
        w.registry
            .register_client(&NewClient {
                access_ttl_seconds: 86400,
                ..client("chess", "c8")
            })
            .await,
        "lifetimes",
    );
    refused(
        w.registry
            .register_client(&client("chess", "chess-web"))
            .await,
        "already exists",
    );
    refused(
        w.registry.register_client(&client("nope", "c9")).await,
        "no application",
    );
    assert!(
        w.registry
            .add_scope("chess", "inventory.read", "")
            .await
            .unwrap_err()
            .to_string()
            .contains("must be 'chess'")
    );
    assert!(
        w.registry
            .create_client_secret("chess-web", "x")
            .await
            .unwrap_err()
            .to_string()
            .contains("public client has no secret")
    );
    // IAM's own scopes can be held by the IAM's own clients only
    w.registry
        .register_client(&NewClient {
            app_key: "iam".into(),
            scopes: vec!["iam.admin".into()],
            ..client("iam", "iam-admin-ui")
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn client_secrets_are_stored_keyed_can_be_rotated_and_expire() {
    let w = world!();
    let pk: u64 =
        sqlx::query_scalar("SELECT id FROM iam_oauth_clients WHERE client_id = 'chess-api'")
            .fetch_one(&w.db.pool)
            .await
            .unwrap();
    assert!(
        w.registry
            .verify_client_secret(pk, &w.api_secret)
            .await
            .unwrap()
    );
    assert!(!w.registry.verify_client_secret(pk, "wrong").await.unwrap());
    let stored: Vec<String> =
        sqlx::query_scalar("SELECT secret_hash FROM iam_oauth_client_secrets")
            .fetch_all(&w.db.pool)
            .await
            .unwrap();
    assert!(
        stored.iter().all(|h| h.len() == 64 && *h != w.api_secret),
        "the secret is never stored"
    );
    // rotation: a second secret works alongside the first, then the first is revoked
    let second = w
        .registry
        .create_client_secret("chess-api", "rotation")
        .await
        .unwrap();
    assert!(
        w.registry.verify_client_secret(pk, &second).await.unwrap()
            && w.registry
                .verify_client_secret(pk, &w.api_secret)
                .await
                .unwrap()
    );
    sqlx::query(
        "UPDATE iam_oauth_client_secrets SET revoked_at = NOW(6) WHERE description = 'test'",
    )
    .execute(&w.db.pool)
    .await
    .unwrap();
    assert!(
        !w.registry
            .verify_client_secret(pk, &w.api_secret)
            .await
            .unwrap()
            && w.registry.verify_client_secret(pk, &second).await.unwrap()
    );
    sqlx::query(
        "UPDATE iam_oauth_client_secrets SET expires_at = ? WHERE description = 'rotation'",
    )
    .bind(w.clock_now() + chrono::Duration::hours(1))
    .execute(&w.db.pool)
    .await
    .unwrap();
    w.clock.advance(chrono::Duration::hours(2));
    assert!(!w.registry.verify_client_secret(pk, &second).await.unwrap());
}

#[tokio::test]
async fn cors_origins_come_from_active_clients_redirect_uris_only() {
    let w = world!();
    assert_eq!(
        w.registry.allowed_origins().await.unwrap(),
        vec!["http://localhost:8080".to_string()]
    );
    w.registry
        .set_client_status("chess-web", false)
        .await
        .unwrap();
    assert!(w.registry.allowed_origins().await.unwrap().is_empty());
}
