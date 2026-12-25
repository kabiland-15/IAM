//! The database enforces the security design itself: uniqueness of identity, one ACTIVE signing key, application isolation of roles and
//! permissions, client-type rules, refresh-rotation races. Ported from the Java edition's `SchemaMigrationTest`.

use iam_server::testkit::TestDb;
use sqlx::Row;

macro_rules! db {
    () => {
        match TestDb::try_new().await {
            Some(db) => db,
            None => return,
        }
    };
}

async fn exec(db: &TestDb, sql: &str) -> Result<(), sqlx::Error> {
    sqlx::query(sql).execute(&db.pool).await.map(|_| ())
}

async fn count(db: &TestDb, sql: &str) -> i64 {
    sqlx::query_scalar::<_, i64>(sql)
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

fn err(r: Result<(), sqlx::Error>) -> String {
    r.expect_err("the database should have refused this")
        .to_string()
}

async fn user(db: &TestDb, subject: &str, email: &str, status: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO iam_users (subject, email, email_normalized, status) VALUES (?,?,?,?)")
        .bind(subject)
        .bind(email)
        .bind(email.to_lowercase())
        .bind(status)
        .execute(&db.pool)
        .await
        .map(|_| ())
}

async fn app(db: &TestDb, key: &str) -> u64 {
    sqlx::query(&format!(
        "INSERT INTO iam_applications (app_key, name, audience) VALUES ('{key}','{key}','{key}')"
    ))
    .execute(&db.pool)
    .await
    .unwrap()
    .last_insert_id()
}

async fn client(
    db: &TestDb,
    app: u64,
    id: &str,
    kind: &str,
    auth: &str,
    pkce: u8,
) -> Result<u64, sqlx::Error> {
    sqlx::query(&format!("INSERT INTO iam_oauth_clients (application_id, client_id, client_name, client_type, token_endpoint_auth_method, require_pkce) VALUES ({app},'{id}','{id}','{kind}','{auth}',{pkce})")).execute(&db.pool).await.map(|r| r.last_insert_id())
}

#[tokio::test]
async fn migrations_apply_and_every_table_of_the_design_exists() {
    let db = db!();
    for table in [
        "iam_users",
        "iam_user_credentials",
        "iam_external_identities",
        "iam_user_profiles",
        "iam_email_verifications",
        "iam_password_resets",
        "iam_applications",
        "iam_oauth_clients",
        "iam_oauth_client_redirect_uris",
        "iam_roles",
        "iam_permissions",
        "iam_role_permissions",
        "iam_user_roles",
        "iam_groups",
        "iam_group_members",
        "iam_group_roles",
        "iam_user_app_access",
        "iam_oauth_consents",
        "iam_sessions",
        "iam_refresh_tokens",
        "iam_authentication_events",
        "iam_audit_logs",
        "iam_signing_keys",
        "iam_outbox_messages",
    ] {
        assert_eq!(count(&db, &format!("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = '{table}'")).await, 1, "{table}");
    }
    assert_eq!(count(&db, "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name='iam_sessions' AND column_name='token_hash'").await, 1, "the Rust-edition session cookie digest");
}

#[tokio::test]
async fn migrations_seed_reference_data_but_never_an_account_a_password_a_client_or_a_business_application()
 {
    let db = db!();
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM iam_scopes WHERE application_id IS NULL"
        )
        .await,
        5
    );
    let apps: Vec<String> = sqlx::query_scalar("SELECT app_key FROM iam_applications")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(apps, vec!["iam".to_string()]);
    for t in [
        "iam_users",
        "iam_user_credentials",
        "iam_oauth_clients",
        "iam_oauth_client_secrets",
        "iam_sessions",
        "iam_user_roles",
        "iam_signing_keys",
    ] {
        assert_eq!(
            count(&db, &format!("SELECT COUNT(*) FROM {t}")).await,
            0,
            "{t} must be empty after migration"
        );
    }
    let all = count(&db, "SELECT COUNT(*) FROM iam_permissions p JOIN iam_applications a ON a.id=p.application_id WHERE a.app_key='iam'").await;
    let sa = count(&db, "SELECT COUNT(*) FROM iam_role_permissions rp JOIN iam_roles r ON r.id=rp.role_id WHERE r.role_key='IAM_SUPER_ADMIN'").await;
    assert_eq!(sa, all);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM iam_role_permissions rp JOIN iam_roles r ON r.id=rp.role_id JOIN iam_permissions p ON p.id=rp.permission_id WHERE r.role_key='IAM_AUDITOR' AND p.action <> 'read'").await, 0);
}

#[tokio::test]
async fn identity_is_unique_exact_and_status_is_a_closed_set() {
    let db = db!();
    user(
        &db,
        "11111111-1111-4111-8111-111111111111",
        "dup@example.com",
        "ACTIVE",
    )
    .await
    .unwrap();
    assert!(
        err(user(
            &db,
            "22222222-2222-4222-8222-222222222222",
            "dup@example.com",
            "ACTIVE"
        )
        .await
        .map(|_| ()))
        .contains("Duplicate")
    );
    assert!(
        err(user(
            &db,
            "11111111-1111-4111-8111-111111111111",
            "other@example.com",
            "ACTIVE"
        )
        .await
        .map(|_| ()))
        .contains("Duplicate")
    );
    // exact, accent-sensitive: 'jose' and 'josé' are two people
    user(
        &db,
        "33333333-3333-4333-8333-333333333331",
        "jose@example.com",
        "ACTIVE",
    )
    .await
    .unwrap();
    user(
        &db,
        "33333333-3333-4333-8333-333333333332",
        "jos\u{e9}@example.com",
        "ACTIVE",
    )
    .await
    .unwrap();
    assert!(
        err(user(
            &db,
            "44444444-4444-4444-8444-444444444444",
            "bad@example.com",
            "SUPERUSER"
        )
        .await
        .map(|_| ()))
        .contains("ck_users_status")
    );
}

#[tokio::test]
async fn client_type_rules_and_forbidden_grants_are_enforced_by_the_database() {
    let db = db!();
    let a = app(&db, "clients-app").await;
    assert!(
        err(
            client(&db, a, "pub-secret", "PUBLIC", "client_secret_basic", 1)
                .await
                .map(|_| ())
        )
        .contains("ck_oauth_clients_public")
    );
    assert!(
        err(client(&db, a, "pub-nopkce", "PUBLIC", "none", 0)
            .await
            .map(|_| ()))
        .contains("ck_oauth_clients_public")
    );
    client(&db, a, "pub-ok", "PUBLIC", "none", 1).await.unwrap();
    assert!(
        err(client(&db, a, "conf-none", "CONFIDENTIAL", "none", 1)
            .await
            .map(|_| ()))
        .contains("ck_oauth_clients_public")
    );
    assert!(
        err(
            client(&db, a, "conf-post", "CONFIDENTIAL", "client_secret_post", 1)
                .await
                .map(|_| ())
        )
        .contains("ck_oauth_clients_auth")
    );
    let c = client(
        &db,
        a,
        "conf-basic",
        "CONFIDENTIAL",
        "client_secret_basic",
        1,
    )
    .await
    .unwrap();
    exec(
        &db,
        &format!("INSERT INTO iam_oauth_client_grant_types VALUES ({c}, 'authorization_code')"),
    )
    .await
    .unwrap();
    for forbidden in ["password", "implicit"] {
        assert!(
            err(exec(
                &db,
                &format!("INSERT INTO iam_oauth_client_grant_types VALUES ({c}, '{forbidden}')")
            )
            .await)
            .contains("ck_grant_types")
        );
    }
}

#[tokio::test]
async fn a_role_cannot_be_given_a_permission_of_another_application() {
    let db = db!();
    let (m, f) = (app(&db, "mfg-iso").await, app(&db, "fin-iso").await);
    let role = sqlx::query(&format!(
        "INSERT INTO iam_roles (application_id, role_key, name) VALUES ({m},'MFG_ADMIN','x')"
    ))
    .execute(&db.pool)
    .await
    .unwrap()
    .last_insert_id();
    let foreign = sqlx::query(&format!("INSERT INTO iam_permissions (application_id, permission_key) VALUES ({f},'fin-iso.invoice.create')")).execute(&db.pool).await.unwrap().last_insert_id();
    assert!(err(exec(&db, &format!("INSERT INTO iam_role_permissions (application_id, role_id, permission_id) VALUES ({m},{role},{foreign})")).await).contains("fk_role_permissions_perm"));
    assert!(err(exec(&db, &format!("INSERT INTO iam_role_permissions (application_id, role_id, permission_id) VALUES ({f},{role},{foreign})")).await).contains("fk_role_permissions_role"));
}

#[tokio::test]
async fn there_can_be_only_one_active_signing_key_per_algorithm_and_only_asymmetric_algorithms() {
    let db = db!();
    let key = |kid: &str, alg: &str, st: &str| {
        format!(
            "INSERT INTO iam_signing_keys (kid, algorithm, status, public_jwk, kek_id) VALUES ('{kid}','{alg}','{st}', JSON_OBJECT('kid','{kid}'), 'k')"
        )
    };
    exec(&db, &key("k1", "ES256", "ACTIVE")).await.unwrap();
    assert!(err(exec(&db, &key("k2", "ES256", "ACTIVE")).await).contains("Duplicate"));
    exec(&db, &key("k3", "ES256", "PENDING")).await.unwrap();
    exec(&db, &key("k4", "RS256", "ACTIVE")).await.unwrap();
    assert!(err(exec(&db, &key("kn", "none", "PENDING")).await).contains("ck_signing_keys_alg"));
    assert!(err(exec(&db, &key("kh", "HS256", "PENDING")).await).contains("ck_signing_keys_alg"));
}

#[tokio::test]
async fn exactly_one_concurrent_refresh_wins_the_conditional_update() {
    let db = db!();
    user(
        &db,
        "99999999-9999-4999-8999-999999999999",
        "rt@example.com",
        "ACTIVE",
    )
    .await
    .unwrap();
    let uid: u64 = sqlx::query("SELECT id FROM iam_users LIMIT 1")
        .fetch_one(&db.pool)
        .await
        .unwrap()
        .get(0);
    let a = app(&db, "rt-app").await;
    let c = client(
        &db,
        a,
        "rt-client",
        "CONFIDENTIAL",
        "client_secret_basic",
        1,
    )
    .await
    .unwrap();
    exec(&db, &format!("INSERT INTO iam_oauth_authorizations (id, client_pk, user_id, principal_name, grant_type) VALUES ('fam', {c}, {uid}, 'sub', 'authorization_code')")).await.unwrap();
    let h = "b".repeat(64);
    exec(&db, &format!("INSERT INTO iam_refresh_tokens (token_hash, authorization_id, client_pk, user_id, expires_at) VALUES ('{h}','fam',{c},{uid}, NOW(6) + INTERVAL 1 DAY)")).await.unwrap();
    let rotate = format!(
        "UPDATE iam_refresh_tokens SET status='ROTATED', rotated_at=NOW(6) WHERE token_hash='{h}' AND status='ACTIVE'"
    );
    let (r1, r2) = tokio::join!(
        sqlx::query(&rotate).execute(&db.pool),
        sqlx::query(&rotate).execute(&db.pool)
    );
    assert_eq!(
        r1.unwrap().rows_affected() + r2.unwrap().rows_affected(),
        1,
        "the loser must observe ROTATED and be treated as reuse"
    );
}

#[tokio::test]
async fn audit_tables_are_partitioned_with_a_catch_all_and_the_session_cookie_digest_is_unique() {
    let db = db!();
    for table in ["iam_audit_logs", "iam_authentication_events"] {
        let parts: Vec<String> = sqlx::query_scalar("SELECT partition_name FROM information_schema.partitions WHERE table_schema = DATABASE() AND table_name = ?").bind(table).fetch_all(&db.pool).await.unwrap();
        assert!(
            parts.contains(&"p_max".to_string()) && parts.contains(&"p202701".to_string()),
            "{table}: {parts:?}"
        );
    }
    exec(&db, "INSERT INTO iam_audit_logs (occurred_at, actor_type, action, outcome) VALUES ('2099-01-01 00:00:00','SYSTEM','far-future','SUCCESS')").await.unwrap();
    user(
        &db,
        "55555555-5555-4555-8555-555555555555",
        "s@example.com",
        "ACTIVE",
    )
    .await
    .unwrap();
    let uid: u64 = sqlx::query("SELECT id FROM iam_users LIMIT 1")
        .fetch_one(&db.pool)
        .await
        .unwrap()
        .get(0);
    let session = |sid: &str, hash: &str| {
        format!(
            "INSERT INTO iam_sessions (sid, token_hash, user_id, login_method, amr, auth_time, idle_timeout_seconds, absolute_expires_at) VALUES ('{sid}','{hash}',{uid},'PASSWORD','pwd',NOW(6),3600,NOW(6)+INTERVAL 1 DAY)"
        )
    };
    exec(&db, &session("s1", &"c".repeat(64))).await.unwrap();
    assert!(err(exec(&db, &session("s2", &"c".repeat(64))).await).contains("Duplicate"));
}
