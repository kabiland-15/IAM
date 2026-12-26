mod common;

use std::sync::{Arc, Mutex};

use chrono::NaiveDate;
use common::web::*;
use common::*;
use iam_server::cli::Cli;
use iam_server::jobs;

fn cli(w: &World, password: Option<&str>) -> Cli {
    let site = w.site();
    let pw = Arc::new(Mutex::new(password.map(String::from)));
    Cli {
        platform: w.platform.clone(),
        registry: w.registry.clone(),
        authz: w.authz.clone(),
        keys: w.keys.clone(),
        accounts: site.accounts,
        read_password: Box::new(move || pw.lock().unwrap().clone()),
    }
}

async fn run(c: &Cli, line: &str) -> Result<String, String> {
    let args: Vec<String> = line.split_whitespace().map(String::from).collect();
    c.run(&args).await
}

/// A world with nothing registered, like a fresh install.
async fn fresh() -> Option<(iam_server::testkit::TestDb, World)> {
    // World::new registers chess for the other tests; for the CLI we want a clean database, so build the services by hand on a new schema
    let w = World::new().await?;
    for t in [
        "iam_oauth_client_secrets",
        "iam_oauth_client_scopes",
        "iam_oauth_client_grant_types",
        "iam_oauth_client_redirect_uris",
        "iam_oauth_client_post_logout_uris",
        "iam_oauth_clients",
    ] {
        sqlx::query(&format!("DELETE FROM {t}"))
            .execute(&w.db.pool)
            .await
            .unwrap();
    }
    sqlx::query("DELETE FROM iam_scopes WHERE name = 'chess'")
        .execute(&w.db.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM iam_applications WHERE app_key = 'chess'")
        .execute(&w.db.pool)
        .await
        .unwrap();
    let db = iam_server::testkit::TestDb::try_new().await?;
    Some((db, w))
}

#[tokio::test]
async fn setup_chess_registers_everything_once_prints_the_settings_and_never_prints_the_secret_again()
 {
    let Some((_unused, w)) = fresh().await else {
        return;
    };
    let c = cli(&w, None);
    let out = run(&c, "setup-chess --chess-origin http://localhost:8080")
        .await
        .unwrap();
    for line in [
        "CHESS_AUTH=iam",
        "CHESS_IAM_ISSUER=https://iam.test.example",
        "CHESS_IAM_AUDIENCE=chess",
        "CHESS_IAM_CLIENT_ID=chess-web",
        "CHESS_IAM_API_CLIENT_ID=chess-api",
        "CHESS_IAM_API_CLIENT_SECRET=",
    ] {
        assert!(out.contains(line), "{line} missing in:\n{out}");
    }
    let secret = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("CHESS_IAM_API_CLIENT_SECRET="))
        .unwrap()
        .to_string();
    assert_eq!(secret.len(), 43);

    // what it registered works
    let web = w.registry.find_client("chess-web").await.unwrap().unwrap();
    assert!(
        web.public
            && web.redirect_uris == vec!["http://localhost:8080/".to_string()]
            && web.post_logout_uris == vec!["http://localhost:8080/".to_string()]
    );
    assert!(
        web.scope("chess").is_some()
            && web.scope("profile").is_some()
            && web.scope("iam.admin").is_none()
    );
    let api = w.registry.find_client("chess-api").await.unwrap().unwrap();
    assert!(
        !api.public
            && api.scope("iam.token.introspect").is_some()
            && api.scope("iam.authz.read").is_some()
    );
    assert!(
        w.registry
            .verify_client_secret(api.pk, &secret)
            .await
            .unwrap()
    );

    // again: nothing new, no secret shown
    let again = run(&c, "setup-chess --chess-origin http://localhost:8080")
        .await
        .unwrap();
    assert!(
        again.contains("already exists")
            && !again.contains(&secret)
            && again.contains("<unchanged"),
        "{again}"
    );
    // the application moved to a domain: the same command with the new address replaces the redirect URIs
    let moved = run(&c, "setup-chess --chess-origin https://chess.test.example")
        .await
        .unwrap();
    assert!(
        moved.contains("now signs in at https://chess.test.example/"),
        "{moved}"
    );
    let web = w.registry.find_client("chess-web").await.unwrap().unwrap();
    let new = vec!["https://chess.test.example/".to_string()];
    assert!(web.redirect_uris == new && web.post_logout_uris == new);
    // without an address nothing is touched
    run(&c, "setup-chess").await.unwrap();
    let web = w.registry.find_client("chess-web").await.unwrap().unwrap();
    assert_eq!(web.redirect_uris, new);
    // any application can be moved by hand, and a plain-http domain is refused without changing anything
    assert!(
        run(
            &c,
            "client set-redirects --id chess-web --redirect http://chess.test.example/"
        )
        .await
        .is_err()
    );
    let web = w.registry.find_client("chess-web").await.unwrap().unwrap();
    assert_eq!(web.redirect_uris, new);
    let by_hand = run(
        &c,
        "client set-redirects --id chess-web --redirect http://localhost:8080/",
    )
    .await
    .unwrap();
    assert!(by_hand.contains("now signs in at"), "{by_hand}");
    // a deliberate rotation makes a second, working secret
    let rotated = run(&c, "setup-chess --rotate-secret").await.unwrap();
    let second = rotated
        .lines()
        .find_map(|l| l.trim().strip_prefix("CHESS_IAM_API_CLIENT_SECRET="))
        .unwrap();
    assert_ne!(second, secret);
    assert!(
        w.registry
            .verify_client_secret(api.pk, second)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn creating_a_user_reads_the_password_from_stdin_applies_the_policy_and_leaks_nothing() {
    let Some((_u, w)) = fresh().await else { return };
    let created = run(
        &cli(&w, Some("correct horse battery staple")),
        "user create --email Friend@Example.com --name Fran_Friend --password-stdin",
    )
    .await
    .unwrap();
    assert!(
        created.contains("Friend@example.com") || created.contains("Created"),
        "{created}"
    );
    assert!(
        w.sign_in("friend@example.com", "correct horse battery staple")
            .await
            .is_ok()
    );
    // no password flag, a weak password, a duplicate, an invalid address
    assert!(
        run(
            &cli(&w, Some("x")),
            "user create --email a@example.com --name A"
        )
        .await
        .unwrap_err()
        .contains("--password-stdin")
    );
    assert!(
        run(
            &cli(&w, Some("short")),
            "user create --email a@example.com --name A --password-stdin"
        )
        .await
        .unwrap_err()
        .contains("password")
    );
    assert!(
        run(
            &cli(&w, Some("correct horse battery staple")),
            "user create --email friend@example.com --name A --password-stdin"
        )
        .await
        .unwrap_err()
        .contains("already has an account")
    );
    assert!(
        run(
            &cli(&w, Some("correct horse battery staple")),
            "user create --email nope --name A --password-stdin"
        )
        .await
        .is_err()
    );
    assert!(
        run(
            &cli(&w, None),
            "user create --email b@example.com --name B --password-stdin"
        )
        .await
        .unwrap_err()
        .contains("no password")
    );
    let leaked: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iam_audit_logs WHERE CAST(details AS CHAR) LIKE '%battery%' OR target_id LIKE '%battery%'").fetch_one(&w.db.pool).await.unwrap();
    assert_eq!(leaked, 0);
    let listing = run(&cli(&w, None), "user list").await.unwrap();
    assert!(
        listing.contains("Friend@example.com")
            && listing.contains("ACTIVE")
            && !listing.contains("argon2")
    );
}

#[tokio::test]
async fn administration_commands_work_and_explain_their_refusals() {
    let Some((_u, w)) = fresh().await else { return };
    let c = cli(&w, Some("correct horse battery staple"));
    run(
        &c,
        "app register --key inventory --name Inventory --restricted",
    )
    .await
    .unwrap();
    assert!(
        run(&c, "app register --key inventory --name Again")
            .await
            .unwrap_err()
            .contains("already exists")
    );
    run(
        &c,
        "app scope --app inventory --name inventory.read --description read",
    )
    .await
    .unwrap();
    assert!(
        run(&c, "app scope --app inventory --name stock.read")
            .await
            .unwrap_err()
            .contains("must be 'inventory'")
    );
    run(&c, "client register --app inventory --id inv-web --type public --redirect https://inv.example.com/ --scope openid --scope inventory.read").await.unwrap();
    assert!(run(&c, "client register --app inventory --id bad --type public --redirect http://inv.example.com/ --scope openid").await.unwrap_err().contains("localhost"));
    assert!(
        run(
            &c,
            "client register --app inventory --id bad2 --type secret --redirect https://x/"
        )
        .await
        .unwrap_err()
        .contains("public or confidential")
    );
    run(&c, "client register --app inventory --id inv-api --type confidential --scope inventory.read --scope iam.token.introspect").await.unwrap();
    assert!(
        run(&c, "client secret --id inv-web")
            .await
            .unwrap_err()
            .contains("public client has no secret")
    );
    assert!(
        run(&c, "client secret --id inv-api")
            .await
            .unwrap()
            .contains("only time it is shown")
    );
    run(&c, "client disable --id inv-web").await.unwrap();
    assert!(
        !w.registry
            .find_client("inv-web")
            .await
            .unwrap()
            .unwrap()
            .active
    );
    run(
        &c,
        "user create --email ada@example.com --name Ada_Lovelace --password-stdin",
    )
    .await
    .unwrap();
    run(&c, "role create --app inventory --key INV_USER --name User")
        .await
        .unwrap();
    run(
        &c,
        "permission create --app inventory --key inventory.stock.read",
    )
    .await
    .unwrap();
    run(
        &c,
        "role map --app inventory --role INV_USER --permission inventory.stock.read",
    )
    .await
    .unwrap();
    run(&c, "access grant --user ada@example.com --app inventory")
        .await
        .unwrap();
    run(
        &c,
        "role assign --user ada@example.com --app inventory --role INV_USER",
    )
    .await
    .unwrap();
    let subject: String = sqlx::query_scalar(
        "SELECT subject FROM iam_users WHERE email_normalized = 'ada@example.com'",
    )
    .fetch_one(&w.db.pool)
    .await
    .unwrap();
    assert_eq!(
        w.authz
            .context(&subject, "inventory", 1)
            .await
            .unwrap()
            .permissions,
        vec!["inventory.stock.read"]
    );
    assert!(
        run(
            &c,
            "access revoke --user ada@example.com --app inventory --reason left"
        )
        .await
        .unwrap()
        .contains("no longer")
    );
    assert!(
        !w.authz
            .context(&subject, "inventory", 1)
            .await
            .unwrap()
            .app_access
    );
    run(&c, "user suspend --email ada@example.com --reason test")
        .await
        .unwrap();
    assert!(
        w.sign_in("ada@example.com", "correct horse battery staple")
            .await
            .is_err()
    );
    run(&c, "user reactivate --email ada@example.com")
        .await
        .unwrap();
    assert!(
        w.sign_in("ada@example.com", "correct horse battery staple")
            .await
            .is_ok()
    );
    assert!(
        run(&c, "frobnicate now")
            .await
            .unwrap_err()
            .contains("unknown command")
    );
    assert!(
        run(&c, "client register --app inventory")
            .await
            .unwrap_err()
            .contains("is required")
    );
    assert!(run(&c, "").await.unwrap().contains("iam-server migrate"));
}

#[tokio::test]
async fn key_commands_rotate_in_two_steps() {
    let Some((_u, w)) = fresh().await else { return };
    let c = cli(&w, None);
    assert!(run(&c, "keys list").await.unwrap().contains("ACTIVE"));
    assert!(
        run(&c, "keys rotate")
            .await
            .unwrap()
            .contains("Published a new key")
    );
    assert!(
        run(&c, "keys rotate")
            .await
            .unwrap()
            .contains("already under way")
    );
    assert!(run(&c, "keys list").await.unwrap().contains("PENDING"));
    assert!(run(&c, "keys promote").await.unwrap().contains("now signs"));
    let list = run(&c, "keys list").await.unwrap();
    assert!(
        list.contains("RETIRED") && list.contains("ACTIVE"),
        "{list}"
    );
    assert!(
        run(&c, "keys promote")
            .await
            .unwrap()
            .contains("no pending key")
    );
}

// ------------------------------------------------------------------------------------------------ jobs

async fn partitions(w: &World, table: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT CAST(partition_name AS CHAR) FROM information_schema.partitions WHERE table_schema = DATABASE() AND table_name = ? ORDER BY partition_ordinal_position").bind(table).fetch_all(&w.db.pool).await.unwrap()
}

#[tokio::test]
async fn partitions_stay_ahead_of_the_calendar_and_old_months_are_dropped_with_their_rows() {
    let Some(w) = World::new().await else { return };
    let day = |y, m, d| NaiveDate::from_ymd_opt(y, m, d).unwrap();
    // the migration created p202612..p202703; running on a date inside that range adds the months that are missing
    let done = jobs::maintain_partitions(&w.db.pool, day(2027, 1, 20), 13, 84)
        .await
        .unwrap();
    assert!(done.iter().any(|d| d.contains("added")), "{done:?}");
    let p = partitions(&w, "iam_audit_logs").await;
    assert!(
        p.contains(&"p202704".to_string()) && p.last().unwrap() == "p_max",
        "{p:?}"
    );
    assert!(
        jobs::maintain_partitions(&w.db.pool, day(2027, 1, 20), 13, 84)
            .await
            .unwrap()
            .is_empty(),
        "idempotent"
    );

    // a row in an old month goes away with its partition (a DROP, not a slow DELETE)
    sqlx::query("INSERT INTO iam_authentication_events (occurred_at, event_type, outcome) VALUES ('2026-12-15 10:00:00', 'LOGIN', 'SUCCESS'), ('2028-03-02 10:00:00', 'LOGIN', 'SUCCESS')").execute(&w.db.pool).await.unwrap();
    let done = jobs::maintain_partitions(&w.db.pool, day(2028, 3, 1), 13, 84)
        .await
        .unwrap();
    assert!(
        done.iter()
            .any(|d| d.contains("iam_authentication_events: dropped p202612")),
        "{done:?}"
    );
    let events: Vec<String> =
        sqlx::query_scalar("SELECT CAST(occurred_at AS CHAR) FROM iam_authentication_events")
            .fetch_all(&w.db.pool)
            .await
            .unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].starts_with("2028-03"));
    assert!(
        partitions(&w, "iam_authentication_events")
            .await
            .contains(&"p202803".to_string())
    );
    // the audit log is kept far longer (84 months): nothing of 2026 is dropped from it yet
    assert!(
        partitions(&w, "iam_audit_logs")
            .await
            .contains(&"p202612".to_string())
    );
}

#[tokio::test]
async fn expired_links_and_delivered_mail_rows_are_purged_after_a_week() {
    let Some(w) = World::new().await else { return };
    let (id, _) = w
        .add_user("ada@example.com", PASSWORD, "Ada Lovelace")
        .await;
    let now = w.clock_now();
    sqlx::query(
        "INSERT INTO iam_password_resets (user_id, token_hash, expires_at) VALUES (?, ?, ?)",
    )
    .bind(id)
    .bind("a".repeat(64))
    .bind(now - chrono::Duration::days(8))
    .execute(&w.db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO iam_password_resets (user_id, token_hash, expires_at) VALUES (?, ?, ?)",
    )
    .bind(id)
    .bind("b".repeat(64))
    .bind(now + chrono::Duration::hours(1))
    .execute(&w.db.pool)
    .await
    .unwrap();
    assert_eq!(jobs::purge_expired(&w.platform).await.unwrap(), 1);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iam_password_resets")
        .fetch_one(&w.db.pool)
        .await
        .unwrap();
    assert_eq!(left, 1, "the link that is still valid stays");
}

#[tokio::test]
async fn dev_users_makes_two_people_who_may_play_keeps_their_passwords_and_refuses_a_real_service()
{
    let Some((_unused, w)) = fresh().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let line = format!("dev-users --out {}", dir.path().display());
    let mut c = cli(&w, None);
    // The test world's issuer is a public https address: throw-away accounts are refused there, and nothing is written.
    assert!(run(&c, &line).await.unwrap_err().contains("this machine"));
    assert!(!dir.path().join("test-users.txt").exists());

    let mut config = (*c.platform.config).clone();
    config.issuer = "http://localhost:9000".into();
    config.public_facing = false;
    config.bind_address = "127.0.0.1".into();
    c.platform.config = Arc::new(config);

    let out = run(&c, &line).await.unwrap();
    let users = std::fs::read_to_string(dir.path().join("test-users.txt")).unwrap();
    let chess = std::fs::read_to_string(dir.path().join("chess-iam.env")).unwrap();
    for email in ["alice@example.test", "bob@example.test"] {
        let password = users
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{email} ")))
            .expect("a password is kept");
        assert!(!out.contains(password), "a password is never printed");
    }
    assert!(chess.contains("CHESS_AUTH=iam"));
    let secret = chess
        .lines()
        .find_map(|l| l.strip_prefix("CHESS_IAM_API_CLIENT_SECRET="))
        .expect("the back end's secret");
    assert!(!secret.starts_with('<') && !out.contains(secret));
    let granted: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM iam_user_app_access WHERE status = 'ACTIVE' AND user_id IN (SELECT id FROM iam_users WHERE email_normalized IN ('alice@example.test','bob@example.test'))",
    )
    .fetch_one(&w.platform.pool)
    .await
    .unwrap();
    assert_eq!(granted, 2);

    // Again: same passwords, same settings.
    run(&c, &line).await.unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.path().join("test-users.txt")).unwrap(),
        users
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("chess-iam.env")).unwrap(),
        chess
    );
}
