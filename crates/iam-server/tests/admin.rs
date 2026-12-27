//! The administration pages: who gets in, adding an application, and allowing or blocking a person.

mod common;

use axum::http::StatusCode;
use common::web::{Browser, Reply, Site};
use common::{PASSWORD, World, pkce};

const BOSS: &str = "boss@example.test";

/// The world with `BOSS` listed as the only administrator, under the name "Kabilan".
async fn world_with_admins(contents: &str) -> Option<World> {
    let mut w = World::new().await?;
    let file =
        std::env::temp_dir().join(format!("iam-admins-{}.json", iam_core::tokens::generate()));
    std::fs::write(&file, contents).unwrap();
    let mut config = (*w.platform.config).clone();
    config.admin_users_file = file;
    w.platform.config = std::sync::Arc::new(config);
    Some(w)
}

fn list(email: &str) -> String {
    format!(r#"[{{"email":"{email}","name":"Kabilan"}}]"#)
}

async fn signed_in(site: &Site, email: &str) -> Browser {
    let mut b = Browser::new(site);
    let csrf = b.csrf_from("/login").await;
    let r = b
        .post_form(
            "/login",
            &[("csrf", &csrf), ("email", email), ("password", PASSWORD)],
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    b
}

async fn post(b: &mut Browser, path: &str, fields: &[(&str, &str)]) -> Reply {
    let csrf = b.csrf_from("/admin").await;
    let mut all = vec![("csrf", csrf.as_str())];
    all.extend_from_slice(fields);
    b.post_form(path, &all, &[]).await
}

macro_rules! admins {
    ($contents:expr) => {
        match world_with_admins($contents).await {
            Some(w) => w,
            None => return,
        }
    };
}

#[tokio::test]
async fn only_the_listed_person_sees_the_page() {
    let w = admins!(&list("Boss@Example.test"));
    w.add_user(BOSS, PASSWORD, "Kabilan D").await;
    w.add_user("other@example.test", PASSWORD, "Kabilan D")
        .await;
    let site = w.site();

    let mut nobody = Browser::new(&site);
    let r = nobody.get("/admin").await;
    assert_eq!(r.location(), "/login?return=%2Fadmin");

    let mut other = signed_in(&site, "other@example.test").await;
    assert_eq!(other.get("/admin").await.status, StatusCode::NOT_FOUND);
    // the pages that change things are closed too, with a CSRF value the person really has
    let csrf = other.csrf_from("/account/password").await;
    let r = other
        .post_form(
            "/admin/apps",
            &[
                ("csrf", &csrf),
                ("name", "X"),
                ("key", "x"),
                ("redirect", "https://x.example.com/"),
            ],
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(w.registry.find_client("x-web").await.unwrap().is_none());

    let mut boss = signed_in(&site, BOSS).await;
    let r = boss.get("/admin").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Add an application") && r.body.contains("chess-web"));
}

#[tokio::test]
async fn the_right_address_under_another_name_or_no_list_is_refused() {
    let w = admins!(&list(BOSS));
    w.add_user(BOSS, PASSWORD, "Someone Else").await;
    let site = w.site();
    let mut b = signed_in(&site, BOSS).await;
    assert_eq!(b.get("/admin").await.status, StatusCode::NOT_FOUND);

    let w = admins!("not json");
    w.add_user(BOSS, PASSWORD, "Kabilan D").await;
    let site = w.site();
    let mut b = signed_in(&site, BOSS).await;
    assert_eq!(b.get("/admin").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_added_application_is_part_of_single_sign_on() {
    let w = admins!(&list(BOSS));
    w.add_user(BOSS, PASSWORD, "Kabilan D").await;
    let site = w.site();
    let mut boss = signed_in(&site, BOSS).await;

    // a mistake leaves nothing behind
    let bad = [
        ("name", "Notes"),
        ("key", "notes"),
        ("redirect", "http://notes.example.com/"),
    ];
    assert_eq!(
        post(&mut boss, "/admin/apps", &bad).await.status,
        StatusCode::BAD_REQUEST
    );
    assert!(
        w.registry
            .list_applications()
            .await
            .unwrap()
            .iter()
            .all(|a| a.key != "notes")
    );

    // without a CSRF value nothing happens
    let r = boss
        .post_form(
            "/admin/apps",
            &[
                ("csrf", "no"),
                ("name", "Notes"),
                ("key", "notes"),
                ("redirect", "https://notes.example.com/"),
            ],
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let good = [
        ("name", "Notes"),
        ("key", "notes"),
        ("redirect", "https://notes.example.com/"),
        ("backend", "1"),
    ];
    let r = post(&mut boss, "/admin/apps", &good).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("notes-api, secret "));

    // the boss's existing sign-in opens the new application: no password again
    let (_, challenge) = pkce();
    let r = boss
        .get(&format!("/oauth2/authorize?client_id=notes-web&response_type=code&scope=openid%20notes&redirect_uri=https%3A%2F%2Fnotes.example.com%2F&state=s&nonce=n&code_challenge={challenge}&code_challenge_method=S256"))
        .await;
    assert!(
        r.location().starts_with("https://notes.example.com/?code="),
        "{}",
        r.location()
    );

    let moved = [
        ("client_id", "notes-web"),
        ("redirects", "https://n.example.com/"),
        ("post_logout", "https://n.example.com/"),
    ];
    assert_eq!(
        post(&mut boss, "/admin/apps/redirects", &moved)
            .await
            .status,
        StatusCode::OK
    );
    let client = w.registry.find_client("notes-web").await.unwrap().unwrap();
    assert_eq!(client.redirect_uris, ["https://n.example.com/"]);
}

#[tokio::test]
async fn a_person_can_be_blocked_or_be_one_of_the_chosen() {
    let w = admins!(&list(BOSS));
    w.add_user(BOSS, PASSWORD, "Kabilan D").await;
    let (ada_id, ada) = w.add_user("ada@example.test", PASSWORD, "Ada L").await;
    let site = w.site();
    let mut boss = signed_in(&site, BOSS).await;
    let may = || async { w.authz.context(&ada, "chess", 1).await.unwrap().app_access };
    let change = |action: &'static str| {
        [
            ("email", "ada@example.test"),
            ("app", "chess"),
            ("action", action),
        ]
    };

    let r = post(&mut boss, "/admin/users", &[("email", "ada@example.test")]).await;
    assert!(
        r.body.contains("Chess") && r.body.contains("No access"),
        "{}",
        r.body
    );

    // the world's chess is restricted: open it, everyone may
    assert_eq!(
        post(
            &mut boss,
            "/admin/apps/access",
            &[("app", "chess"), ("mode", "open")]
        )
        .await
        .status,
        StatusCode::OK
    );
    assert!(may().await);
    let (_, _, tokens) = w.full_login("ada@example.test").await;

    // blocked from an open application: refused, and her tokens stop
    let r = post(&mut boss, "/admin/users/access", &change("block")).await;
    assert!(r.body.contains("Blocked"), "{}", r.body);
    assert!(!may().await);
    assert!(
        w.refresh(tokens.refresh_token.as_deref().unwrap())
            .await
            .is_err()
    );

    // taking a grant back does not lift a block
    assert!(
        !w.authz
            .revoke_access(None, &ada, "chess", 1, "x")
            .await
            .unwrap()
    );
    assert!(!may().await);

    assert_eq!(
        post(&mut boss, "/admin/users/access", &change("reset"))
            .await
            .status,
        StatusCode::OK
    );
    assert!(may().await);

    // only chosen people
    post(
        &mut boss,
        "/admin/apps/access",
        &[("app", "chess"), ("mode", "restricted")],
    )
    .await;
    assert!(!may().await);
    post(&mut boss, "/admin/users/access", &change("allow")).await;
    assert!(may().await);
    assert!(ada_id > 0);
}
