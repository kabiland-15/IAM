//! Ported from the Java `ProfileServiceTest`.

mod accounts_common;

use accounts_common::*;
use iam_server::accounts::{AccountError, ProfileUpdate};
use serde_json::{Map, Value, json};

macro_rules! env {
    () => {
        match Env::new().await {
            Some(e) => e,
            None => return,
        }
    };
}

fn attrs(v: Value) -> Option<Map<String, Value>> {
    match v {
        Value::Object(m) => Some(m),
        _ => panic!("not an object"),
    }
}

fn code<T: std::fmt::Debug>(r: Result<T, AccountError>) -> String {
    r.unwrap_err()
        .code()
        .unwrap_or("(not a validation error)")
        .to_string()
}

/// A tenant with one attribute of every type; users of other tenants (the default) are not affected.
async fn tenant_with_attributes(env: &Env) -> u64 {
    let key = format!("t-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    env.exec(
        "INSERT INTO iam_tenants (tenant_key, name) VALUES (?, ?)",
        &[&key, &key],
    )
    .await;
    let id: u64 = sqlx::query_scalar("SELECT id FROM iam_tenants WHERE tenant_key = ?")
        .bind(&key)
        .fetch_one(&env.db.pool)
        .await
        .unwrap();
    let t = id.to_string();
    for sql in [
        "INSERT INTO iam_profile_attribute_definitions (tenant_id, attribute_key, label, data_type, required, validation_regex) VALUES (?, 'employee_no', 'x', 'STRING', 1, 'E-[0-9]{1,6}')",
        "INSERT INTO iam_profile_attribute_definitions (tenant_id, attribute_key, label, data_type, enum_values) VALUES (?, 'grade', 'x', 'ENUM', JSON_ARRAY('A','B','C'))",
        "INSERT INTO iam_profile_attribute_definitions (tenant_id, attribute_key, label, data_type) VALUES (?, 'headcount', 'x', 'NUMBER')",
        "INSERT INTO iam_profile_attribute_definitions (tenant_id, attribute_key, label, data_type) VALUES (?, 'remote', 'x', 'BOOLEAN')",
        "INSERT INTO iam_profile_attribute_definitions (tenant_id, attribute_key, label, data_type) VALUES (?, 'hired', 'x', 'DATE')",
        "INSERT INTO iam_profile_attribute_definitions (tenant_id, attribute_key, label, data_type, user_editable) VALUES (?, 'salary_band', 'x', 'STRING', 0)",
        "INSERT INTO iam_profile_attribute_definitions (tenant_id, attribute_key, label, data_type, validation_regex) VALUES (?, 'evil_regex', 'x', 'STRING', '(a+)+$')",
        "INSERT INTO iam_profile_attribute_definitions (tenant_id, attribute_key, label, data_type, status) VALUES (?, 'retired', 'x', 'STRING', 'DISABLED')",
    ] {
        env.exec(sql, &[&t]).await;
    }
    id
}

async fn user_in_tenant(env: &Env, tenant: u64) -> String {
    let email = unique_email();
    let subject = env.active_user(&email, PW).await;
    env.exec(
        "UPDATE iam_users SET primary_tenant_id = ? WHERE email_normalized = ?",
        &[&tenant.to_string(), &email],
    )
    .await;
    subject
}

fn update() -> ProfileUpdate {
    ProfileUpdate::default()
}

#[tokio::test]
async fn the_own_profile_can_be_updated_partially_and_the_change_is_audited_by_field_name_only() {
    let env = env!();
    let subject = env.active_user(&unique_email(), PW).await;
    let view = env
        .accounts
        .update_own_profile(
            &subject,
            ProfileUpdate {
                given_name: Some("Augusta".into()),
                display_name: Some("Ada L.".into()),
                locale: Some("de-DE".into()),
                zoneinfo: Some("Europe/Berlin".into()),
                picture_url: Some("https://cdn.example.com/a.png".into()),
                ..update()
            },
            &env.ctx(),
        )
        .await
        .unwrap();
    assert_eq!(view.given_name.as_deref(), Some("Augusta"));
    assert_eq!(view.family_name.as_deref(), Some("Lovelace"), "untouched");
    assert_eq!(view.locale.as_deref(), Some("de-DE"));
    assert_eq!(view.zoneinfo.as_deref(), Some("Europe/Berlin"));
    assert_eq!(
        view.picture_url.as_deref(),
        Some("https://cdn.example.com/a.png")
    );
    assert_eq!(
        env.accounts.get_profile(&subject).await.unwrap(),
        view,
        "what was returned is what was stored"
    );
    let details = env.text("SELECT CAST(details AS CHAR) FROM iam_audit_logs WHERE action='user.profile.update' AND target_id = ?", &[&subject]).await;
    assert!(
        details.contains("given_name")
            && details.contains("display_name")
            && details.contains("picture_url"),
        "{details}"
    );
    for value in ["Augusta", "Berlin", "cdn.example.com", "de-DE"] {
        assert!(
            !details.contains(value),
            "{value} leaked into the audit trail: {details}"
        );
    }
    let row = sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT actor_subject, ip_address FROM iam_audit_logs WHERE action='user.profile.update'",
    )
    .fetch_one(&env.db.pool)
    .await
    .unwrap();
    assert_eq!(
        (row.0.as_str(), row.1.as_deref()),
        (subject.as_str(), Some("203.0.113.9"))
    );
}

#[tokio::test]
async fn an_update_that_changes_nothing_writes_no_audit_row() {
    let env = env!();
    let subject = env.active_user(&unique_email(), PW).await;
    env.accounts
        .update_own_profile(&subject, update(), &env.ctx())
        .await
        .unwrap();
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_audit_logs WHERE action='user.profile.update'",
            &[]
        )
        .await,
        0
    );
}

#[tokio::test]
async fn changing_the_phone_number_resets_its_verification() {
    let env = env!();
    let email = unique_email();
    let subject = env.active_user(&email, PW).await;
    env.exec("UPDATE iam_users SET phone_number = '+4915112345678', phone_verified = 1 WHERE email_normalized = ?", &[&email]).await;
    env.accounts
        .update_own_profile(
            &subject,
            ProfileUpdate {
                phone_number: Some("+4915112345678".into()),
                ..update()
            },
            &env.ctx(),
        )
        .await
        .unwrap();
    assert!(
        env.user(&email).await.phone_verified,
        "the same number stays verified"
    );
    let view = env
        .accounts
        .update_own_profile(
            &subject,
            ProfileUpdate {
                phone_number: Some("+49 (151) 999-0000".into()),
                ..update()
            },
            &env.ctx(),
        )
        .await
        .unwrap();
    assert_eq!(view.phone_number.as_deref(), Some("+491519990000"));
    assert!(!view.phone_verified);
    let cleared = env
        .accounts
        .update_own_profile(
            &subject,
            ProfileUpdate {
                phone_number: Some("  ".into()),
                ..update()
            },
            &env.ctx(),
        )
        .await
        .unwrap();
    assert_eq!(cleared.phone_number, None);
}

#[tokio::test]
async fn invalid_field_values_are_rejected_and_nothing_is_stored() {
    let env = env!();
    let subject = env.active_user(&unique_email(), PW).await;
    let c = env.ctx();
    let cases = [
        (
            ProfileUpdate {
                phone_number: Some("0170123".into()),
                ..update()
            },
            "invalid_phone",
        ),
        (
            ProfileUpdate {
                zoneinfo: Some("Mars/Olympus".into()),
                ..update()
            },
            "invalid_zoneinfo",
        ),
        (
            ProfileUpdate {
                locale: Some("not a locale".into()),
                ..update()
            },
            "invalid_locale",
        ),
        (
            ProfileUpdate {
                picture_url: Some("http://insecure.example/a.png".into()),
                ..update()
            },
            "invalid_picture_url",
        ),
        (
            ProfileUpdate {
                picture_url: Some("javascript:alert(1)".into()),
                ..update()
            },
            "invalid_picture_url",
        ),
        (
            ProfileUpdate {
                given_name: Some("x".repeat(101)),
                ..update()
            },
            "invalid_given_name",
        ),
        (
            ProfileUpdate {
                family_name: Some("Lovelace\u{7}".into()),
                ..update()
            },
            "invalid_family_name",
        ),
        (
            ProfileUpdate {
                display_name: Some("d".repeat(201)),
                ..update()
            },
            "invalid_display_name",
        ),
    ];
    for (u, expected) in cases {
        // a valid field next to the invalid one must not be applied either
        let u = ProfileUpdate {
            family_name: u.family_name.or(Some("Changed".into())),
            ..u
        };
        assert_eq!(
            code(env.accounts.update_own_profile(&subject, u, &c).await),
            expected
        );
    }
    let view = env.accounts.get_profile(&subject).await.unwrap();
    assert_eq!(view.family_name.as_deref(), Some("Lovelace"));
    assert_eq!(
        env.count(
            "SELECT COUNT(*) FROM iam_audit_logs WHERE action='user.profile.update'",
            &[]
        )
        .await,
        0
    );
}

#[tokio::test]
async fn custom_attributes_are_validated_by_type_enum_and_regex() {
    let env = env!();
    let tenant = tenant_with_attributes(&env).await;
    let ok = attrs(json!({"employee_no": "E-1234", "grade": "B", "headcount": 12, "remote": true, "hired": "2024-02-29"})).unwrap();
    env.accounts
        .validate_custom_attributes(tenant, &ok, true, true)
        .await
        .unwrap();
    for bad in [
        json!({"employee_no": "X-1"}),
        json!({"grade": "Z"}),
        json!({"headcount": "twelve"}),
        json!({"remote": "yes"}),
        json!({"hired": "2024-13-45"}),
        json!({"employee_no": 5}),
        json!({"nope": "x"}),
        json!({"retired": "x"}),
        json!({"employee_no": "E-1\n"}),
    ] {
        let r = env
            .accounts
            .validate_custom_attributes(tenant, &attrs(bad.clone()).unwrap(), false, true)
            .await;
        assert!(matches!(r, Err(AccountError::Validation(_))), "{bad}");
    }
}

#[tokio::test]
async fn required_attributes_are_enforced_at_registration_time_only() {
    let env = env!();
    let tenant = tenant_with_attributes(&env).await;
    let partial = attrs(json!({"grade": "A"})).unwrap();
    assert_eq!(
        code(
            env.accounts
                .validate_custom_attributes(tenant, &partial, true, true)
                .await
        ),
        "attribute_required"
    );
    env.accounts
        .validate_custom_attributes(tenant, &partial, false, true)
        .await
        .unwrap(); // a partial update is fine
}

#[tokio::test]
async fn attributes_that_are_not_user_editable_can_only_be_changed_by_an_administrator() {
    let env = env!();
    let tenant = tenant_with_attributes(&env).await;
    let subject = user_in_tenant(&env, tenant).await;
    let admin = env.active_user(&unique_email(), PW).await;
    let band = ProfileUpdate {
        custom_attributes: attrs(json!({"salary_band": "L5"})),
        ..update()
    };
    assert_eq!(
        code(
            env.accounts
                .update_own_profile(&subject, band.clone(), &env.ctx())
                .await
        ),
        "attribute_not_editable"
    );
    let view = env
        .accounts
        .update_profile_as_admin(&admin, &subject, band, &env.ctx())
        .await
        .unwrap();
    assert_eq!(view.custom_attributes["salary_band"], "L5");
    assert_eq!(env.count("SELECT COUNT(*) FROM iam_audit_logs WHERE action='user.profile.update' AND actor_subject = ? AND target_id = ?", &[&admin, &subject]).await, 1);
    let details = env
        .text(
            "SELECT CAST(details AS CHAR) FROM iam_audit_logs WHERE action='user.profile.update'",
            &[],
        )
        .await;
    assert!(
        details.contains("attr:salary_band") && !details.contains("L5"),
        "names only: {details}"
    );
}

#[tokio::test]
async fn custom_attribute_updates_merge_and_a_null_value_removes_the_key() {
    let env = env!();
    let tenant = tenant_with_attributes(&env).await;
    let subject = user_in_tenant(&env, tenant).await;
    env.accounts
        .update_own_profile(
            &subject,
            ProfileUpdate {
                custom_attributes: attrs(json!({"grade": "A", "headcount": 3})),
                ..update()
            },
            &env.ctx(),
        )
        .await
        .unwrap();
    let view = env
        .accounts
        .update_own_profile(
            &subject,
            ProfileUpdate {
                custom_attributes: attrs(json!({"grade": null, "remote": false})),
                ..update()
            },
            &env.ctx(),
        )
        .await
        .unwrap();
    assert_eq!(
        Value::Object(view.custom_attributes.clone()),
        json!({"headcount": 3, "remote": false})
    );
    assert_eq!(
        Value::Object(
            env.accounts
                .get_profile(&subject)
                .await
                .unwrap()
                .custom_attributes
        ),
        json!({"headcount": 3, "remote": false})
    );
    // an attribute of a DISABLED definition or of another tenant is unknown
    assert_eq!(
        code(
            env.accounts
                .update_own_profile(
                    &subject,
                    ProfileUpdate {
                        custom_attributes: attrs(json!({"retired": "x"})),
                        ..update()
                    },
                    &env.ctx()
                )
                .await
        ),
        "unknown_attribute"
    );
}

#[tokio::test]
async fn a_catastrophic_admin_regex_cannot_hang_the_server_because_matching_is_linear() {
    let env = env!();
    let tenant = tenant_with_attributes(&env).await;
    let evil = format!("{}!", "a".repeat(60));
    let start = std::time::Instant::now();
    let r = env
        .accounts
        .validate_custom_attributes(
            tenant,
            &attrs(json!({"evil_regex": evil})).unwrap(),
            false,
            true,
        )
        .await;
    assert_eq!(code(r), "invalid_attribute");
    assert!(start.elapsed().as_millis() < 2000, "{:?}", start.elapsed());
}

#[tokio::test]
async fn a_misconfigured_regex_is_reported_as_such_not_as_the_users_fault() {
    let env = env!();
    env.exec("INSERT INTO iam_profile_attribute_definitions (tenant_id, attribute_key, label, data_type, validation_regex) VALUES (1, 'broken', 'x', 'STRING', '(unclosed')", &[]).await;
    let r = env
        .accounts
        .validate_custom_attributes(1, &attrs(json!({"broken": "x"})).unwrap(), false, true)
        .await;
    assert_eq!(code(r), "attribute_misconfigured");
}

#[tokio::test]
async fn inactive_accounts_cannot_edit_their_own_profile_but_an_administrator_can_edit_all_but_deleted_ones()
 {
    let env = env!();
    let admin = env.active_user(&unique_email(), PW).await;
    let subject = env.active_user(&unique_email(), PW).await;
    env.accounts
        .suspend(Some(&admin), &subject, "x", &env.ctx())
        .await
        .unwrap();
    assert_eq!(
        code(
            env.accounts
                .update_own_profile(
                    &subject,
                    ProfileUpdate {
                        given_name: Some("X".into()),
                        ..update()
                    },
                    &env.ctx()
                )
                .await
        ),
        "account_not_active"
    );
    let view = env
        .accounts
        .update_profile_as_admin(
            &admin,
            &subject,
            ProfileUpdate {
                given_name: Some("Y".into()),
                ..update()
            },
            &env.ctx(),
        )
        .await
        .unwrap();
    assert_eq!(view.given_name.as_deref(), Some("Y"));
    env.accounts
        .delete(Some(&admin), &subject, &env.ctx())
        .await
        .unwrap();
    assert_eq!(
        code(
            env.accounts
                .update_profile_as_admin(
                    &admin,
                    &subject,
                    ProfileUpdate {
                        given_name: Some("Z".into()),
                        ..update()
                    },
                    &env.ctx()
                )
                .await
        ),
        "account_not_active"
    );
    assert!(matches!(
        env.accounts
            .update_own_profile("00000000-0000-4000-8000-000000000000", update(), &env.ctx())
            .await,
        Err(AccountError::NotFound)
    ));
    assert!(matches!(
        env.accounts
            .get_profile("00000000-0000-4000-8000-000000000000")
            .await,
        Err(AccountError::NotFound)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_attribute_edits_do_not_lose_each_others_keys() {
    let env = env!();
    let tenant = tenant_with_attributes(&env).await;
    let subject = user_in_tenant(&env, tenant).await;
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(3));
    let mut tasks = Vec::new();
    for patch in [
        json!({"grade": "C"}),
        json!({"headcount": 7}),
        json!({"remote": true}),
    ] {
        let (accounts, subject, ctx, barrier) = (
            env.accounts.clone(),
            subject.clone(),
            env.ctx(),
            barrier.clone(),
        );
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            accounts
                .update_own_profile(
                    &subject,
                    ProfileUpdate {
                        custom_attributes: attrs(patch),
                        ..ProfileUpdate::default()
                    },
                    &ctx,
                )
                .await
        }));
    }
    for t in tasks {
        t.await.unwrap().unwrap();
    }
    assert_eq!(
        Value::Object(
            env.accounts
                .get_profile(&subject)
                .await
                .unwrap()
                .custom_attributes
        ),
        json!({"grade": "C", "headcount": 7, "remote": true})
    );
}
