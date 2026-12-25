//! Profile reads / updates and validation of the configurable attributes. Administrator-supplied regular expressions run on the
//! `regex` crate (finite automata, linear time): a catastrophic pattern such as `(a+)+$` cannot hang the server (no ReDoS).

use std::collections::HashSet;
use std::sync::OnceLock;

use chrono::NaiveDate;
use regex::{Regex, RegexBuilder};
use serde_json::{Map, Value, json};
use sqlx::types::Json;

use super::Accounts;
use super::error::AccountError;
use super::store::{ProfileRow, UserRow, finish, profile_of, user_by_subject};
use super::types::{ProfileUpdate, ProfileView, RequestContext, UserStatus};
use crate::audit::{Actor, AuditEntry, Outcome};

const MAX_TEXT: usize = 1000;

fn err(code: &str, message: &str) -> AccountError {
    AccountError::validation(code, message)
}

/// Trim, bound the length, refuse control characters. An empty result is `None` (the field is cleared).
pub(crate) fn text(field: &str, v: &str, max: usize) -> Result<Option<String>, AccountError> {
    // U+0085 (NEL) is both "whitespace" and a control character: keep it so the control-character check below refuses it, rather
    // than trimming it away silently
    let s = v.trim_matches(|c: char| c.is_whitespace() && c != '\u{85}');
    if s.chars().count() > max {
        return Err(err(
            &format!("invalid_{field}"),
            &format!("{field} is too long"),
        ));
    }
    if s.chars().any(char::is_control) {
        return Err(err(
            &format!("invalid_{field}"),
            &format!("{field} contains invalid characters"),
        ));
    }
    Ok(if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    })
}

/// E.164: a plus sign, a non-zero first digit, 7 to 15 digits in total. Spaces, dots, dashes and brackets are tolerated and removed.
pub(crate) fn phone(v: &str) -> Result<String, AccountError> {
    static E164: OnceLock<Regex> = OnceLock::new();
    // infallible: the pattern is a constant that is valid regex syntax (covered by the phone test)
    let re = E164.get_or_init(|| Regex::new(r"^\+[1-9][0-9]{6,14}$").expect("constant pattern"));
    let s: String = v
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '(' | ')' | '.' | '-'))
        .collect();
    if re.is_match(&s) {
        Ok(s)
    } else {
        Err(err(
            "invalid_phone",
            "Phone number must be in international format, e.g. +491701234567.",
        ))
    }
}

/// A BCP 47 language tag in canonical case (`de-DE`, `zh-Hant-TW`): language, optional script, optional region, variants.
/// Extension and private-use subtags are refused (the Java edition normalised through `java.util.Locale`, which has no equivalent
/// here without a locale database; the accepted subset covers everything an OpenID `locale` claim carries in practice).
fn locale(v: &str) -> Result<Option<String>, AccountError> {
    let s = v.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let invalid = || err("invalid_locale", "Invalid locale.");
    if s.len() > 35 {
        return Err(invalid());
    }
    let mut parts = s.split('-').peekable();
    let alpha = |p: &str| p.bytes().all(|b| b.is_ascii_alphabetic());
    let lang = parts.next().ok_or_else(invalid)?;
    if !(matches!(lang.len(), 2 | 3 | 5..=8) && alpha(lang)) {
        return Err(invalid());
    }
    let mut out = vec![lang.to_ascii_lowercase()];
    if let Some(p) = parts.next_if(|p| p.len() == 4 && alpha(p)) {
        let mut c = p.to_ascii_lowercase();
        c[..1].make_ascii_uppercase();
        out.push(c);
    }
    if let Some(p) = parts.next_if(|p| {
        (p.len() == 2 && alpha(p)) || (p.len() == 3 && p.bytes().all(|b| b.is_ascii_digit()))
    }) {
        out.push(p.to_ascii_uppercase());
    }
    for p in parts {
        let alnum = p.bytes().all(|b| b.is_ascii_alphanumeric());
        let variant = alnum
            && ((5..=8).contains(&p.len()) || (p.len() == 4 && p.as_bytes()[0].is_ascii_digit()));
        if !variant {
            return Err(invalid());
        }
        out.push(p.to_ascii_lowercase());
    }
    Ok(Some(out.join("-")))
}

fn known_zones() -> &'static HashSet<&'static str> {
    static ZONES: OnceLock<HashSet<&'static str>> = OnceLock::new();
    ZONES.get_or_init(|| {
        include_str!("zones.txt")
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect()
    })
}

/// An IANA time-zone name (`Europe/Berlin`). The list is the tz database's own zone and link names (`zones.txt`), checked
/// case-sensitively like the OpenID `zoneinfo` claim defines them.
fn zone(v: &str) -> Result<Option<String>, AccountError> {
    let s = v.trim();
    if s.is_empty() {
        return Ok(None);
    }
    if known_zones().contains(s) {
        Ok(Some(s.to_string()))
    } else {
        Err(err("invalid_zoneinfo", "Invalid time zone."))
    }
}

/// An absolute https URL with a host and no embedded credentials. Other schemes (`javascript:`, `data:`, plain `http:`) are refused:
/// the value is rendered as an `<img src>` by clients.
fn picture_url(v: &str) -> Result<Option<String>, AccountError> {
    let s = v.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let bad = || err("invalid_picture_url", "Picture must be an https URL.");
    if s.len() > 1024
        || !s.is_ascii()
        || s.bytes().any(|b| {
            b <= 0x20
                || b == 0x7f
                || matches!(
                    b,
                    b'<' | b'>' | b'"' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
                )
        })
    {
        return Err(bad());
    }
    let rest = match s.get(..8) {
        Some(prefix) if prefix.eq_ignore_ascii_case("https://") => &s[8..],
        _ => return Err(bad()),
    };
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if authority.is_empty() || authority.contains('@') {
        return Err(bad());
    }
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']').ok_or_else(bad)?;
        let after = &authority[end + 1..];
        (
            &authority[..=end],
            if after.is_empty() {
                None
            } else {
                Some(after.strip_prefix(':').ok_or_else(bad)?)
            },
        )
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    let host_ok = if host.starts_with('[') {
        host.len() > 2
            && host[1..host.len() - 1]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
    } else {
        !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    };
    let port_ok =
        port.is_none_or(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()));
    if host_ok && port_ok {
        Ok(Some(s.to_string()))
    } else {
        Err(bad())
    }
}

/// One attribute definition (`iam_profile_attribute_definitions`).
struct Definition {
    key: String,
    data_type: String,
    required: bool,
    user_editable: bool,
    regex: Option<String>,
    enum_values: Option<Vec<String>>,
}

fn safe_key(k: &str) -> String {
    if k.chars().count() > 64 {
        k.chars().take(64).collect()
    } else {
        k.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                    c
                } else {
                    '?'
                }
            })
            .collect()
    }
}

fn bad_value(key: &str) -> AccountError {
    err(
        "invalid_attribute",
        &format!("Invalid value for attribute: {key}"),
    )
}

fn check_value(d: &Definition, v: &Value) -> Result<(), AccountError> {
    let key = &d.key;
    match d.data_type.as_str() {
        "STRING" => {
            let s = v
                .as_str()
                .filter(|s| s.chars().count() <= MAX_TEXT)
                .ok_or_else(|| bad_value(key))?;
            if let Some(pattern) = &d.regex {
                // anchored at both ends: the whole value must match (java `matches()`), `\z` so a trailing newline cannot slip through
                let re = RegexBuilder::new(&format!(r"\A(?:{pattern})\z"))
                    .size_limit(1 << 20)
                    .build()
                    .map_err(|_| {
                        err(
                            "attribute_misconfigured",
                            &format!("Attribute validation is misconfigured: {key}"),
                        )
                    })?;
                if !re.is_match(s) {
                    return Err(bad_value(key));
                }
            }
        }
        "NUMBER" => {
            if !v.is_number() {
                return Err(bad_value(key));
            }
        }
        "BOOLEAN" => {
            if !v.is_boolean() {
                return Err(bad_value(key));
            }
        }
        "DATE" => {
            // ISO-8601 calendar date; chrono alone would also accept "2024-2-9"
            let s = v.as_str().ok_or_else(|| bad_value(key))?;
            let shaped = s.len() == 10
                && s.bytes().enumerate().all(|(i, b)| {
                    if i == 4 || i == 7 {
                        b == b'-'
                    } else {
                        b.is_ascii_digit()
                    }
                });
            if !shaped || NaiveDate::parse_from_str(s, "%Y-%m-%d").is_err() {
                return Err(bad_value(key));
            }
        }
        "ENUM" => {
            let s = v.as_str().ok_or_else(|| bad_value(key))?;
            if !d
                .enum_values
                .as_ref()
                .is_some_and(|values| values.iter().any(|x| x == s))
            {
                return Err(bad_value(key));
            }
        }
        _ => return Err(bad_value(key)),
    }
    Ok(())
}

fn view(u: &UserRow, p: Option<&ProfileRow>) -> ProfileView {
    ProfileView {
        given_name: p.and_then(|p| p.given_name.clone()),
        family_name: p.and_then(|p| p.family_name.clone()),
        display_name: p.and_then(|p| p.display_name.clone()),
        locale: p.and_then(|p| p.locale.clone()),
        zoneinfo: p.and_then(|p| p.zoneinfo.clone()),
        picture_url: p.and_then(|p| p.picture_url.clone()),
        phone_number: u.phone_number.clone(),
        phone_verified: u.phone_verified,
        custom_attributes: p
            .and_then(|p| p.custom_attributes.as_ref())
            .map(|j| j.0.clone())
            .unwrap_or_default(),
    }
}

/// Everything validated and normalised, ready to apply under the user lock.
#[derive(Default)]
struct Prepared {
    given_name: Option<Option<String>>,
    family_name: Option<Option<String>>,
    display_name: Option<Option<String>>,
    locale: Option<Option<String>>,
    zoneinfo: Option<Option<String>>,
    picture_url: Option<Option<String>>,
    phone: Option<Option<String>>,
    custom: Map<String, Value>,
}

impl Accounts {
    pub async fn get_profile(&self, subject: &str) -> Result<ProfileView, AccountError> {
        let u = user_by_subject(&self.platform.pool, subject, false)
            .await?
            .ok_or(AccountError::NotFound)?;
        let p = profile_of(&self.platform.pool, u.id, false).await?;
        Ok(view(&u, p.as_ref()))
    }

    /// Self-service update by the signed-in user. Only ACTIVE accounts; attributes marked not-user-editable are refused.
    pub async fn update_own_profile(
        &self,
        subject: &str,
        update: ProfileUpdate,
        ctx: &RequestContext,
    ) -> Result<ProfileView, AccountError> {
        self.update_profile(subject, update, ctx, true, subject)
            .await
    }

    /// Administrative update (may change non-user-editable attributes). Authorisation is the caller's responsibility.
    pub async fn update_profile_as_admin(
        &self,
        actor_subject: &str,
        subject: &str,
        update: ProfileUpdate,
        ctx: &RequestContext,
    ) -> Result<ProfileView, AccountError> {
        self.update_profile(subject, update, ctx, false, actor_subject)
            .await
    }

    fn refuse_inactive(u: &UserRow, self_service: bool) -> Result<(), AccountError> {
        let status = u.status()?;
        if status == UserStatus::Deleted || (self_service && status != UserStatus::Active) {
            return Err(err("account_not_active", "The account cannot be modified."));
        }
        Ok(())
    }

    async fn update_profile(
        &self,
        subject: &str,
        input: ProfileUpdate,
        ctx: &RequestContext,
        self_service: bool,
        actor: &str,
    ) -> Result<ProfileView, AccountError> {
        let u = user_by_subject(&self.platform.pool, subject, false)
            .await?
            .ok_or(AccountError::NotFound)?;
        Self::refuse_inactive(&u, self_service)?;

        // validate everything BEFORE opening the transaction (the attribute definitions are read from the pool)
        let mut p = Prepared::default();
        if let Some(v) = &input.given_name {
            p.given_name = Some(text("given_name", v, 100)?);
        }
        if let Some(v) = &input.family_name {
            p.family_name = Some(text("family_name", v, 100)?);
        }
        if let Some(v) = &input.display_name {
            p.display_name = Some(text("display_name", v, 200)?);
        }
        if let Some(v) = &input.locale {
            p.locale = Some(locale(v)?);
        }
        if let Some(v) = &input.zoneinfo {
            p.zoneinfo = Some(zone(v)?);
        }
        if let Some(v) = &input.picture_url {
            p.picture_url = Some(picture_url(v)?);
        }
        if let Some(v) = &input.phone_number {
            p.phone = Some(if v.trim().is_empty() {
                None
            } else {
                Some(phone(v)?)
            });
        }
        if let Some(c) = input.custom_attributes.as_ref().filter(|c| !c.is_empty()) {
            self.validate_custom_attributes(u.primary_tenant_id, c, false, self_service)
                .await?;
            p.custom = c.clone();
        }

        let mut tx = self.platform.pool.begin().await?;
        let result = async {
            // lock the user, then re-check: the status may have changed since the read above, and the custom-attribute merge below needs
            // the CURRENT attributes (no lost update between two concurrent edits)
            let u = user_by_subject(&mut *tx, subject, true).await?.ok_or(AccountError::NotFound)?;
            Self::refuse_inactive(&u, self_service)?;
            let existing = profile_of(&mut *tx, u.id, true).await?;
            let mut row = existing.clone().unwrap_or_default();
            let mut changed: Vec<String> = Vec::new();
            if let Some(v) = p.given_name {
                row.given_name = v;
                changed.push("given_name".into());
            }
            if let Some(v) = p.family_name {
                row.family_name = v;
                changed.push("family_name".into());
            }
            if let Some(v) = p.display_name {
                row.display_name = v;
                changed.push("display_name".into());
            }
            if let Some(v) = p.locale {
                row.locale = v;
                changed.push("locale".into());
            }
            if let Some(v) = p.zoneinfo {
                row.zoneinfo = v;
                changed.push("zoneinfo".into());
            }
            if let Some(v) = p.picture_url {
                row.picture_url = v;
                changed.push("picture_url".into());
            }
            let mut user = u.clone();
            if let Some(new_phone) = p.phone
                && new_phone != u.phone_number
            {
                user.phone_number = new_phone.clone();
                user.phone_verified = false; // a changed number is unverified until proven again
                sqlx::query("UPDATE iam_users SET phone_number = ?, phone_verified = 0, version = version + 1 WHERE id = ?").bind(new_phone).bind(u.id).execute(&mut *tx).await?;
                changed.push("phone_number".into());
            }
            if !p.custom.is_empty() {
                let mut merged = row.custom_attributes.take().map(|j| j.0).unwrap_or_default();
                for (k, v) in p.custom {
                    changed.push(format!("attr:{k}"));
                    if v.is_null() {
                        merged.remove(&k);
                    } else {
                        merged.insert(k, v);
                    }
                }
                row.custom_attributes = Some(Json(merged));
            }
            if !changed.is_empty() {
                let now = self.now().naive_utc();
                sqlx::query("INSERT INTO iam_user_profiles (user_id, given_name, family_name, display_name, locale, zoneinfo, picture_url, custom_attributes, created_at) VALUES (?,?,?,?,?,?,?,?,?) \
                             ON DUPLICATE KEY UPDATE given_name = VALUES(given_name), family_name = VALUES(family_name), display_name = VALUES(display_name), locale = VALUES(locale), zoneinfo = VALUES(zoneinfo), \
                             picture_url = VALUES(picture_url), custom_attributes = VALUES(custom_attributes), version = version + 1")
                    .bind(u.id)
                    .bind(&row.given_name)
                    .bind(&row.family_name)
                    .bind(&row.display_name)
                    .bind(&row.locale)
                    .bind(&row.zoneinfo)
                    .bind(&row.picture_url)
                    .bind(row.custom_attributes.as_ref().map(|j| Json(&j.0)).unwrap_or(Json(&Map::new())))
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                // field NAMES only: values are personal data and stay out of the audit trail
                self.platform
                    .audit
                    .audit(&mut *tx, AuditEntry::new("user.profile.update", Outcome::Success, Actor::User(actor.to_string())).target("user", &u.subject).details(json!({"fields": changed})).source(ctx.ip(), ctx.request_id()))
                    .await?;
            }
            Ok::<_, AccountError>((user, row))
        }
        .await;
        let (user, row) = finish(tx, result).await?;
        Ok(view(&user, Some(&row)))
    }

    /// Checks `values` against the active attribute definitions of `tenant_id`.
    ///
    /// * `require_all`: true at registration, every required attribute must be present;
    /// * `self_service`: true, attributes with `user_editable = false` are rejected.
    ///
    /// A JSON `null` value is accepted for a known attribute (it means "remove" in an update).
    pub async fn validate_custom_attributes(
        &self,
        tenant_id: u64,
        values: &Map<String, Value>,
        require_all: bool,
        self_service: bool,
    ) -> Result<(), AccountError> {
        type DefRow = (
            String,
            String,
            bool,
            bool,
            Option<String>,
            Option<Json<Vec<String>>>,
        );
        let rows: Vec<DefRow> = sqlx::query_as("SELECT attribute_key, data_type, required, user_editable, validation_regex, enum_values FROM iam_profile_attribute_definitions WHERE tenant_id = ? AND status = 'ACTIVE' ORDER BY id")
            .bind(tenant_id)
            .fetch_all(&self.platform.pool)
            .await?;
        let defs: Vec<Definition> = rows
            .into_iter()
            .map(
                |(key, data_type, required, user_editable, regex, values)| Definition {
                    key,
                    data_type,
                    required,
                    user_editable,
                    regex,
                    enum_values: values.map(|j| j.0),
                },
            )
            .collect();
        for (key, value) in values {
            let Some(d) = defs.iter().find(|d| &d.key == key) else {
                return Err(err(
                    "unknown_attribute",
                    &format!("Unknown profile attribute: {}", safe_key(key)),
                ));
            };
            if self_service && !d.user_editable {
                return Err(err(
                    "attribute_not_editable",
                    &format!("Attribute cannot be changed: {}", d.key),
                ));
            }
            if !value.is_null() {
                check_value(d, value)?;
            }
        }
        if require_all {
            for d in defs.iter().filter(|d| d.required) {
                if values.get(&d.key).is_none_or(Value::is_null) {
                    return Err(err(
                        "attribute_required",
                        &format!("Required attribute missing: {}", d.key),
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code<T: std::fmt::Debug>(r: Result<T, AccountError>) -> String {
        r.expect_err("should be refused")
            .code()
            .unwrap_or("?")
            .to_string()
    }

    #[test]
    fn text_is_trimmed_bounded_and_free_of_control_characters() {
        assert_eq!(
            text("given_name", "  Ada  ", 100).unwrap(),
            Some("Ada".into())
        );
        assert_eq!(text("given_name", "   ", 100).unwrap(), None);
        assert_eq!(
            code(text("given_name", &"x".repeat(101), 100)),
            "invalid_given_name"
        );
        assert_eq!(
            code(text("given_name", "Ada\u{7}", 100)),
            "invalid_given_name"
        );
        assert_eq!(
            code(text("given_name", "Ada\u{85}", 100)),
            "invalid_given_name"
        );
        assert_eq!(
            text("given_name", &"é".repeat(100), 100)
                .unwrap()
                .unwrap()
                .chars()
                .count(),
            100
        );
    }

    #[test]
    fn phone_numbers_are_normalised_to_e164() {
        assert_eq!(phone("+44 7700 900123").unwrap(), "+447700900123");
        assert_eq!(phone("+49 (151) 999-0000").unwrap(), "+491519990000");
        for bad in [
            "0170123",
            "12345",
            "+0123456789",
            "+12",
            "+1234567890123456",
            "++4915112345678",
            "+49abc1234567",
            "",
        ] {
            assert_eq!(code(phone(bad)), "invalid_phone", "{bad}");
        }
    }

    #[test]
    fn locales_are_canonicalised_and_garbage_refused() {
        assert_eq!(locale("de-DE").unwrap(), Some("de-DE".into()));
        assert_eq!(locale(" EN-us ").unwrap(), Some("en-US".into()));
        assert_eq!(locale("zh-hant-tw").unwrap(), Some("zh-Hant-TW".into()));
        assert_eq!(locale("es-419").unwrap(), Some("es-419".into()));
        assert_eq!(locale("de-DE-1996").unwrap(), Some("de-DE-1996".into()));
        assert_eq!(locale("  ").unwrap(), None);
        for bad in [
            "d",
            "de_DE",
            "de-",
            "-de",
            "de-D",
            "de--DE",
            "1234",
            "de-DE-x-private",
            "de-<script>",
            &format!("de-{}", "a".repeat(40)),
        ] {
            assert_eq!(code(locale(bad)), "invalid_locale", "{bad}");
        }
    }

    #[test]
    fn time_zones_must_be_real_iana_names() {
        for good in [
            "Europe/Berlin",
            "UTC",
            "America/Argentina/Buenos_Aires",
            "Asia/Kolkata",
            "Etc/GMT+1",
        ] {
            assert_eq!(zone(good).unwrap(), Some(good.to_string()), "{good}");
        }
        for bad in [
            "Mars/Olympus",
            "europe/berlin",
            "Europe/Berlin/",
            "../etc/passwd",
            "+02:00",
            "Berlin",
        ] {
            assert_eq!(code(zone(bad)), "invalid_zoneinfo", "{bad}");
        }
        assert_eq!(zone("").unwrap(), None);
    }

    #[test]
    fn picture_urls_must_be_plain_https_with_a_host_and_no_credentials() {
        for good in [
            "https://cdn.example.com/a.png",
            "HTTPS://cdn.example.com/a.png?x=1#f",
            "https://cdn.example.com:8443/a.png",
            "https://[2001:db8::1]/a.png",
            "https://a.b",
        ] {
            assert_eq!(picture_url(good).unwrap(), Some(good.to_string()), "{good}");
        }
        for bad in [
            "http://insecure.example/a.png",
            "javascript:alert(1)",
            "data:image/png;base64,AAAA",
            "//cdn.example.com/a.png",
            "https://",
            "https:///a.png",
            "https://user:pw@cdn.example.com/a.png",
            "https://cdn.example.com/a b.png",
            "https://cdn.example.com/<script>",
            "https://cdn.exam ple.com",
            "https://cdn.example.com:notaport/",
            "https://cdn.example.com:/",
            "ftp://cdn.example.com/a",
            "https://cdn_example.com/x",
            "https://bücher.example/a.png",
            &format!("https://cdn.example.com/{}", "a".repeat(1100)),
        ] {
            assert_eq!(code(picture_url(bad)), "invalid_picture_url", "{bad}");
        }
        assert_eq!(picture_url("").unwrap(), None);
    }

    #[test]
    fn attribute_values_are_checked_by_type() {
        let def = |t: &str, f: &dyn Fn(&mut Definition)| {
            let mut d = Definition {
                key: "k".into(),
                data_type: t.into(),
                required: false,
                user_editable: true,
                regex: None,
                enum_values: None,
            };
            f(&mut d);
            d
        };
        let string = def("STRING", &|d| d.regex = Some("E-[0-9]{1,6}".into()));
        assert!(check_value(&string, &json!("E-1234")).is_ok());
        for bad in [
            json!("X-1"),
            json!("E-1234\n"),
            json!("xE-12"),
            json!(5),
            json!("E-1234567"),
        ] {
            assert!(check_value(&string, &bad).is_err(), "{bad}");
        }
        assert_eq!(
            code(check_value(
                &def("STRING", &|d| d.regex = Some("(".into())),
                &json!("x")
            )),
            "attribute_misconfigured"
        );
        assert!(check_value(&def("STRING", &|_| {}), &json!("x".repeat(1001))).is_err());
        let date = def("DATE", &|_| {});
        assert!(check_value(&date, &json!("2024-02-29")).is_ok());
        for bad in [
            json!("2024-13-45"),
            json!("2023-02-29"),
            json!("2024-2-9"),
            json!("24-02-29"),
            json!(20240229),
        ] {
            assert!(check_value(&date, &bad).is_err(), "{bad}");
        }
        let en = def("ENUM", &|d| {
            d.enum_values = Some(vec!["A".into(), "B".into()])
        });
        assert!(check_value(&en, &json!("A")).is_ok());
        assert!(check_value(&en, &json!("Z")).is_err() && check_value(&en, &json!(1)).is_err());
        assert!(
            check_value(&def("ENUM", &|_| {}), &json!("A")).is_err(),
            "an enum without values accepts nothing"
        );
        assert!(
            check_value(&def("NUMBER", &|_| {}), &json!(12.5)).is_ok()
                && check_value(&def("NUMBER", &|_| {}), &json!("12")).is_err()
        );
        assert!(
            check_value(&def("BOOLEAN", &|_| {}), &json!(false)).is_ok()
                && check_value(&def("BOOLEAN", &|_| {}), &json!("yes")).is_err()
        );
    }

    #[test]
    fn a_catastrophic_pattern_is_instant_because_matching_is_linear() {
        let d = Definition {
            key: "k".into(),
            data_type: "STRING".into(),
            required: false,
            user_editable: true,
            regex: Some("(a+)+$".into()),
            enum_values: None,
        };
        let input = format!("{}!", "a".repeat(5000));
        let start = std::time::Instant::now();
        assert!(check_value(&d, &json!(input)).is_err());
        assert!(start.elapsed().as_millis() < 2000);
    }

    #[test]
    fn unknown_keys_are_echoed_only_in_a_sanitised_form() {
        assert_eq!(safe_key("a<b>c d"), "a?b?c?d");
        assert_eq!(safe_key(&"x".repeat(100)).len(), 64);
    }
}
