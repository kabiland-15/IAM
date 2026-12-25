use unicode_normalization::UnicodeNormalization;

use crate::error::ValidationError;

pub const MAX_LENGTH: usize = 254;

/// A validated, normalised e-mail address.
///
/// * `display`: what the user typed (trimmed, NFKC, domain in ASCII) - used when addressing mail;
/// * `normalized`: the identity key - lower-case, domain in punycode. Two addresses are the same account iff their `normalized`
///   values are equal.
///
/// Deliberately conservative: ASCII local part without quoting or comments, a real domain with at least two labels, no IP
/// literals. Syntax only - deliverability is proven by the verification mail, never by probing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailAddress {
    pub display: String,
    pub normalized: String,
}

fn invalid() -> ValidationError {
    ValidationError::new("invalid_email", "The e-mail address is not valid.")
}

const LOCAL_SPECIALS: &str = "!#$%&'*+/=?^_`{|}~-";

fn local_ok(local: &str) -> bool {
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return false;
    }
    local
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || LOCAL_SPECIALS.contains(c))
}

fn label_ok(label: &str) -> bool {
    let b = label.as_bytes();
    if b.is_empty() || b.len() > 63 || b[0] == b'-' || b[b.len() - 1] == b'-' {
        return false;
    }
    b.iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

impl EmailAddress {
    pub fn parse(raw: &str) -> Result<EmailAddress, ValidationError> {
        let s: String = raw.trim().nfkc().collect();
        if s.is_empty() || s.chars().count() > MAX_LENGTH + 64 {
            return Err(invalid());
        }
        if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(invalid());
        }
        let (local, domain) = s.split_once('@').ok_or_else(invalid)?;
        if local.is_empty() || domain.is_empty() || domain.contains('@') || !local_ok(local) {
            return Err(invalid());
        }
        let ascii = idna::domain_to_ascii_strict(domain)
            .map_err(|_| invalid())?
            .to_lowercase();
        let ascii = ascii.strip_suffix('.').unwrap_or(&ascii).to_string();
        let labels: Vec<&str> = ascii.split('.').collect();
        if labels.len() < 2 || ascii.len() > 253 || !labels.iter().all(|l| label_ok(l)) {
            return Err(invalid());
        }
        if labels[labels.len() - 1].bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid()); // rejects 1.2.3.4
        }
        let normalized = format!("{}@{}", local.to_lowercase(), ascii);
        if normalized.len() > MAX_LENGTH {
            return Err(invalid());
        }
        Ok(EmailAddress {
            display: format!("{local}@{ascii}"),
            normalized,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_case_trim_and_unicode_forms() {
        assert_eq!(
            EmailAddress::parse("  Ada.Lovelace@Example.COM ")
                .unwrap()
                .normalized,
            "ada.lovelace@example.com"
        );
        // full-width characters fold to ASCII under NFKC: no second account via look-alikes
        assert_eq!(
            EmailAddress::parse("ａｄａ@example.com")
                .unwrap()
                .normalized,
            "ada@example.com"
        );
    }

    #[test]
    fn international_domains_are_stored_as_punycode() {
        assert_eq!(
            EmailAddress::parse("user@bücher.example")
                .unwrap()
                .normalized,
            "user@xn--bcher-kva.example"
        );
        assert_eq!(
            EmailAddress::parse("user@xn--bcher-kva.example")
                .unwrap()
                .normalized,
            "user@xn--bcher-kva.example"
        );
    }

    #[test]
    fn keeps_local_part_case_for_display_but_not_for_identity() {
        let a = EmailAddress::parse("Ada@Example.com").unwrap();
        assert_eq!(a.display, "Ada@example.com");
        assert_eq!(a.normalized, "ada@example.com");
    }

    #[test]
    fn rejects_malformed_addresses() {
        for bad in [
            "",
            " ",
            "plain",
            "@example.com",
            "ada@",
            "a@b",
            "a@@example.com",
            "a b@example.com",
            "ada@exa mple.com",
            "ada@example..com",
            ".ada@example.com",
            "ada.@example.com",
            "a..da@example.com",
            "\"quoted\"@example.com",
            "ada@[127.0.0.1]",
            "ada@1.2.3.4",
            "ada@-example.com",
            "ada@example-.com",
            "ada@exa_mple.com",
            "josé@example.com",
            "ada@exam\nple.com",
            "ada@example.com\u{0}",
            "ada,bob@example.com",
            "ada@example.com>",
        ] {
            let e = EmailAddress::parse(bad).expect_err(bad);
            assert_eq!(e.code, "invalid_email", "{bad:?}");
        }
    }

    #[test]
    fn rejects_overlong_addresses() {
        assert!(EmailAddress::parse(&format!("{}@example.com", "a".repeat(65))).is_err());
        assert!(
            EmailAddress::parse(&format!(
                "a@{}com",
                format!("{}.", "b".repeat(60)).repeat(5)
            ))
            .is_err()
        );
    }

    #[test]
    fn plus_addressing_stays_distinct_because_the_providers_rules_are_unknown() {
        assert_ne!(
            EmailAddress::parse("ada+x@example.com").unwrap().normalized,
            EmailAddress::parse("ada@example.com").unwrap().normalized
        );
    }
}
