//! Password strength rules (NIST SP 800-63B style: length over composition rules, deny-list, no context words). Passwords are never
//! truncated or silently altered; the maximum length only bounds hashing cost.

use std::collections::HashSet;
use std::sync::OnceLock;

use crate::error::ValidationError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Violation {
    TooShort,
    TooLong,
    CommonPassword,
    ContainsEmail,
    ContainsName,
    LowVariety,
    Sequential,
    InvalidCharacters,
}

/// Per-user context the password must not echo. All parts optional.
#[derive(Debug, Clone, Default)]
pub struct PasswordContext {
    pub email: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PasswordPolicy {
    pub min_length: usize,
    pub max_length: usize,
}

fn common() -> &'static HashSet<String> {
    static SET: OnceLock<HashSet<String>> = OnceLock::new();
    SET.get_or_init(|| {
        include_str!("common-passwords.txt")
            .lines()
            .map(|l| l.trim().to_lowercase())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect()
    })
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        PasswordPolicy {
            min_length: 12,
            max_length: 128,
        }
    }
}

impl PasswordPolicy {
    pub fn new(min_length: usize, max_length: usize) -> PasswordPolicy {
        assert!(
            min_length >= 8 && max_length >= min_length,
            "invalid password length bounds"
        );
        PasswordPolicy {
            min_length,
            max_length,
        }
    }

    pub fn check(&self, password: &str, ctx: &PasswordContext) -> Vec<Violation> {
        let mut v = Vec::new();
        let len = password.chars().count();
        if len < self.min_length {
            v.push(Violation::TooShort);
        }
        if len > self.max_length {
            v.push(Violation::TooLong);
        }
        if password
            .chars()
            .any(|c| c == '\0' || (c.is_control() && c != '\t'))
        {
            v.push(Violation::InvalidCharacters);
        }
        let lower = password.to_lowercase();
        if common().contains(&lower) {
            v.push(Violation::CommonPassword);
        }
        if lower.chars().collect::<HashSet<_>>().len() <= 3 {
            v.push(Violation::LowVariety);
        }
        if is_sequential(&lower) {
            v.push(Violation::Sequential);
        }
        if let Some(email) = &ctx.email {
            let email = email.to_lowercase();
            let local = email.split('@').next().unwrap_or("");
            if (local.chars().count() >= 4 && lower.contains(local)) || lower.contains(&email) {
                v.push(Violation::ContainsEmail);
            }
        }
        if contains_part(&lower, &ctx.given_name) || contains_part(&lower, &ctx.family_name) {
            v.push(Violation::ContainsName);
        }
        v
    }

    pub fn require(&self, password: &str, ctx: &PasswordContext) -> Result<(), ValidationError> {
        let v = self.check(password, ctx);
        if v.is_empty() {
            Ok(())
        } else {
            Err(ValidationError::new(
                "weak_password",
                format!("The password does not meet the policy: {v:?}"),
            ))
        }
    }
}

fn contains_part(lower_password: &str, part: &Option<String>) -> bool {
    match part {
        Some(p) => {
            let p = p.trim().to_lowercase();
            p.chars().count() >= 4 && lower_password.contains(&p)
        }
        None => false,
    }
}

/// True when (almost) the whole password is an ascending/descending run such as `abcdefghijkl` or `987654321098`.
fn is_sequential(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() < 8 {
        return false;
    }
    let steps = chars
        .windows(2)
        .filter(|w| (w[1] as i64 - w[0] as i64).abs() == 1)
        .count();
    steps >= chars.len() - 2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> PasswordContext {
        PasswordContext::default()
    }

    #[test]
    fn accepts_a_long_passphrase_without_composition_rules() {
        let p = PasswordPolicy::default();
        assert!(p.check("correct horse battery staple", &ctx()).is_empty());
        assert!(
            p.check("a-very-long-lowercase-passphrase", &ctx())
                .is_empty()
        );
    }

    #[test]
    fn enforces_length_bounds() {
        let p = PasswordPolicy::default();
        assert!(p.check("Sh0rt!pw", &ctx()).contains(&Violation::TooShort));
        assert!(
            p.check(&"x7!".repeat(50), &ctx())
                .contains(&Violation::TooLong)
        );
    }

    #[test]
    fn rejects_common_passwords_case_insensitively() {
        let p = PasswordPolicy::default();
        assert!(
            p.check("PasswordPassword", &ctx())
                .contains(&Violation::CommonPassword)
        );
        assert!(
            p.check("1q2w3e4r5t6y", &ctx())
                .contains(&Violation::CommonPassword)
        );
    }

    #[test]
    fn rejects_low_variety_and_sequences() {
        let p = PasswordPolicy::default();
        assert!(
            p.check("aaaaaaaaaaaaaa", &ctx())
                .contains(&Violation::LowVariety)
        );
        assert!(
            p.check("abababababab", &ctx())
                .contains(&Violation::LowVariety)
        );
        assert!(
            p.check("abcdefghijklmnop", &ctx())
                .contains(&Violation::Sequential)
        );
        assert!(
            p.check("9876543210987", &ctx())
                .contains(&Violation::Sequential)
        );
    }

    #[test]
    fn rejects_passwords_containing_the_users_own_data() {
        let p = PasswordPolicy::default();
        let c = PasswordContext {
            email: Some("ada.lovelace@example.com".into()),
            given_name: Some("Ada".into()),
            family_name: Some("Lovelace".into()),
        };
        assert!(
            p.check("my-ada.lovelace-secret", &c)
                .contains(&Violation::ContainsEmail)
        );
        assert!(
            p.check("xx-LOVELACE-yy-1923", &c)
                .contains(&Violation::ContainsName)
        );
        // a 3-letter given name is too short to be a useful rule
        assert!(p.check("totally unrelated passphrase", &c).is_empty());
    }

    #[test]
    fn rejects_control_characters_and_require_gives_a_stable_code() {
        let p = PasswordPolicy::default();
        assert!(
            p.check("valid-looking-password\0x", &ctx())
                .contains(&Violation::InvalidCharacters)
        );
        assert_eq!(
            p.require("short", &ctx()).unwrap_err().code,
            "weak_password"
        );
    }
}
