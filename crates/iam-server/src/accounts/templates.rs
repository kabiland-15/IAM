//! Plain-text mails. Links are built from `config.issuer` ONLY, never from a request's Host header (host-header poisoning of reset
//! links is a classic account-takeover). Wording never confirms to a third party whether an account exists in a way the mailbox
//! owner does not already know: these messages go to the owner of the address, who is entitled to know.

use chrono::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailContent {
    pub subject: String,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct EmailTemplates {
    base: String,
}

impl EmailTemplates {
    /// `base` is the configured issuer without a trailing slash.
    pub fn new(base: &str) -> EmailTemplates {
        EmailTemplates {
            base: base.trim_end_matches('/').to_string(),
        }
    }

    pub fn verification(
        &self,
        given_name: Option<&str>,
        token: &str,
        ttl: Duration,
    ) -> EmailContent {
        EmailContent {
            subject: "Confirm your e-mail address".into(),
            text: format!(
                "{}Please confirm your e-mail address to activate your account:\n\n{}/verify-email?token={}\n\nThe link is valid for {}. You will be asked for the password you chose when registering.\nIf you did not create this account, ignore this message.\n",
                greeting(given_name),
                self.base,
                token,
                hours(ttl)
            ),
        }
    }

    pub fn account_already_exists(&self, given_name: Option<&str>) -> EmailContent {
        EmailContent {
            subject: "You already have an account".into(),
            text: format!(
                "{}Someone (hopefully you) tried to register with this e-mail address, but an account already exists.\n\nSign in: {}/login\nForgot your password? {}/forgot-password\n\nIf this was not you, no action is needed.\n",
                greeting(given_name),
                self.base,
                self.base
            ),
        }
    }

    pub fn password_reset(
        &self,
        given_name: Option<&str>,
        token: &str,
        ttl: Duration,
    ) -> EmailContent {
        EmailContent {
            subject: "Reset your password".into(),
            text: format!(
                "{}Use this link to choose a new password:\n\n{}/reset-password?token={}\n\nThe link is valid for {} and can be used once.\nIf you did not request this, ignore this message - your password has not changed.\n",
                greeting(given_name),
                self.base,
                token,
                minutes(ttl)
            ),
        }
    }

    pub fn invitation(&self, given_name: Option<&str>, token: &str, ttl: Duration) -> EmailContent {
        EmailContent {
            subject: "You have been invited".into(),
            text: format!(
                "{}An account has been created for you. Set your password to get started:\n\n{}/reset-password?token={}\n\nThe link is valid for {}.\n",
                greeting(given_name),
                self.base,
                token,
                hours(ttl)
            ),
        }
    }

    pub fn password_changed(&self, given_name: Option<&str>) -> EmailContent {
        EmailContent {
            subject: "Your password was changed".into(),
            text: format!(
                "{}The password of your account was just changed.\n\nIf this was you, no action is needed. If not, reset it immediately: {}/forgot-password\n",
                greeting(given_name),
                self.base
            ),
        }
    }
}

fn greeting(name: Option<&str>) -> String {
    match name.map(str::trim) {
        Some(n) if !n.is_empty() => format!("Hello {n},\n\n"),
        _ => "Hello,\n\n".to_string(),
    }
}

fn hours(d: Duration) -> String {
    let h = d.num_hours().max(1);
    format!("{h} {}", if h == 1 { "hour" } else { "hours" })
}

fn minutes(d: Duration) -> String {
    let m = d.num_minutes().max(1);
    format!("{m} {}", if m == 1 { "minute" } else { "minutes" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailed_links_come_from_configuration_only() {
        let t = EmailTemplates::new("https://iam.example.com/");
        let token = "T".repeat(43);
        assert!(
            t.verification(Some("Ada"), &token, Duration::hours(24))
                .text
                .contains(&format!(
                    "https://iam.example.com/verify-email?token={token}"
                ))
        );
        assert!(
            t.password_reset(Some("Ada"), &token, Duration::minutes(30))
                .text
                .contains(&format!(
                    "https://iam.example.com/reset-password?token={token}"
                ))
        );
        assert!(
            t.invitation(None, &token, Duration::hours(72))
                .text
                .starts_with("Hello,")
        );
        assert!(
            t.invitation(Some("  "), &token, Duration::hours(72))
                .text
                .starts_with("Hello,")
        );
        assert!(
            !t.account_already_exists(Some("Ada"))
                .text
                .contains("token=")
        );
        assert!(!t.password_changed(Some("Ada")).text.contains("token="));
        assert!(
            t.account_already_exists(None)
                .text
                .contains("https://iam.example.com/login")
        );
        assert!(
            t.account_already_exists(None)
                .text
                .contains("https://iam.example.com/forgot-password")
        );
        assert!(
            t.password_changed(None)
                .text
                .contains("https://iam.example.com/forgot-password")
        );
    }

    #[test]
    fn lifetimes_are_spelled_out_in_the_unit_the_reader_expects() {
        let t = EmailTemplates::new("https://x.example");
        assert!(
            t.verification(None, "t", Duration::hours(24))
                .text
                .contains("24 hours")
        );
        assert!(
            t.verification(None, "t", Duration::minutes(10))
                .text
                .contains("1 hour")
        );
        assert!(
            t.password_reset(None, "t", Duration::minutes(30))
                .text
                .contains("30 minutes")
        );
        assert!(
            t.password_reset(None, "t", Duration::seconds(5))
                .text
                .contains("1 minute ")
        );
    }
}
