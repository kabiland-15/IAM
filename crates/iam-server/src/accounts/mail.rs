//! Sending mail. The outbox dispatcher is the only caller: services never send inline (a slow or failing SMTP server must not
//! block, fail or - through timing - reveal anything about a request).

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::config::{Config, MailMode};

/// A delivery attempt failed. The text is stored (shortened) as `last_error`, so it must never contain a message body.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct MailError(pub String);

#[async_trait]
pub trait Mailer: Send + Sync {
    async fn send(&self, to: &str, subject: &str, text: &str) -> Result<(), MailError>;
}

/// Discards everything.
pub struct NullMailer;

#[async_trait]
impl Mailer for NullMailer {
    async fn send(&self, _to: &str, _subject: &str, _text: &str) -> Result<(), MailError> {
        Ok(())
    }
}

/// Appends mails to a file, one-time tokens and all. DEVELOPMENT ONLY: `Config::validate` refuses this mode on a public service.
pub struct LogMailer {
    path: PathBuf,
    write: tokio::sync::Mutex<()>,
}

impl LogMailer {
    pub fn new(path: PathBuf) -> LogMailer {
        LogMailer {
            path,
            write: tokio::sync::Mutex::new(()),
        }
    }
}

#[async_trait]
impl Mailer for LogMailer {
    async fn send(&self, to: &str, subject: &str, text: &str) -> Result<(), MailError> {
        use tokio::io::AsyncWriteExt;
        let _one_writer_at_a_time = self.write.lock().await;
        let err = |e: std::io::Error| {
            MailError(format!(
                "cannot write the development mail log: {}",
                e.kind()
            ))
        };
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(dir).await.map_err(err)?;
        }
        let mut options = tokio::fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        options.mode(0o600); // it holds live one-time links
        let mut file = options.open(&self.path).await.map_err(err)?;
        let entry = format!("=== To: {to}\n=== Subject: {subject}\n{text}\n\n");
        file.write_all(entry.as_bytes()).await.map_err(err)?;
        file.flush().await.map_err(err)
    }
}

/// SMTP through `lettre`. `smtp_url` is e.g. `smtps://user:password@smtp.example.com:465`.
pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl SmtpMailer {
    pub fn new(smtp_url: &str, from: &str) -> Result<SmtpMailer, String> {
        let transport = AsyncSmtpTransport::<Tokio1Executor>::from_url(smtp_url)
            .map_err(|_| "IAM_SMTP_URL is not a valid smtp:// or smtps:// URL.".to_string())?
            .build();
        let from: Mailbox = from.parse().map_err(|_| {
            "IAM_MAIL_FROM is not a valid mailbox, e.g. 'IAM <no-reply@example.com>'.".to_string()
        })?;
        Ok(SmtpMailer { transport, from })
    }
}

#[async_trait]
impl Mailer for SmtpMailer {
    async fn send(&self, to: &str, subject: &str, text: &str) -> Result<(), MailError> {
        // lettre encodes header values, so a CR/LF in `to` or `subject` cannot inject headers; recipients are validated addresses anyway
        let to: Mailbox = to
            .parse()
            .map_err(|_| MailError("the recipient address is not a valid mailbox".into()))?;
        let message = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(subject)
            .header(ContentType::TEXT_PLAIN)
            .body(text.to_string())
            .map_err(|_| MailError("the message could not be built".into()))?;
        self.transport
            .send(message)
            .await
            .map(|_| ())
            .map_err(|e| MailError(format!("smtp: {e}")))
    }
}

/// The mailer the configuration asks for.
pub fn mailer_from_config(config: &Config) -> Result<Arc<dyn Mailer>, String> {
    match config.mail {
        MailMode::Off => Ok(Arc::new(NullMailer)),
        MailMode::Log => Ok(Arc::new(LogMailer::new(config.mail_log_file.clone()))),
        MailMode::Smtp => {
            let url = config
                .smtp_url
                .as_deref()
                .ok_or("IAM_MAIL=smtp needs IAM_SMTP_URL.")?;
            Ok(Arc::new(SmtpMailer::new(url, &config.mail_from)?))
        }
    }
}

/// A mailer for tests (here and in the integration tests of other modules).
#[doc(hidden)]
pub mod testing {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use async_trait::async_trait;

    use super::{MailError, Mailer};

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SentMail {
        pub to: String,
        pub subject: String,
        pub text: String,
    }

    /// Captures what would have been mailed; can be told to fail the next N sends, or every send.
    #[derive(Default)]
    pub struct RecordingMailer {
        sent: Mutex<Vec<SentMail>>,
        failures: Mutex<i64>,
        fail_always: AtomicBool,
    }

    impl RecordingMailer {
        pub fn new() -> RecordingMailer {
            RecordingMailer::default()
        }

        pub fn fail_next(&self, n: i64) {
            *self.failures.lock().unwrap_or_else(|e| e.into_inner()) = n;
        }

        pub fn fail_always(&self, v: bool) {
            self.fail_always.store(v, Ordering::SeqCst);
        }

        pub fn all(&self) -> Vec<SentMail> {
            self.sent.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }

        /// Mails to `address`, oldest first (case-insensitive: the stored address keeps the case the user typed).
        pub fn to(&self, address: &str) -> Vec<SentMail> {
            self.all()
                .into_iter()
                .filter(|m| m.to.eq_ignore_ascii_case(address))
                .collect()
        }

        pub fn count_to(&self, address: &str) -> usize {
            self.to(address).len()
        }
    }

    #[async_trait]
    impl Mailer for RecordingMailer {
        async fn send(&self, to: &str, subject: &str, text: &str) -> Result<(), MailError> {
            let scripted_failure = {
                let mut n = self.failures.lock().unwrap_or_else(|e| e.into_inner());
                let fail = *n > 0;
                if fail {
                    *n -= 1;
                }
                fail
            };
            if self.fail_always.load(Ordering::SeqCst) || scripted_failure {
                return Err(MailError("smtp down".into()));
            }
            self.sent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(SentMail {
                    to: to.to_string(),
                    subject: subject.to_string(),
                    text: text.to_string(),
                });
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::config_from_map;

    fn cfg(extra: &[(&str, &str)]) -> Config {
        let mut v = vec![("IAM_DATABASE_URL", "mysql://u:p@127.0.0.1/iam")];
        v.extend_from_slice(extra);
        config_from_map(&v).unwrap()
    }

    #[tokio::test]
    async fn the_configuration_picks_the_mailer_and_a_bad_smtp_setup_is_named() {
        assert!(mailer_from_config(&cfg(&[("IAM_MAIL", "off")])).is_ok());
        assert!(
            mailer_from_config(&cfg(&[("IAM_MAIL", "smtp")]))
                .err()
                .unwrap()
                .contains("IAM_SMTP_URL")
        );
        assert!(
            mailer_from_config(&cfg(&[("IAM_MAIL", "smtp"), ("IAM_SMTP_URL", "not a url")]))
                .err()
                .unwrap()
                .contains("IAM_SMTP_URL")
        );
        assert!(
            mailer_from_config(&cfg(&[
                ("IAM_MAIL", "smtp"),
                ("IAM_SMTP_URL", "smtp://localhost:2525"),
                ("IAM_MAIL_FROM", "garbage")
            ]))
            .err()
            .unwrap()
            .contains("IAM_MAIL_FROM")
        );
        assert!(
            mailer_from_config(&cfg(&[
                ("IAM_MAIL", "smtp"),
                ("IAM_SMTP_URL", "smtp://localhost:2525")
            ]))
            .is_ok()
        );
    }

    #[tokio::test]
    async fn the_log_mailer_appends_to_a_private_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/mail.log");
        let m = LogMailer::new(path.clone());
        m.send("a@example.com", "Hi", "first body").await.unwrap();
        m.send("b@example.com", "Yo", "second body").await.unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("To: a@example.com") && text.contains("second body"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[tokio::test]
    async fn the_recording_mailer_can_be_told_to_fail() {
        let m = testing::RecordingMailer::new();
        m.fail_next(2);
        assert!(m.send("a@x.com", "s", "b").await.is_err());
        assert!(m.send("a@x.com", "s", "b").await.is_err());
        assert!(m.send("A@x.com", "s", "b").await.is_ok());
        assert_eq!(m.count_to("a@X.com"), 1);
        m.fail_always(true);
        assert!(m.send("a@x.com", "s", "b").await.is_err());
        assert_eq!(m.all().len(), 1);
    }
}
