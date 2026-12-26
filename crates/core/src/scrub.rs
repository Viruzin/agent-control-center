//! Deterministic Secret Scrubber (OWASP MCP01) using `regex-lite`.
//!
//! Redacts private keys, URL credentials, JWTs, auth headers, known provider keys,
//! and generic secret assignments before data is persisted or emitted over IPC/MCP/WS.

use std::fmt;
use std::sync::OnceLock;

use regex_lite::{Captures, Regex};
use serde_json::Value;

/// Error returned when compiling the scrubber regex rules fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrubError {
    message: String,
}

impl ScrubError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ScrubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ScrubError {}

/// Outcome of running [`SecretScrubber::scrub`] over an input string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrubResult {
    /// Sanitized text with secrets replaced by deterministic markers.
    pub text: String,
    /// Number of secret occurrences redacted across all rules.
    pub redaction_count: usize,
}

#[derive(Clone, Copy)]
enum ReplacementKind {
    Static(&'static str),
    UrlCredentials,
    AuthHeader,
    KeyValueSecret,
}

struct ScrubRule {
    regex: Regex,
    kind: ReplacementKind,
}

/// Reusable deterministic secret scrubber compiled once per instance.
pub struct SecretScrubber {
    rules: Vec<ScrubRule>,
}

const REDACTED_PREFIX: &str = "[REDACTED:";

impl SecretScrubber {
    /// Compiles all deterministic MCP01 scrubbing rules in evaluation order.
    pub fn new() -> Result<Self, ScrubError> {
        let specs: [(&str, ReplacementKind); 9] = [
            // 1. Multiline PEM private key blocks.
            (
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                ReplacementKind::Static("[REDACTED:PEM_KEY]"),
            ),
            // 2. Embedded credentials inside http(s) URLs.
            (
                r"(?i)\b(https?://)([^:@/\s]+):([^@/\s]+)@",
                ReplacementKind::UrlCredentials,
            ),
            // 3. JSON Web Tokens (three base64url segments).
            (
                r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
                ReplacementKind::Static("[REDACTED:JWT]"),
            ),
            // 4. Authorization Bearer / Basic headers and standalone Bearer tokens.
            (
                r"(?i)\b(authorization\s*[:=]\s*(?:bearer|basic)\s+|bearer\s+)([A-Za-z0-9\-._~+/]{8,}=*)",
                ReplacementKind::AuthHeader,
            ),
            // 5a. Google / Gemini API keys.
            (
                r"\bAIza[0-9A-Za-z\-_]{20,}\b",
                ReplacementKind::Static("[REDACTED:API_KEY]"),
            ),
            // 5b. OpenAI / Anthropic / Stripe keys.
            (
                r"\b(?:sk-(?:proj-|ant-|live-|test-)?|pk_(?:live|test)_|rk_(?:live|test)_)[A-Za-z0-9\-_]{16,}\b",
                ReplacementKind::Static("[REDACTED:API_KEY]"),
            ),
            // 5c. GitHub personal / OAuth / fine-grained tokens.
            (
                r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b",
                ReplacementKind::Static("[REDACTED:GH_TOKEN]"),
            ),
            // 5d. AWS access key IDs.
            (
                r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
                ReplacementKind::Static("[REDACTED:AWS_KEY]"),
            ),
            // 5e. Slack tokens.
            (
                r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b",
                ReplacementKind::Static("[REDACTED:SLACK_TOKEN]"),
            ),
        ];

        let mut rules = Vec::with_capacity(specs.len() + 1);
        for (pattern, kind) in specs {
            let regex = Regex::new(pattern).map_err(|err| {
                ScrubError::new(format!("invalid scrub regex '{pattern}': {err}"))
            })?;
            rules.push(ScrubRule { regex, kind });
        }

        // 6. Generic *_SECRET / *_KEY / *_TOKEN / *_PASSWORD assignments (env, JSON, YAML, query).
        let kv_pattern = r#"(?i)\b([A-Z0-9_]*(?:SECRET|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|AUTH_?TOKEN|ACCESS_?TOKEN|REFRESH_?TOKEN|PASSWORD|PASSWD|TOKEN))\b(["']?\s*[:=]\s*["']?)([^\s"',;\}\]\[]{6,})(["']?)"#;
        let kv_regex = Regex::new(kv_pattern)
            .map_err(|err| ScrubError::new(format!("invalid kv scrub regex: {err}")))?;
        rules.push(ScrubRule {
            regex: kv_regex,
            kind: ReplacementKind::KeyValueSecret,
        });

        Ok(Self { rules })
    }

    /// Scrubs all recognized secret patterns from `input` and reports how many redactions ran.
    #[must_use]
    pub fn scrub(&self, input: &str) -> ScrubResult {
        let mut current = input.to_owned();
        let mut redaction_count = 0usize;

        for rule in &self.rules {
            let mut rule_hits = 0usize;
            let replaced =
                rule.regex
                    .replace_all(&current, |caps: &Captures<'_>| match rule.kind {
                        ReplacementKind::Static(marker) => {
                            rule_hits = rule_hits.saturating_add(1);
                            marker.to_owned()
                        }
                        ReplacementKind::UrlCredentials => {
                            let full = caps.get(0).map_or("", |m| m.as_str());
                            let Some(scheme) = caps.get(1).map(|m| m.as_str()) else {
                                return full.to_owned();
                            };
                            let user = caps.get(2).map_or("", |m| m.as_str());
                            let pass = caps.get(3).map_or("", |m| m.as_str());
                            if user == "[REDACTED" && pass == "CREDENTIALS]" {
                                return full.to_owned();
                            }
                            rule_hits = rule_hits.saturating_add(1);
                            format!("{scheme}[REDACTED:CREDENTIALS]@")
                        }
                        ReplacementKind::AuthHeader => {
                            let full = caps.get(0).map_or("", |m| m.as_str());
                            let Some(prefix) = caps.get(1).map(|m| m.as_str()) else {
                                return full.to_owned();
                            };
                            let token = caps.get(2).map_or("", |m| m.as_str());
                            if token.starts_with(REDACTED_PREFIX) {
                                return full.to_owned();
                            }
                            rule_hits = rule_hits.saturating_add(1);
                            format!("{prefix}[REDACTED:TOKEN]")
                        }
                        ReplacementKind::KeyValueSecret => {
                            let full = caps.get(0).map_or("", |m| m.as_str());
                            let key = caps.get(1).map_or("", |m| m.as_str());
                            let sep = caps.get(2).map_or("", |m| m.as_str());
                            let val = caps.get(3).map_or("", |m| m.as_str());
                            let close = caps.get(4).map_or("", |m| m.as_str());
                            if val.starts_with(REDACTED_PREFIX) {
                                return full.to_owned();
                            }
                            rule_hits = rule_hits.saturating_add(1);
                            format!("{key}{sep}[REDACTED:SECRET]{close}")
                        }
                    });

            if rule_hits > 0 {
                redaction_count = redaction_count.saturating_add(rule_hits);
                current = replaced.into_owned();
            }
        }

        ScrubResult {
            text: current,
            redaction_count,
        }
    }

    /// Convenience wrapper returning only the redacted text.
    #[must_use]
    pub fn scrub_text(&self, input: &str) -> String {
        self.scrub(input).text
    }

    /// Recursively scrubs every string leaf inside a JSON value in place.
    ///
    /// Returns the total number of secret redactions performed.
    pub fn scrub_json_value(&self, value: &mut Value) -> usize {
        match value {
            Value::String(text) => {
                let result = self.scrub(text);
                if result.redaction_count > 0 {
                    *text = result.text;
                }
                result.redaction_count
            }
            Value::Array(items) => items.iter_mut().fold(0usize, |acc, item| {
                acc.saturating_add(self.scrub_json_value(item))
            }),
            Value::Object(map) => map.values_mut().fold(0usize, |acc, entry| {
                acc.saturating_add(self.scrub_json_value(entry))
            }),
            Value::Null | Value::Bool(_) | Value::Number(_) => 0,
        }
    }
}

/// Returns a process-wide lazily initialized [`SecretScrubber`] without panicking.
pub fn default_scrubber() -> Result<&'static SecretScrubber, ScrubError> {
    static INSTANCE: OnceLock<Result<SecretScrubber, ScrubError>> = OnceLock::new();
    match INSTANCE.get_or_init(SecretScrubber::new) {
        Ok(scrubber) => Ok(scrubber),
        Err(err) => Err(err.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn scrubs_pem_private_key_block() -> TestResult {
        let scrubber = SecretScrubber::new()?;
        let input = "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\nline2\n-----END RSA PRIVATE KEY-----\nafter";
        let first = scrubber.scrub(input);
        assert_eq!(first.text, "before\n[REDACTED:PEM_KEY]\nafter");
        assert_eq!(first.redaction_count, 1);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        assert_eq!(second.redaction_count, 0);
        Ok(())
    }

    #[test]
    fn scrubs_url_credentials_and_is_idempotent() -> TestResult {
        let scrubber = SecretScrubber::new()?;
        let input = "git clone https://alice:s3cr3tPass@example.com/repo.git";
        let first = scrubber.scrub(input);
        assert_eq!(
            first.text,
            "git clone https://[REDACTED:CREDENTIALS]@example.com/repo.git"
        );
        assert_eq!(first.redaction_count, 1);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        assert_eq!(second.redaction_count, 0);
        Ok(())
    }

    #[test]
    fn scrubs_jwt_and_auth_headers() -> TestResult {
        let scrubber = SecretScrubber::new()?;
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRldiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let input =
            format!("Authorization: Bearer {jwt}\nAuthorization: Basic dXNlcjpwYXNzMTIzNA==");
        let first = scrubber.scrub(&input);
        assert!(first.text.contains("Authorization: Bearer [REDACTED:JWT]"));
        assert!(first.text.contains("Authorization: Basic [REDACTED:TOKEN]"));
        assert!(
            !first
                .text
                .contains("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
        );
        assert!(!first.text.contains("dXNlcjpwYXNzMTIzNA=="));
        assert_eq!(first.redaction_count, 2);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        assert_eq!(second.redaction_count, 0);
        Ok(())
    }

    #[test]
    fn scrubs_known_provider_keys() -> TestResult {
        let scrubber = SecretScrubber::new()?;
        let gemini = "AIzaSyDummyTestKey1234567890abcdef";
        let openai = "sk-proj-1234567890abcdefghijklmnop";
        let anthropic = "sk-ant-api03-1234567890abcdefghij";
        let github = "ghp_1234567890abcdefghijklmnopqrstuvwx";
        let github_fg = "github_pat_1234567890abcdefghijklmnopqrstuvwx";
        let aws = "AKIAIOSFODNN7EXAMPLE";
        let slack = "xoxb-1234567890-abcdef123456";

        let input = [gemini, openai, anthropic, github, github_fg, aws, slack].join(" ");
        let first = scrubber.scrub(&input);
        assert_eq!(first.redaction_count, 7);
        for raw in [gemini, openai, anthropic, github, github_fg, aws, slack] {
            assert!(!first.text.contains(raw));
        }
        assert!(first.text.contains("[REDACTED:API_KEY]"));
        assert!(first.text.contains("[REDACTED:GH_TOKEN]"));
        assert!(first.text.contains("[REDACTED:AWS_KEY]"));
        assert!(first.text.contains("[REDACTED:SLACK_TOKEN]"));

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        assert_eq!(second.redaction_count, 0);
        Ok(())
    }

    #[test]
    fn scrubs_generic_key_value_secret_assignments() -> TestResult {
        let scrubber = SecretScrubber::new()?;
        let input = r#"MY_API_SECRET=super_secret_value_12345
{"access_token": "tok_9876543210abcdef", "password": "correct-horse-battery"}
GEMINI_API_KEY=AIzaSyDummyTestKey1234567890abcdef"#;
        let first = scrubber.scrub(input);
        assert!(first.text.contains("MY_API_SECRET=[REDACTED:SECRET]"));
        assert!(
            first
                .text
                .contains(r#""access_token": "[REDACTED:SECRET]""#)
        );
        assert!(first.text.contains(r#""password": "[REDACTED:SECRET]""#));
        assert!(first.text.contains("GEMINI_API_KEY=[REDACTED:API_KEY]"));
        assert!(!first.text.contains("super_secret_value_12345"));
        assert!(!first.text.contains("tok_9876543210abcdef"));
        assert!(!first.text.contains("correct-horse-battery"));
        assert_eq!(first.redaction_count, 4);

        let second = scrubber.scrub(&first.text);
        assert_eq!(second.text, first.text);
        assert_eq!(second.redaction_count, 0);
        Ok(())
    }

    #[test]
    fn avoids_false_positives_on_normal_text_and_paths() -> TestResult {
        let scrubber = SecretScrubber::new()?;
        let input = "Running cargo test for uuid 451398c6-5cbb-466e-9cfe-aa49c19646b1 at C:\\repo\\crates\\core\\src\\lib.rs -> https://docs.rs/serde/latest/serde/ token_count: 1650 token = true";
        let result = scrubber.scrub(input);
        assert_eq!(result.redaction_count, 0);
        assert_eq!(result.text, input);
        Ok(())
    }

    #[test]
    fn scrubs_json_values_recursively() -> TestResult {
        let scrubber = SecretScrubber::new()?;
        let mut payload = json!({
            "agent": "worker-1",
            "log": "Authorization: Bearer abcdef1234567890",
            "nested": [
                "clean message",
                {
                    "detail": "DB_PASSWORD=myVerySecretPassword99",
                    "count": 3,
                    "ok": true
                }
            ]
        });
        let hits = scrubber.scrub_json_value(&mut payload);
        assert_eq!(hits, 2);
        assert_eq!(
            payload["log"],
            Value::String("Authorization: Bearer [REDACTED:TOKEN]".to_owned())
        );
        assert_eq!(
            payload["nested"][1]["detail"],
            Value::String("DB_PASSWORD=[REDACTED:SECRET]".to_owned())
        );
        assert_eq!(payload["nested"][1]["count"], json!(3));

        let second_hits = scrubber.scrub_json_value(&mut payload);
        assert_eq!(second_hits, 0);
        Ok(())
    }

    #[test]
    fn default_scrubber_initializes_and_scrubs() -> TestResult {
        let scrubber = default_scrubber()?;
        let redacted = scrubber.scrub_text("token=my_super_secret_token");
        assert_eq!(redacted, "token=[REDACTED:SECRET]");
        Ok(())
    }
}
