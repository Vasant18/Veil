//! Secrets: well-known key formats, looked for in decoded text.

use std::sync::LazyLock;

use regex::{NoExpand, Regex};

struct Pattern {
    kind: &'static str,
    re: Regex,
}

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    [
        ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        ("github_token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
        ("anthropic_key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
        ("openai_key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}"),
        // The whole block: the key is the base64 after BEGIN, not the line.
        (
            "private_key",
            r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)",
        ),
    ]
    .into_iter()
    .map(|(kind, re)| Pattern {
        kind,
        re: Regex::new(re).expect("pattern compiles"),
    })
    .collect()
});

static PEM_BEGIN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap());
static PEM_END: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-----END [A-Z ]*PRIVATE KEY-----").unwrap());

const KEY: &str = "private_key";

/// Replaces every secret in text with [REDACTED:kind] and lists the kinds
/// found, one entry per secret.
pub fn redact(text: &str) -> (String, Vec<&'static str>) {
    let mut out = text.to_string();
    let mut found = Vec::new();
    for p in PATTERNS.iter() {
        let n = p.re.find_iter(&out).count();
        if n > 0 {
            out =
                p.re.replace_all(&out, NoExpand(&marker(p.kind)))
                    .into_owned();
            found.extend(std::iter::repeat_n(p.kind, n));
        }
    }
    (out, found)
}

fn marker(kind: &str) -> String {
    format!("[REDACTED:{kind}]")
}

/// Scanner redacts a sequence of strings in the order a model reads them.
/// A private key whose BEGIN line is in one string and the rest in the
/// next, as when a file is read in parts, is followed across them.
#[derive(Default)]
pub struct Scanner {
    in_key: bool,
}

impl Scanner {
    /// next scans one string. It returns the redacted text, or None when
    /// nothing in it had to change, and the kinds found.
    pub fn next(&mut self, text: &str) -> (Option<String>, Vec<&'static str>) {
        let mut found = Vec::new();
        let mut text = std::borrow::Cow::Borrowed(text);
        if self.in_key {
            found.push(KEY);
            match PEM_END.find(&text) {
                Some(end) => {
                    text = format!("{}{}", marker(KEY), &text[end.end()..]).into();
                    self.in_key = false;
                }
                None => return (Some(marker(KEY)), found),
            }
        }
        if let Some(begin) = PEM_BEGIN.find_iter(&text).last() {
            self.in_key = !PEM_END.is_match(&text[begin.end()..]);
        }
        let (clean, more) = redact(&text);
        let changed = !more.is_empty() || !found.is_empty();
        found.extend(more);
        (changed.then_some(clean), found)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // Built at run time so this file does not look like it leaks keys.
    pub fn aws() -> String {
        format!("AKIA{}", "IOSFODNN7EXAMPLE")
    }

    #[test]
    fn redacts_and_counts() {
        let gh = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        let (out, found) = redact(&format!("{} {gh} {}$1", aws(), aws()));
        assert_eq!(
            out,
            "[REDACTED:aws_access_key] [REDACTED:github_token] [REDACTED:aws_access_key]$1"
        );
        assert_eq!(found, ["aws_access_key", "aws_access_key", "github_token"]);
        for benign in [
            "AKIA too short",
            "ghp_short",
            "sk-ant-",
            "the BEGIN of a key",
        ] {
            assert_eq!(redact(benign), (benign.to_string(), vec![]));
        }
    }

    #[test]
    fn scanner_follows_a_key_across_strings() {
        let mut s = Scanner::default();
        assert_eq!(
            s.next("a -----BEGIN PRIVATE KEY-----\nMIIE"),
            (Some("a [REDACTED:private_key]".into()), vec![KEY])
        );
        assert_eq!(
            s.next("middle of the key"),
            (Some("[REDACTED:private_key]".into()), vec![KEY])
        );
        assert_eq!(
            s.next("tail\n-----END PRIVATE KEY----- done"),
            (Some("[REDACTED:private_key] done".into()), vec![KEY])
        );
        assert_eq!(s.next("plain"), (None, vec![]));
    }
}
