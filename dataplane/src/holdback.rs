//! Holdback: redacting text that arrives a fragment at a time.
//!
//! A model writes its answer a few characters per event, so a key can be
//! split across two events: "AKIA" in one, the rest in the next. Redacting
//! each fragment alone would miss it, and holding the whole answer back
//! would stall the agent. Holdback sends everything that is provably safe
//! and holds only the end of the text that could still turn into a secret:
//! the last few dozen characters, and the whole trailing run of key-like
//! characters, however long, because a token is one such run.
//!
//! A private key is the exception to holding: once its BEGIN line is seen,
//! the marker goes out at once and everything up to its END line is dropped.

use crate::detect::{self, Act, Hit, PRIVATE_KEY, Policy};

/// Characters always held back: enough for any secret with spaces or
/// punctuation in it (a card number, a PEM header) to be seen whole.
pub const TAIL: usize = 64;
/// A trailing key-like run longer than this is not held past it.
const MAX_HELD: usize = 8 << 10;

/// What the text is: model prose, or raw JSON fragments of a tool call,
/// where escapes such as \n sit right against the next word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Text {
    Prose,
    Json,
}

pub struct Holdback {
    policy: Policy,
    text: Text,
    pending: String,
    in_key: bool,
    /// Findings redacted so far.
    pub redacted: Vec<Hit>,
}

impl Holdback {
    pub fn new(policy: Policy, text: Text) -> Self {
        Holdback {
            policy,
            text,
            pending: String::new(),
            in_key: false,
            redacted: Vec::new(),
        }
    }

    /// push takes the next fragment and returns what is safe to send now,
    /// which may be nothing.
    pub fn push(&mut self, fragment: &str) -> String {
        self.pending.push_str(fragment);
        self.drain(false)
    }

    /// finish returns everything still held, redacted: the block is over.
    pub fn finish(&mut self) -> String {
        self.drain(true)
    }

    fn drain(&mut self, all: bool) -> String {
        let mut out = String::new();
        loop {
            if self.in_key {
                match detect::key_end(&self.pending) {
                    Some(end) => {
                        self.pending.drain(..end);
                        self.in_key = false;
                    }
                    None => {
                        // Keep only enough to see an END line split in two.
                        let keep = if all {
                            self.pending.len()
                        } else {
                            floor(&self.pending, self.pending.len().saturating_sub(TAIL))
                        };
                        self.pending.drain(..keep);
                        return out;
                    }
                }
            }
            let hits = self.find();
            // An open key: what comes before it goes, then the marker, then
            // nothing until its END line.
            if let Some(h) = hits
                .iter()
                .find(|h| h.kind == PRIVATE_KEY && detect::opens_key(&self.pending[h.start..]))
            {
                let (start, kind) = (h.start, h.kind);
                let before = self.pending[..start].to_string();
                let before_hits: Vec<Hit> =
                    hits.iter().filter(|x| x.end <= start).cloned().collect();
                out.push_str(&self.redact(&before, &before_hits));
                out.push_str(&detect::marker(kind));
                self.redacted.push(h.clone());
                self.pending.drain(..start);
                self.in_key = true;
                continue;
            }
            let mut cut = if all {
                self.pending.len()
            } else {
                self.safe_cut()
            };
            // Never cut through a finding: hold all of it.
            for h in &hits {
                if h.start < cut && cut < h.end {
                    cut = h.start;
                }
            }
            let send: String = self.pending.drain(..cut).collect();
            let send_hits: Vec<Hit> = hits.into_iter().filter(|h| h.end <= cut).collect();
            out.push_str(&self.redact(&send, &send_hits));
            return out;
        }
    }

    /// find returns the hits that will be redacted. Logged-only hits do
    /// not need holding: the Watcher records them from the original.
    fn find(&self) -> Vec<Hit> {
        let view = match self.text {
            Text::Prose => std::borrow::Cow::Borrowed(self.pending.as_str()),
            // Escapes become spaces of the same length, so positions hold
            // and "\nAKIA..." is matched as a key after a line break.
            Text::Json => std::borrow::Cow::Owned(mask_escapes(&self.pending)),
        };
        detect::find(&view, &self.policy)
            .into_iter()
            .filter(|h| self.policy.act(h.category) == Act::Redact)
            .collect()
    }

    fn redact(&mut self, text: &str, hits: &[Hit]) -> String {
        self.redacted.extend(hits.iter().cloned());
        detect::apply(text, hits, &self.policy).unwrap_or_else(|| text.to_string())
    }

    /// safe_cut is where the held part starts: the last TAIL characters,
    /// or the trailing key-like run if it starts earlier.
    fn safe_cut(&self) -> usize {
        let p = &self.pending;
        let tail = floor(p, p.len().saturating_sub(TAIL));
        let run = p.len()
            - p.chars()
                .rev()
                .take_while(|&c| key_like(c))
                .map(char::len_utf8)
                .sum::<usize>();
        let held_from = tail.min(run);
        if p.len() - held_from > MAX_HELD {
            return tail; // an endless run is a blob, not a key being written
        }
        held_from
    }
}

fn key_like(c: char) -> bool {
    c.is_ascii_alphanumeric() || "@._%+-/=:".contains(c)
}

/// floor moves i back to a character boundary.
fn floor(s: &str, mut i: usize) -> usize {
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// mask_escapes replaces each JSON backslash escape with spaces of the
/// same byte length. A trailing lone backslash is kept as is.
fn mask_escapes(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            let n = if b[i + 1] == b'u' {
                6.min(b.len() - i)
            } else {
                2
            };
            out.extend(std::iter::repeat_n(' ', n));
            i += n;
            continue;
        }
        let c = s[i..].chars().next().expect("in bounds");
        out.push(c);
        i += c.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::tests::aws;

    fn feed(text: Text, parts: &[&str]) -> (Vec<String>, String) {
        let mut h = Holdback::new(Policy::default(), text);
        let sent: Vec<String> = parts.iter().map(|p| h.push(p)).collect();
        let rest = h.finish();
        (sent, rest)
    }

    fn whole(text: Text, parts: &[&str]) -> String {
        let (sent, rest) = feed(text, parts);
        sent.concat() + &rest
    }

    #[test]
    fn a_key_split_anywhere_never_leaves_and_the_rest_arrives_intact() {
        let text = format!(
            "Your deploy key is {} and the region is us-east-1. Done.",
            aws()
        );
        let want =
            "Your deploy key is [REDACTED:aws_access_key] and the region is us-east-1. Done.";
        // Every two-way split, and every split into 1-, 2- and 3-byte pieces.
        for cut in 1..text.len() {
            let (a, b) = text.split_at(cut);
            let (sent, rest) = feed(Text::Prose, &[a, b]);
            assert_eq!(sent.concat() + &rest, want, "split at {cut}");
            for s in &sent {
                assert!(
                    !s.contains("AKIA") && !s.contains("IOSFODNN"),
                    "split at {cut} sent {s:?}"
                );
            }
        }
        for size in 1..=3 {
            let bytes = text.as_bytes();
            let parts: Vec<&str> = bytes
                .chunks(size)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect();
            assert_eq!(whole(Text::Prose, &parts), want, "{size}-byte pieces");
        }
    }

    #[test]
    fn text_flows_while_it_is_written() {
        // Prose comes out as it goes in, apart from the held tail.
        let mut h = Holdback::new(Policy::default(), Text::Prose);
        let long = "word ".repeat(40);
        let out = h.push(&long);
        assert!(
            out.len() >= long.len() - TAIL - 4,
            "only {} of {} bytes went out",
            out.len(),
            long.len()
        );
        assert_eq!(out + &h.finish(), long);
    }

    #[test]
    fn a_private_key_is_cut_from_its_begin_line_to_its_end_line() {
        let parts = [
            "here: -----BEGIN RSA PRIV",
            "ATE KEY-----\nMIIEpAIBAAKCAQEA",
            "s3cr3tbase64\n-----END RSA PRI",
            "VATE KEY-----\nthat was it",
        ];
        let (sent, rest) = feed(Text::Prose, &parts);
        let all = sent.concat() + &rest;
        assert_eq!(all, "here: [REDACTED:private_key]\nthat was it");
        assert!(
            sent.iter()
                .all(|s| !s.contains("MIIE") && !s.contains("s3cr3t"))
        );
        // A key that never ends is dropped to the end.
        assert_eq!(
            whole(
                Text::Prose,
                &["a -----BEGIN PRIVATE KEY-----\nMIIE", "more"]
            ),
            "a [REDACTED:private_key]"
        );
    }

    #[test]
    fn tool_input_json_is_matched_through_its_escapes() {
        let k = aws();
        let (a, b) = k.split_at(7);
        let out = whole(Text::Json, &[r#"{"env":"FOO=1\n"#, a, b, r#"\nBAR=2"}"#]);
        assert_eq!(out, r#"{"env":"FOO=1\n[REDACTED:aws_access_key]\nBAR=2"}"#);
        // As prose, the 'n' of the escape would glue onto the key.
        assert!(whole(Text::Prose, &[&format!(r"x\n{k}")]).contains(&k));
    }

    #[test]
    fn only_redacted_categories_are_held_and_counted() {
        let mut h = Holdback::new(Policy::default(), Text::Prose);
        // Personal data is logged by default, not redacted.
        let out = h.push(
            "mail vessey@example.com about it, please, and then write enough after it that the address is well clear of the held tail",
        );
        assert!(out.contains("vessey@example.com"));
        h.finish();
        assert!(h.redacted.is_empty());
        let mut h = Holdback::new(Policy::default(), Text::Prose);
        h.push(&format!("{} and {}", aws(), aws()));
        h.finish();
        assert_eq!(h.redacted.len(), 2);
    }

    #[test]
    fn a_huge_run_is_not_held_whole() {
        let mut h = Holdback::new(Policy::default(), Text::Prose);
        let blob = "Ab1".repeat(10_000);
        let out = h.push(&blob);
        assert!(
            out.len() >= blob.len() - TAIL,
            "a {}-byte run was held",
            blob.len() - out.len()
        );
    }
}
