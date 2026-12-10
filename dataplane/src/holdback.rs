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
/// A trailing key-like run longer than this is not held past it, and a
/// secret that grows past it is cut off.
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
    /// A secret grew past MAX_HELD: its marker went out, and the rest of
    /// its run is dropped as it arrives.
    swallow: bool,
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
            swallow: false,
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
            if self.swallow {
                let run: usize = self
                    .pending
                    .chars()
                    .take_while(|&c| self.key_like(c))
                    .map(char::len_utf8)
                    .sum();
                self.pending.drain(..run);
                if self.pending.is_empty() {
                    if all {
                        self.swallow = false;
                    }
                    return out;
                }
                self.swallow = false;
            }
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
            let view = self.view();
            let hits = self.find(&view);
            // An open key: what comes before it goes, then the marker, then
            // nothing until its END line.
            if let Some(h) = hits
                .iter()
                .find(|h| h.kind == PRIVATE_KEY && detect::opens_key(&self.pending[h.start..]))
            {
                let h = h.clone();
                self.emit(&mut out, h.start, &hits);
                out.push_str(&detect::marker(h.kind));
                self.redacted.push(h);
                self.in_key = true;
                continue;
            }
            let mut cut = if all {
                self.pending.len()
            } else {
                view.unit_start(self.safe_cut())
            };
            // Never cut through a finding: hold all of it.
            for h in &hits {
                if h.start < cut && cut < h.end {
                    cut = h.start;
                }
            }
            // A secret still growing past MAX_HELD: send its marker now and
            // drop the rest of it, rather than hold it without end.
            if !all
                && self.pending.len() - cut > MAX_HELD
                && let Some(h) = hits.iter().find(|h| h.start == cut).cloned()
            {
                self.emit(&mut out, cut, &hits);
                out.push_str(&detect::marker(h.kind));
                self.redacted.push(h);
                self.swallow = true;
                continue;
            }
            self.emit(&mut out, cut, &hits);
            return out;
        }
    }

    /// emit sends pending[..cut], redacted, and drops it from pending.
    fn emit(&mut self, out: &mut String, cut: usize, hits: &[Hit]) {
        let send: String = self.pending.drain(..cut).collect();
        let inside: Vec<Hit> = hits.iter().filter(|h| h.end <= cut).cloned().collect();
        self.redacted.extend(inside.iter().cloned());
        out.push_str(&detect::apply(&send, &inside, &self.policy).unwrap_or(send));
    }

    /// view is the text to match on. Tool-call JSON is matched decoded, so
    /// an escape cannot hide a key: "\u0041KIA..." is a key, and so is a key
    /// right after "\n".
    fn view(&self) -> View {
        match self.text {
            Text::Prose => View {
                text: self.pending.clone(),
                raw: (0..=self.pending.len()).collect(),
            },
            Text::Json => decode_escapes(&self.pending),
        }
    }

    /// find returns the hits that will be redacted, in raw offsets. Logged
    /// hits do not need holding: the Watcher records them from the original.
    fn find(&self, view: &View) -> Vec<Hit> {
        detect::find(&view.text, &self.policy)
            .into_iter()
            .filter(|h| self.policy.act(h.category) == Act::Redact)
            .map(|h| Hit {
                start: view.raw[h.start],
                end: view.raw[h.end],
                ..h
            })
            .collect()
    }

    fn key_like(&self, c: char) -> bool {
        c.is_ascii_alphanumeric()
            || "@._%+-/=:".contains(c)
            || (self.text == Text::Json && c == '\\')
    }

    /// safe_cut is where the held part starts: the last TAIL characters,
    /// or the trailing key-like run if it starts earlier.
    fn safe_cut(&self) -> usize {
        let p = &self.pending;
        let tail = floor(p, p.len().saturating_sub(TAIL));
        let run = p.len()
            - p.chars()
                .rev()
                .take_while(|&c| self.key_like(c))
                .map(char::len_utf8)
                .sum::<usize>();
        let held_from = tail.min(run);
        if p.len() - held_from > MAX_HELD {
            return tail; // an endless run that is no secret is a blob: send it
        }
        held_from
    }
}

/// View is text to match on, with the raw offset of each of its bytes and
/// one past the end, so a hit in the view maps back onto the raw text.
struct View {
    text: String,
    raw: Vec<usize>,
}

impl View {
    /// unit_start moves a raw offset back to the start of the escape or
    /// character it falls in, so a cut never splits "\u0041" in two.
    fn unit_start(&self, cut: usize) -> usize {
        match self.raw.binary_search(&cut) {
            Ok(_) => cut,
            Err(i) => self.raw[i.saturating_sub(1)],
        }
    }
}

/// decode_escapes decodes JSON string escapes. An escape cut off at the end
/// of the text, or one that is not valid, is kept as it is.
fn decode_escapes(s: &str) -> View {
    let b = s.as_bytes();
    let mut text = String::with_capacity(s.len());
    let mut raw = Vec::with_capacity(s.len() + 1);
    let hex = |i: usize| -> Option<u32> {
        std::str::from_utf8(b.get(i..i + 4)?)
            .ok()
            .and_then(|h| u32::from_str_radix(h, 16).ok())
    };
    let mut i = 0;
    while i < b.len() {
        let (c, n) = if b[i] == b'\\' {
            match b.get(i + 1) {
                Some(b'n') => ('\n', 2),
                Some(b't') => ('\t', 2),
                Some(b'r') => ('\r', 2),
                Some(b'b') => ('\u{8}', 2),
                Some(b'f') => ('\u{c}', 2),
                Some(b'"') => ('"', 2),
                Some(b'\\') => ('\\', 2),
                Some(b'/') => ('/', 2),
                Some(b'u') => match hex(i + 2) {
                    Some(hi @ 0xD800..=0xDBFF)
                        if b.get(i + 6) == Some(&b'\\') && b.get(i + 7) == Some(&b'u') =>
                    {
                        match hex(i + 8) {
                            Some(lo @ 0xDC00..=0xDFFF) => (
                                char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))
                                    .unwrap_or('\u{fffd}'),
                                12,
                            ),
                            _ => ('\u{fffd}', 6),
                        }
                    }
                    Some(code) => (char::from_u32(code).unwrap_or('\u{fffd}'), 6),
                    None => ('\\', 1),
                },
                _ => ('\\', 1),
            }
        } else {
            let c = s[i..].chars().next().expect("in bounds");
            (c, c.len_utf8())
        };
        let at = text.len();
        text.push(c);
        // Every byte of a decoded escape points at the escape's start; a
        // plain character's bytes point at themselves.
        for k in 0..text.len() - at {
            raw.push(if b[i] == b'\\' { i } else { i + k });
        }
        i += n;
    }
    raw.push(b.len());
    View { text, raw }
}

fn floor(s: &str, mut i: usize) -> usize {
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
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
    fn tool_input_json_is_matched_decoded() {
        let k = aws();
        let (a, b) = k.split_at(7);
        // A key right after an escaped line break.
        let out = whole(Text::Json, &[r#"{"env":"FOO=1\n"#, a, b, r#"\nBAR=2"}"#]);
        assert_eq!(out, r#"{"env":"FOO=1\n[REDACTED:aws_access_key]\nBAR=2"}"#);
        // A key written with escapes, cut at every byte: never sent, and the
        // JSON around it intact.
        let raw = format!(r#"{{"k":"AKIA{}\/x"}}"#, &k[4..]);
        for cut in 1..raw.len() {
            let (x, y) = raw.split_at(cut);
            let (sent, rest) = feed(Text::Json, &[x, y]);
            let all = sent.concat() + &rest;
            assert_eq!(
                all, r#"{"k":"[REDACTED:aws_access_key]\/x"}"#,
                "cut at {cut}"
            );
        }
        // As prose, the 'n' of the escape would glue onto the key.
        assert!(whole(Text::Prose, &[&format!(r"x\n{k}")]).contains(&k));
    }

    #[test]
    fn a_secret_that_never_ends_is_cut_off_not_held_forever() {
        let mut h = Holdback::new(Policy::default(), Text::Prose);
        let mut out = h.push("token ghp_");
        for _ in 0..2_000 {
            out += &h.push("abcdefghij");
            assert!(
                h.pending.len() <= MAX_HELD + TAIL + 16,
                "held {} bytes",
                h.pending.len()
            );
        }
        out += &h.push(" and the text after it.");
        out += &h.finish();
        assert_eq!(out, "token [REDACTED:github_token] and the text after it.");
    }

    #[test]
    fn escapes_decode_with_offsets_back_to_the_raw_text() {
        let v = decode_escapes(r#"a\n\u00e9😀\x"#);
        assert_eq!(v.text, "a\né😀\\x");
        assert_eq!(v.raw.len(), v.text.len() + 1);
        assert_eq!(
            v.unit_start(5),
            3,
            "inside \\u00e9 moves back to its backslash"
        );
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
