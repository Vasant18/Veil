//! Text that came from outside, made safe to print: every character a person
//! cannot see, or that moves the cursor, is written as `\u{XXXX}`.

use std::sync::LazyLock;

use regex::Regex;

/// escape writes out what a terminal or a reader could miss: controls (escape
/// sequences, `\r`, NUL), format and direction characters, line and paragraph
/// separators, spaces other than the plain one, private-use and unassigned
/// code points, variation selectors, fillers, and the two printable characters
/// that draw nothing (braille blank, null notehead). A backslash is doubled, so
/// an escape in the output is always ours.
pub fn escape(s: &str) -> String {
    static UNSEEN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"[\p{C}\p{Zl}\p{Zp}\p{Zs}\p{Variation_Selector}\p{Default_Ignorable_Code_Point}\x{2800}\x{1D159}\\]",
        )
        .unwrap()
    });
    UNSEEN
        .replace_all(s, |c: &regex::Captures| {
            let ch = c[0].chars().next().unwrap();
            match ch {
                ' ' => " ".to_string(),
                '\\' => "\\\\".to_string(),
                _ => format!("\\u{{{:04x}}}", ch as u32),
            }
        })
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::escape;

    #[test]
    fn every_unseen_character_is_written_out() {
        for r in [
            '\0',
            '\u{1b}',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{ad}',
            '\u{2028}',
            '\u{2029}',
            '\u{2060}',
            '\u{feff}',
            '\u{200b}',
            '\u{200c}',
            '\u{200d}',
            '\u{200e}',
            '\u{200f}',
            '\u{202a}',
            '\u{202b}',
            '\u{202c}',
            '\u{202d}',
            '\u{202e}',
            '\u{2066}',
            '\u{2067}',
            '\u{2068}',
            '\u{2069}',
            '\u{2800}',
            '\u{1d159}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{e0041}',
            '\u{e0100}',
            '\u{e000}',
            '\u{378}',
            '\u{3000}',
        ] {
            let out = escape(&format!("a{r}b"));
            assert_eq!(
                out,
                format!("a\\u{{{:04x}}}b", r as u32),
                "U+{:04X}",
                r as u32
            );
        }
    }

    #[test]
    fn what_can_be_seen_stays() {
        assert_eq!(
            escape("read file é日本 😀 \u{2801}"),
            "read file é日本 😀 \u{2801}"
        );
        assert_eq!(escape(r"a\b"), r"a\\b");
        assert_eq!(escape("\x1b[31mred"), "\\u{001b}[31mred");
    }
}
