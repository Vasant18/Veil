// Package visible writes out the characters a person cannot see, so that what
// an approver reads is all there is. The control plane's pages and veilctl use
// the same rule.
package visible

import (
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf16"
)

// Unseen reports whether a person could miss a character: controls, format and
// direction characters, spaces other than the plain one, private-use and
// unassigned code points, variation selectors and fillers.
func Unseen(r rune) bool {
	// the last two are printable but draw nothing: braille blank, null notehead
	return !unicode.IsPrint(r) || r == 0x2800 || r == 0x1d159 ||
		unicode.In(r, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}

// WriteRune writes r, or if it is unseen its \uXXXX escape: two of them for a
// character outside the basic plane, as JSON has it.
func WriteRune(b *strings.Builder, r rune) {
	switch {
	case !Unseen(r):
		b.WriteRune(r)
	case r > 0xffff:
		hi, lo := utf16.EncodeRune(r)
		fmt.Fprintf(b, "\\u%04x\\u%04x", hi, lo)
	default:
		fmt.Fprintf(b, "\\u%04x", r)
	}
}

// Escape writes out every unseen character of s except those in keep.
func Escape(s, keep string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(keep, r) {
			b.WriteRune(r)
		} else {
			WriteRune(&b, r)
		}
	}
	return b.String()
}

// LogWriter makes w safe for log lines: each write is one line, so an unseen
// character, a line break inside it included, is written out and only the
// final newline stays.
func LogWriter(w io.Writer) io.Writer { return logWriter{w} }

type logWriter struct{ w io.Writer }

func (l logWriter) Write(p []byte) (int, error) {
	line := strings.TrimSuffix(string(p), "\n")
	if _, err := io.WriteString(l.w, Escape(line, "")+"\n"); err != nil {
		return 0, err
	}
	return len(p), nil
}
