package assistant

import (
	"io"
	"strings"
	"unicode/utf8"

	"github.com/Vasant18/veil/controlplane/visible"
)

func unsafe(r rune) bool { return visible.Unseen(r) }

// Clean makes one line of text from a model or a control plane safe for a
// terminal: no control character (C0, C1, escape sequences), no bidirectional
// override or other invisible format character, no line separator, and no
// character that is printable but draws nothing.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unsafe(r) {
			return '?'
		}
		return r
	}, s)
}

// Text is Clean for a body that has lines of its own: newlines and tabs stay.
func Text(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unsafe(r) {
			return '?'
		}
		return r
	}, s)
}

// CleanWriter makes w safe: whatever is written to it is passed through Text.
func CleanWriter(w io.Writer) io.Writer { return &cleanWriter{w: w} }

type cleanWriter struct {
	w    io.Writer
	rest []byte
}

func (c *cleanWriter) Write(p []byte) (int, error) {
	buf := append(c.rest, p...)
	c.rest = nil
	// A rune cut by the end of this write is held for the next.
	if n := len(buf); n > 0 {
		cut := n - 1
		for cut > 0 && n-cut < utf8.UTFMax && !utf8.RuneStart(buf[cut]) {
			cut--
		}
		if !utf8.FullRune(buf[cut:]) {
			c.rest = append([]byte(nil), buf[cut:]...)
			buf = buf[:cut]
		}
	}
	if _, err := io.WriteString(c.w, Text(string(buf))); err != nil {
		return 0, err
	}
	return len(p), nil
}
