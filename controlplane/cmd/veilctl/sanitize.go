package main

import (
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// unsafe reports a rune that must not reach a terminal: controls (the C0 and
// C1 ranges, escape sequences among them), invisible format characters (the
// bidirectional overrides and isolates), and line and paragraph separators.
func unsafe(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// clean makes one line of what the control plane sent safe to print: nothing
// in it can move the cursor, restyle the terminal, reorder text or start a
// line of its own.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unsafe(r) {
			return '?'
		}
		return r
	}, s)
}

// text is clean for a body that has lines of its own, such as a policy.
func text(s string) string {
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

// cleanWriter is every command's output. A field that is printed without
// clean still cannot carry an escape sequence to the terminal.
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
	if _, err := io.WriteString(c.w, text(string(buf))); err != nil {
		return 0, err
	}
	return len(p), nil
}
