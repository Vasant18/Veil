package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/Vasant18/veil/controlplane/visible"
)

// width is how many columns veilctl fills.
const width = 80

// unsafe reports a rune that must not reach a terminal as it is: the control
// plane's rule for its pages.
func unsafe(r rune) bool {
	return visible.Unseen(r)
}

// clean makes one line of what the control plane sent safe to print: nothing
// in it can move the cursor, restyle the terminal, reorder text, hide, or
// start a line of its own.
func clean(s string) string {
	return visible.Escape(s, "")
}

// text is clean for a body that has lines of its own, such as a policy.
func text(s string) string {
	return visible.Escape(s, "\n\t")
}

// quoted is clean for a string shown between quotes, so its end can be told.
func quoted(s string) string {
	return `"` + clean(strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)) + `"`
}

// columns is the room a character takes. One outside ASCII is counted as two,
// the most it can take.
func columns(r rune) int {
	if r > 0x7e {
		return 2
	}
	return 1
}

// cleanWriter is every command's output. A field that is printed without
// clean still cannot carry an escape sequence to the terminal, and the
// terminal never wraps a line: veilctl does, and marks the rest of it.
type cleanWriter struct {
	w    io.Writer
	rest []byte
	col  int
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
	if _, err := io.WriteString(c.w, c.wrap(text(string(buf)))); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *cleanWriter) wrap(s string) string {
	var b strings.Builder
	advance := func(r rune) int {
		if r == '\t' {
			return c.col/8*8 + 8
		}
		return c.col + columns(r)
	}
	for _, r := range s {
		if r == '\n' {
			b.WriteRune(r)
			c.col = 0
			continue
		}
		next := advance(r)
		if next > width {
			b.WriteString("\n  > ")
			c.col = 4
			next = advance(r)
		}
		b.WriteRune(r)
		c.col = next
	}
	return b.String()
}

// whole prints a line that is there to be copied, so it is not wrapped. It is
// only for lines that hold nothing but veilctl's words and checked keys,
// hashes, ids and tokens.
func whole(out io.Writer, line string) {
	if c, ok := out.(*cleanWriter); ok {
		io.WriteString(c.w, clean(line)+"\n")
		c.col = 0
		return
	}
	fmt.Fprintln(out, line)
}

// made reports whether s is not empty and holds only letters, digits and the
// characters in also.
func made(s, also string) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(also, r))
	}) < 0
}

// isTerminal reports whether out is a screen someone reads, not a file or a
// pipe.
var isTerminal = func(out io.Writer) bool {
	f, ok := out.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// document prints what is a file of its own, a policy or the audit log. On a
// screen it is shown in marked rows like the agent's words. Saved or piped it
// keeps its lines as they are, so it can be used again, with every unseen
// character still written out.
func document(out io.Writer, s string) error {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	if c, ok := out.(*cleanWriter); ok && !isTerminal(c.w) {
		_, err := io.WriteString(c.w, text(s))
		return err
	}
	if s == "" {
		return nil
	}
	for _, line := range strings.Split(strings.TrimSuffix(s, "\n"), "\n") {
		markRows(out, clean(line))
	}
	return nil
}
