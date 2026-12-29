package visible

import (
	"bytes"
	"strings"
	"testing"
)

// hostile holds one of every kind of character that draws nothing, moves the
// cursor or hides text.
var hostile = []rune{
	0, 0x1b, '\r', 0x7f, 0x85, 0xa0, 0xad, 0x2028, 0x2029, 0x2060, 0xfeff,
	0x200b, 0x200c, 0x200d, 0x200e, 0x200f,
	0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
	0x2066, 0x2067, 0x2068, 0x2069,
	0x2800, 0x1d159, 0x3164, 0xfe0f, 0xe0041, 0xe0100, 0xe000, 0x378,
}

func TestEscapeLeavesNothingUnseen(t *testing.T) {
	for _, r := range hostile {
		out := Escape("a"+string(r)+"b", "")
		if out == "a"+string(r)+"b" || !strings.HasPrefix(out, `a\u`) {
			t.Errorf("U+%04X not written out: %q", r, out)
		}
		for _, o := range out {
			if Unseen(o) {
				t.Errorf("U+%04X: output still holds U+%04X", r, o)
			}
		}
	}
}

func TestLogWriterWritesOneSafeLine(t *testing.T) {
	var buf bytes.Buffer
	w := LogWriter(&buf)
	for _, r := range hostile {
		buf.Reset()
		in := "veilcp: agent a" + string(r) + "b\nforged line\n"
		if n, err := w.Write([]byte(in)); n != len(in) || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
		out := buf.String()
		if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
			t.Errorf("U+%04X: not one line: %q", r, out)
		}
		for _, o := range strings.TrimSuffix(out, "\n") {
			if Unseen(o) {
				t.Errorf("U+%04X: output holds U+%04X", r, o)
			}
		}
	}
}
