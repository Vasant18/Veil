package assistant

import (
	"strings"
	"testing"

	"github.com/Vasant18/veil/controlplane/visible"
)

func TestCleanAndTextReplaceEveryUnseenCharacter(t *testing.T) {
	for _, r := range []rune{
		0, 0x1b, '\r', 0x7f, 0x85, 0xa0, 0xad, 0x2028, 0x2029, 0x2060, 0xfeff,
		0x200b, 0x200c, 0x200d, 0x200e, 0x200f,
		0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
		0x2066, 0x2067, 0x2068, 0x2069,
		0x2800, 0x1d159, 0x3164, 0xfe0f, 0xe0041, 0xe0100, 0xe000, 0x378,
	} {
		in := "a" + string(r) + "b"
		if got := Clean(in); got != "a?b" {
			t.Errorf("Clean: U+%04X left as %q", r, got)
		}
		if got := Text(in); got != "a?b" {
			t.Errorf("Text: U+%04X left as %q", r, got)
		}
		for _, o := range Text("x" + string(r)) {
			if visible.Unseen(o) {
				t.Errorf("Text: U+%04X: output holds U+%04X", r, o)
			}
		}
	}
	if got := Text("a\n\tb\u00e9\u65e5"); got != "a\n\tb\u00e9\u65e5" {
		t.Errorf("Text changed what is visible: %q", got)
	}
	var b strings.Builder
	w := CleanWriter(&b)
	w.Write([]byte("x\xe2\xa0"))
	w.Write([]byte("\x80y\r"))
	if b.String() != "x?y?" {
		t.Errorf("CleanWriter: %q", b.String())
	}
}
