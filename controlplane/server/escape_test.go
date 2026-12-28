package server

import "testing"

func TestApprovalTextEscapesEveryUnseenCharacter(t *testing.T) {
	for _, c := range [][2]string{
		{"a\u2800b", `a\u2800b`},
		{"a\u3164b\ufe0f", `a\u3164b\ufe0f`},
		{"a\U000e0041b", `a\udb40\udc41b`},
		{"a\u00adb\u007f", `a\u00adb\u007f`},
		{"{\n\t\"q\": \"plain \u4e16\"\n}", "{\n\t\"q\": \"plain \u4e16\"\n}"},
	} {
		if got := escapeText(c[0]); got != c[1] {
			t.Errorf("escapeText(%+q) = %q, want %q", c[0], got, c[1])
		}
	}
}
