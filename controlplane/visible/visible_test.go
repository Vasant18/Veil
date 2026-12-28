package visible

import "testing"

func TestBlankCharactersAreUnseen(t *testing.T) {
	// An oracle independent of Unseen: none of these leaves a mark on screen.
	for _, r := range []rune{'\r', 0x1b, 0x200b, 0x202e, 0x2800, 0x3164, 0xfe0f, 0x1d159, 0xe0041} {
		if !Unseen(r) {
			t.Errorf("U+%04X counted as visible", r)
		}
	}
	for _, r := range []rune{'a', ' ', 0x2801, 0x1d15a, 0x4e16} {
		if Unseen(r) {
			t.Errorf("U+%04X counted as unseen", r)
		}
	}
}
