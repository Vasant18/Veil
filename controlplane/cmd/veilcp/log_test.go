package main

import (
	"bytes"
	"log"
	"strings"
	"testing"

	"github.com/Vasant18/veil/controlplane/visible"
)

func TestLogLinesHoldNothingUnseen(t *testing.T) {
	var buf bytes.Buffer
	logTo(&buf)
	defer logTo(&bytes.Buffer{})
	for _, r := range []rune{0x1b, '\r', 0x85, 0x200b, 0x202e, 0x2028, 0x2800, 0x1d159, 0xfeff, 0xe000} {
		buf.Reset()
		log.Printf("login refused for agent %q: %v", "a"+string(r)+"b", "x\nfake line")
		out := buf.String()
		if strings.Count(out, "\n") != 1 {
			t.Errorf("U+%04X: not one line: %q", r, out)
		}
		for _, o := range strings.TrimSuffix(out, "\n") {
			if visible.Unseen(o) {
				t.Errorf("U+%04X: log holds U+%04X", r, o)
			}
		}
	}
}
