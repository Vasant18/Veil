package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersionLine(t *testing.T) {
	defer func(v, c, d string) { version, commit, date = v, c, d }(version, commit, date)
	version, commit, date = "dev", "", ""
	if got := versionLine(); got != "veil-assistant dev" {
		t.Errorf("no build info: %q", got)
	}
	version, commit, date = "0.1.0", "abc1234", "2026-12-25"
	if got := versionLine(); got != "veil-assistant 0.1.0 (abc1234, 2026-12-25)" {
		t.Errorf("full build info: %q", got)
	}
	version, commit, date = "0.1.0", "abc1234", ""
	if got := versionLine(); got != "veil-assistant 0.1.0 (abc1234)" {
		t.Errorf("commit only: %q", got)
	}
}

func TestVersionCommand(t *testing.T) {
	for _, arg := range []string{"version", "-version", "--version"} {
		var out, errOut bytes.Buffer
		if err := run([]string{arg}, &out, &errOut, nil); err != nil || !strings.HasPrefix(out.String(), "veil-assistant ") {
			t.Errorf("%s: %q, %v", arg, out.String(), err)
		}
	}
}
