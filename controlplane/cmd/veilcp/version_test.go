package main

import "testing"

func TestVersionLine(t *testing.T) {
	defer func(v, c, d string) { version, commit, date = v, c, d }(version, commit, date)
	version, commit, date = "dev", "", ""
	if got := versionLine(); got != "veilcp dev" {
		t.Errorf("no build info: %q", got)
	}
	version, commit, date = "0.1.0", "abc1234", "2026-12-25"
	if got := versionLine(); got != "veilcp 0.1.0 (abc1234, 2026-12-25)" {
		t.Errorf("full build info: %q", got)
	}
	version, commit, date = "0.1.0", "abc1234", ""
	if got := versionLine(); got != "veilcp 0.1.0 (abc1234)" {
		t.Errorf("commit only: %q", got)
	}
}
