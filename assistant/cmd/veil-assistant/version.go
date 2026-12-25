package main

import "strings"

// Set at build time: -ldflags "-X main.version=0.1.0 -X main.commit=abc1234 -X main.date=2026-12-25".
var (
	version = "dev"
	commit  = ""
	date    = ""
)

func versionLine() string {
	var extra []string
	for _, s := range []string{commit, date} {
		if s != "" {
			extra = append(extra, s)
		}
	}
	line := "veil-assistant " + version
	if len(extra) > 0 {
		line += " (" + strings.Join(extra, ", ") + ")"
	}
	return line
}
