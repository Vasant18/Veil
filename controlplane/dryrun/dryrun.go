// Package dryrun replays recorded traffic against a policy before it goes
// out: which calls it would refuse, redact or block that went through, and
// the other way round.
//
// The audit log holds no bodies, by design, so a dry run works from what the
// log records: models, the kinds of finding in each request, and for MCP
// tool calls the server, the tool and, when data planes record them, the
// arguments, redacted. What it cannot replay it says so.
package dryrun

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Vasant18/veil/controlplane/policy"
)

// Change is one call the policy would treat differently.
type Change struct {
	ID    string `json:"id"`
	TsMs  int64  `json:"ts_ms"`
	Plane string `json:"plane,omitempty"`
	What  string `json:"what"`
}

type Report struct {
	Records int `json:"records"`
	HTTP    struct {
		Requests         int `json:"requests"`
		NewlyRefused     int `json:"newly_refused"`
		NewlyRedacted    int `json:"newly_redacted"`
		NoLongerRedacted int `json:"no_longer_redacted"`
	} `json:"http"`
	MCP struct {
		ToolCalls       int            `json:"tool_calls"`
		NewlyBlocked    int            `json:"newly_blocked"`
		NoLongerBlocked int            `json:"no_longer_blocked"`
		CannotTell      int            `json:"cannot_tell"`
		ByRule          map[string]int `json:"by_rule,omitempty"`
	} `json:"mcp"`
	// What a dry run cannot replay.
	Unchecked []string `json:"unchecked"`
	Examples  []Change `json:"examples,omitempty"`
}

const maxExamples = 25

type finding struct {
	Kind     string `json:"kind"`
	Category string `json:"category"`
	Act      string `json:"act"`
}

type record struct {
	Kind      string          `json:"kind"`
	ID        string          `json:"id"`
	TsMs      int64           `json:"ts_ms"`
	Action    string          `json:"action"`
	Method    string          `json:"method"`
	Model     string          `json:"model"`
	Findings  []finding       `json:"findings"`
	Server    string          `json:"server"`
	Direction string          `json:"direction"`
	Tool      *string         `json:"tool"`
	Rule      string          `json:"rule"`
	Args      json.RawMessage `json:"args"`
}

// Run replays lines, oldest first, against p.
func Run(p *policy.Policy, lines []json.RawMessage) Report {
	var r Report
	r.MCP.ByRule = map[string]int{}
	note := func(rec record, what string) {
		if len(r.Examples) < maxExamples {
			r.Examples = append(r.Examples, Change{ID: rec.ID, TsMs: rec.TsMs, What: what})
		}
	}
	for _, line := range lines {
		var rec record
		if json.Unmarshal(line, &rec) != nil {
			continue
		}
		r.Records++
		if rec.Kind == "mcp" {
			mcpCall(p, rec, &r, note)
		} else {
			httpCall(p, rec, &r, note)
		}
	}
	if len(r.MCP.ByRule) == 0 {
		r.MCP.ByRule = nil
	}
	r.Unchecked = []string{
		"limits: requests and tokens are not replayed",
		"tool pins: what a changed tool would do is not replayed",
		"findings are as recorded: a new classifier threshold or new detectors are not replayed",
		"what this policy leaves out is taken as it was",
	}
	return r
}

func httpCall(p *policy.Policy, rec record, r *Report, note func(record, string)) {
	r.HTTP.Requests++
	refused := rec.Action == "refused" || rec.Action == "would_refuse"
	if allowed, set := p.ModelAllowed(rec.Model); set && !refused {
		body := rec.Method == "POST" || rec.Method == "PUT" || rec.Method == "PATCH"
		switch {
		case rec.Model != "" && !allowed:
			r.HTTP.NewlyRefused++
			note(rec, fmt.Sprintf("model %s would be refused", rec.Model))
			return
		case rec.Model == "" && body:
			r.HTTP.NewlyRefused++
			note(rec, "a request naming no model would be refused")
			return
		}
	}
	before, after := false, false
	var newly, dropped []string
	for _, f := range rec.Findings {
		act := p.Act(f.Category)
		if act == "" {
			act = f.Act
		}
		if f.Act == "redact" {
			before = true
		}
		if act == "redact" {
			after = true
		}
		if act == "redact" && f.Act != "redact" {
			newly = append(newly, f.Kind)
		}
		if f.Act == "redact" && act != "redact" {
			dropped = append(dropped, f.Kind)
		}
	}
	switch {
	case !before && after:
		r.HTTP.NewlyRedacted++
		note(rec, "would be redacted: "+strings.Join(uniq(newly), ", "))
	case before && !after:
		r.HTTP.NoLongerRedacted++
		note(rec, "would no longer be redacted: "+strings.Join(uniq(dropped), ", "))
	}
}

func mcpCall(p *policy.Policy, rec record, r *Report, note func(record, string)) {
	if rec.Direction != "to_server" || rec.Tool == nil {
		return
	}
	r.MCP.ToolCalls++
	d, set := p.Decide(rec.Server, *rec.Tool, rec.Args)
	if !set {
		return
	}
	// A rule that failed only for want of the arguments says nothing: with
	// them, it might have passed.
	if len(d.Failed) > 0 && len(rec.Args) == 0 {
		r.MCP.CannotTell++
		return
	}
	// Blocked by a rule, not held back for a changed tool: pins are not
	// replayed.
	before := (rec.Action == "blocked" || rec.Action == "would_block") && rec.Rule != ""
	after := d.DeniedBy != ""
	switch {
	case !before && after:
		r.MCP.NewlyBlocked++
		r.MCP.ByRule[d.DeniedBy]++
		note(rec, fmt.Sprintf("%s on %s would be blocked by %q", *rec.Tool, rec.Server, d.DeniedBy))
	case before && !after:
		r.MCP.NoLongerBlocked++
		note(rec, fmt.Sprintf("%s on %s would no longer be blocked (was %q)", *rec.Tool, rec.Server, rec.Rule))
	}
}

func uniq(s []string) []string {
	sort.Strings(s)
	out := s[:0]
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}
