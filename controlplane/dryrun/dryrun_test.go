package dryrun

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vasant18/veil/controlplane/policy"
)

func lines(s ...string) []json.RawMessage {
	out := make([]json.RawMessage, len(s))
	for i, l := range s {
		out[i] = json.RawMessage(l)
	}
	return out
}

// Recorded the way the data plane writes them.
var traffic = lines(
	`{"id":"1","action":"forwarded","method":"POST","model":"claude-opus-5","findings":[{"kind":"email","category":"pii","part":"user","count":1,"act":"log"}]}`,
	`{"id":"2","action":"redacted","method":"POST","model":"claude-haiku-4-5","findings":[{"kind":"aws_access_key","category":"secret","part":"tool_result","count":1,"act":"redact"}]}`,
	`{"id":"3","action":"forwarded","method":"POST","model":"claude-haiku-4-5"}`,
	`{"id":"4","action":"refused","method":"POST","model":"gpt-5"}`,
	`{"kind":"mcp","id":"5","action":"forwarded","server":"github","direction":"to_server","method":"tools/call","tool":"delete_repo"}`,
	`{"kind":"mcp","id":"6","action":"forwarded","server":"fs","direction":"to_server","method":"tools/call","tool":"write_file","args":{"path":"/etc/hosts"}}`,
	`{"kind":"mcp","id":"7","action":"forwarded","server":"fs","direction":"to_server","method":"tools/call","tool":"write_file"}`,
	`{"kind":"mcp","id":"8","action":"blocked","rule":"old rule","server":"fs","direction":"to_server","method":"tools/call","tool":"read_file"}`,
	`{"kind":"mcp","id":"9","action":"forwarded","server":"fs","direction":"to_agent","method":"tools/call","tool":"read_file"}`,
	`not a record`,
)

func parse(t *testing.T, text string) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAPolicyIsReplayedOnRecordedTraffic(t *testing.T) {
	p := parse(t, `
allow_models = ["claude-haiku-*"]
[detect]
pii = "redact"
secrets = "log"
[[mcp.rules]]
name = "no deletes"
when = 'tool.startsWith("delete")'
action = "deny"
[[mcp.rules]]
name = "writes stay in src"
when = 'tool == "write_file" && !args.path.startsWith("src/")'
action = "deny"
`)
	r := Run(p, traffic)
	if r.Records != 9 || r.HTTP.Requests != 4 || r.MCP.ToolCalls != 4 {
		t.Fatalf("counted: %+v", r)
	}
	// 1: opus is no longer allowed (that comes before its email being redacted).
	// 2: its secret is now only logged. 4 was refused already.
	if r.HTTP.NewlyRefused != 1 || r.HTTP.NoLongerRedacted != 1 || r.HTTP.NewlyRedacted != 0 {
		t.Fatalf("http: %+v", r.HTTP)
	}
	// 5 is blocked by name; 6 by its recorded path; 7 has no arguments to
	// tell by; 8 was blocked by a rule this policy does not have.
	if r.MCP.NewlyBlocked != 2 || r.MCP.CannotTell != 1 || r.MCP.NoLongerBlocked != 1 {
		t.Fatalf("mcp: %+v", r.MCP)
	}
	if r.MCP.ByRule["no deletes"] != 1 || r.MCP.ByRule["writes stay in src"] != 1 {
		t.Fatalf("by rule: %v", r.MCP.ByRule)
	}
	var what []string
	for _, e := range r.Examples {
		what = append(what, e.ID+": "+e.What)
	}
	got := strings.Join(what, "\n")
	for _, want := range []string{
		"1: model claude-opus-5 would be refused",
		"2: would no longer be redacted: aws_access_key",
		`5: delete_repo on github would be blocked by "no deletes"`,
		`8: read_file on fs would no longer be blocked (was "old rule")`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestWhatAPolicyLeavesOutIsTakenAsItWas(t *testing.T) {
	r := Run(parse(t, `mode = "enforce"`), traffic)
	if r.HTTP.NewlyRefused+r.HTTP.NewlyRedacted+r.HTTP.NoLongerRedacted+r.MCP.NewlyBlocked+r.MCP.NoLongerBlocked+r.MCP.CannotTell != 0 {
		t.Fatalf("a policy that changes nothing changed things: %+v", r)
	}
	if len(r.Unchecked) == 0 {
		t.Fatal("a dry run must say what it cannot replay")
	}
}
