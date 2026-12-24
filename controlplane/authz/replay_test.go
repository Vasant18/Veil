package authz

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Vasant18/veil/controlplane/agents"
)

func TestReplayComparesEachLoggedDecisionWithTheNewPolicy(t *testing.T) {
	p := mustParse(t, `
[[role]]
name = "r"
allow = ["files:read_*"]
`)
	alice := &agents.Agent{Name: "alice-agent", Owner: "alice", Roles: []string{"r"}}
	agentOf := func(n string) (*agents.Agent, bool) { return alice, n == "alice-agent" }
	calls := []Call{
		{Seq: 1, Agent: "alice-agent", Server: "files", Tool: "read_file", Effect: Allow, Step: StepAllowed},
		{Seq: 2, Agent: "alice-agent", Server: "files", Tool: "write_file", Effect: Allow, Step: StepAllowed},
		{Seq: 3, Agent: "alice-agent", Server: "files", Tool: "write_file", Effect: Deny, Step: StepScope},
		{Seq: 4, Agent: "gone-agent", Server: "files", Tool: "read_file", Effect: Allow, Step: StepAllowed},
		{Seq: 5, Agent: "", Server: "files", Tool: "read_file", Effect: Allow, Step: StepAnonymous},
		{Seq: 6, Agent: "", Server: "files", Tool: "read_file", Effect: Deny, Step: StepBadToken},
		{Seq: 7, Agent: "", Server: "files", Tool: "read_file", Effect: Deny, Step: StepNoPolicy},
	}
	rep := Replay(p, calls, agentOf)
	if rep.Checked != 4 || rep.Unchanged != 2 {
		t.Fatalf("%+v", rep)
	}
	if rep.Transitions["allow → deny"] != 2 || len(rep.Changed) != 2 || rep.Changed[0].Seq != 2 || rep.Changed[1].Seq != 5 {
		t.Errorf("%+v", rep)
	}
	if len(rep.Unchecked) != 2 || !strings.Contains(rep.Unchecked[0], "no longer registered (gone-agent)") || !strings.Contains(rep.Unchecked[1], "no policy changes") {
		t.Errorf("%v", rep.Unchecked)
	}
}

func TestReplayListsAtMostAHundredChangesButCountsAll(t *testing.T) {
	p := mustParse(t, ``)
	alice := &agents.Agent{Name: "a", Owner: "o"}
	var calls []Call
	for i := 0; i < 250; i++ {
		calls = append(calls, Call{Seq: int64(i + 1), Agent: "a", Server: "s", Tool: fmt.Sprint("t", i), Effect: Allow, Step: StepAllowed})
	}
	rep := Replay(p, calls, func(string) (*agents.Agent, bool) { return alice, true })
	if rep.Transitions["allow → deny"] != 250 || len(rep.Changed) != maxChanges {
		t.Errorf("%d %d", rep.Transitions["allow → deny"], len(rep.Changed))
	}
}

func TestReplayUsesTheCallsOwnTokenScopesAndTime(t *testing.T) {
	p := mustParse(t, `
[[role]]
name = "r"
allow = ["s:*"]
[[rule]]
name = "night"
when = 'now.hour >= 22'
effect = "deny"
`)
	a := &agents.Agent{Name: "a", Owner: "o", Roles: []string{"r"}}
	day := Call{Seq: 1, Agent: "a", Server: "s", Tool: "t", TimeMs: now.UnixMilli(), Effect: Allow, Step: StepAllowed, Iat: now.Unix(), Exp: now.Unix() + 60}
	night := day
	night.Seq, night.TimeMs = 2, now.Add(11*60*60*1e3*1e6).UnixMilli() // 23:00
	narrow := day
	narrow.Seq, narrow.Scopes = 3, []string{"other:*"}
	rep := Replay(p, []Call{day, night, narrow}, func(string) (*agents.Agent, bool) { return a, true })
	if rep.Unchanged != 1 || len(rep.Changed) != 2 || rep.Changed[0].Seq != 2 || rep.Changed[1].Seq != 3 {
		t.Errorf("%+v", rep)
	}
}
