package authz

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Vasant18/veil/controlplane/agents"
	"github.com/Vasant18/veil/controlplane/token"
)

// Call is a decision from the log, with what is needed to decide it again.
type Call struct {
	Seq    int64
	TimeMs int64
	Plane  string
	Agent  string
	Server string
	Tool   string
	// Args are the call's arguments as the log kept them: nil when it did
	// not keep them.
	Args    []byte
	Scopes  []string
	Iat     int64
	Exp     int64
	Risk    Risk
	Effect  string
	Step    string
	HasArgs bool
	// RequireApproval is what the data plane asked for on this call.
	RequireApproval bool
}

// Change is one decision that would come out differently.
type Change struct {
	Seq    int64  `json:"seq"`
	Agent  string `json:"agent,omitempty"`
	Server string `json:"server"`
	Tool   string `json:"tool"`
	Was    string `json:"was"`
	Now    string `json:"now"`
}

// Report is what a policy would have done with the decisions in the log.
type Report struct {
	Checked     int            `json:"checked"`
	Unchanged   int            `json:"unchanged"`
	Changed     []Change       `json:"changed"`
	Transitions map[string]int `json:"transitions"`
	// Unchecked says what could not be replayed, and why.
	Unchecked []string `json:"unchecked"`
}

const maxChanges = 100

// readsArgs reports whether any rule looks at a call's arguments.
func (p *Policy) readsArgs() bool {
	for _, r := range p.Rules {
		if strings.Contains(r.When, "call.args") {
			return true
		}
	}
	return false
}

// Replay decides each logged call again under p, with the agent as it is now
// and the call's own time, token scopes and risk. A call a rule's reading of
// the arguments would change, when the log did not keep the arguments, is
// counted as unchecked: its answer could differ either way.
func Replay(p *Policy, calls []Call, agentOf func(string) (*agents.Agent, bool)) Report {
	rep := Report{Changed: []Change{}, Transitions: map[string]int{}, Unchecked: []string{}}
	var noArgs, noAgent, notReplayable int
	gone := map[string]bool{}
	for _, c := range calls {
		var now Decision
		switch {
		case c.Step == StepNoPolicy || c.Step == StepBadToken || c.Step == StepBadRequest:
			notReplayable++
			continue
		case c.Agent == "":
			now = p.ForAnonymous()
		default:
			a, ok := agentOf(c.Agent)
			if !ok {
				noAgent++
				gone[c.Agent] = true
				continue
			}
			if p.readsArgs() && !c.HasArgs {
				noArgs++
				continue
			}
			in := Input{Agent: a, Plane: c.Plane, Server: c.Server, Tool: c.Tool, Args: c.Args, Risk: c.Risk, Now: time.UnixMilli(c.TimeMs)}
			if c.Exp != 0 {
				in.Claims = &token.Claims{Sub: c.Agent, Scopes: c.Scopes, Iat: c.Iat, Exp: c.Exp}
			}
			now = p.Decide(in)
		}
		if c.RequireApproval {
			now = now.RequiringApproval(c.Agent != "")
		}
		rep.Checked++
		if now.Effect == c.Effect {
			rep.Unchanged++
			continue
		}
		rep.Transitions[c.Effect+" → "+now.Effect]++
		if len(rep.Changed) < maxChanges {
			rep.Changed = append(rep.Changed, Change{
				Seq: c.Seq, Agent: c.Agent, Server: c.Server, Tool: c.Tool,
				Was: c.Effect + " (" + c.Step + ")", Now: now.Effect + " (" + now.Step + ")",
			})
		}
	}
	if noArgs > 0 {
		rep.Unchecked = append(rep.Unchecked, fmt.Sprintf("%d decisions could not be replayed: a rule reads arguments and the log did not keep them (start veilcp with -record-args)", noArgs))
	}
	if noAgent > 0 {
		names := make([]string, 0, len(gone))
		for n := range gone {
			names = append(names, n)
		}
		sort.Strings(names)
		if len(names) > 5 {
			names = append(names[:5], "…")
		}
		rep.Unchecked = append(rep.Unchecked, fmt.Sprintf("%d decisions were by agents that are no longer registered (%s)", noAgent, strings.Join(names, ", ")))
	}
	if notReplayable > 0 {
		rep.Unchecked = append(rep.Unchecked, fmt.Sprintf("%d decisions were refusals of a bad token, a bad request or a missing policy, which no policy changes", notReplayable))
	}
	return rep
}
