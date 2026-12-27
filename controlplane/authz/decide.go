package authz

import (
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/Vasant18/veil/controlplane/agents"
	"github.com/Vasant18/veil/controlplane/token"
)

// The step of the decision order that made a decision.
const (
	StepNoPolicy  = "no-policy"
	StepAnonymous = "anonymous"
	StepBadToken  = "bad-token"
	StepDenyRule  = "deny-rule"
	StepScope     = "scope"
	StepRiskDeny  = "risk-deny"
	StepAskRule   = "ask-rule"
	StepAskRole   = "ask-permission"
	StepRiskAsk   = "risk-ask"
	StepAllowRule = "allow-rule"
	StepAllowed   = "allowed"
	StepApproved  = "approved"
	StepDenied    = "approval-denied"
	// StepUnshowable refuses a call that needs approval when its arguments
	// cannot be shown to the approver in full.
	StepUnshowable = "approval-unshowable"
	// StepPlaneAsk: the data plane wanted a person for a call the policy would
	// have allowed.
	StepPlaneAsk   = "plane-ask"
	StepBadRequest = "bad-request"
)

// Risk is an agent's score and what it is made of.
type Risk struct {
	Score   int
	Factors map[string]int
}

// Input is one call to decide.
type Input struct {
	Agent *agents.Agent
	// Claims is the token the call came with.
	Claims *token.Claims
	Plane  string
	Server string
	Tool   string
	// Args are the call's arguments, JSON.
	Args []byte
	Risk Risk
	Now  time.Time
}

// Decision is the answer, and why.
type Decision struct {
	Effect string `json:"decision"`
	// Step is the part of the decision order that made it.
	Step string `json:"step"`
	// Rule is the rule that made it, when a rule did.
	Rule string `json:"rule,omitempty"`
	// Permission is the permission that made it, for a role's ask.
	Permission string `json:"permission,omitempty"`
	Reason     string `json:"reason"`
	// Failed names rules that could not be evaluated. A failed deny or ask
	// rule counts as matched; a failed allow rule does not.
	Failed []string `json:"failed_rules,omitempty"`
}

// Refuse is the decision for a caller with no standing: a token that does not
// check.
func Refuse(step, reason string) Decision { return Decision{Effect: Deny, Step: step, Reason: reason} }

// ForAnonymous is what the policy does with a call that came with no token.
func (p *Policy) ForAnonymous() Decision {
	if p.Anonymous == AnonymousAllow {
		return Decision{Effect: Allow, Step: StepAnonymous, Reason: "the call has no agent token, and the policy lets unregistered callers through while they are found"}
	}
	return Decision{Effect: Deny, Step: StepAnonymous, Reason: "the call has no agent token"}
}

// RequiringApproval is the decision for a call whose data plane wants a person
// to approve it: an allow becomes an ask, or a refusal where there is no agent
// to ask for. A deny and an ask stay as they are, so this only ever tightens.
func (d Decision) RequiringApproval(registered bool) Decision {
	if d.Effect != Allow {
		return d
	}
	out := Decision{Effect: Ask, Step: StepPlaneAsk, Permission: d.Permission, Failed: d.Failed,
		Reason: "the data plane requires a person to approve this call"}
	if !registered {
		out.Effect, out.Reason = Deny, "the data plane requires a person to approve this call, and a call with no agent token cannot be approved"
	}
	return out
}

// Decide runs the decision order on one call:
//
//  1. a matching deny rule denies;
//  2. a call no role of the agent allows, or that the token's scopes leave
//     out, is denied;
//  3. a risk score at the deny limit denies;
//  4. a matching ask rule, a role's ask permission or a risk score at the ask
//     limit asks, unless an allow rule matches the call;
//  5. anything else is allowed.
//
// An allow rule can only skip the question in 4. It cannot undo 1 to 3.
func (p *Policy) Decide(in Input) Decision {
	vars, err := in.vars()
	if err != nil {
		return Refuse(StepBadRequest, err.Error())
	}
	var failed []string
	var denyRule, askRule, allowRule string
	for i, r := range p.Rules {
		matched, err := p.compiled[i].holds(vars)
		if err != nil {
			failed = append(failed, r.Name)
			// An error can only make a decision stricter.
			matched = r.Effect != Allow
		}
		if !matched {
			continue
		}
		switch r.Effect {
		case Deny:
			if denyRule == "" {
				denyRule = r.Name
			}
		case Ask:
			if askRule == "" {
				askRule = r.Name
			}
		case Allow:
			if allowRule == "" {
				allowRule = r.Name
			}
		}
	}
	done := func(d Decision) Decision { d.Failed = failed; return d }
	call := Clean(in.Server) + ":" + Clean(in.Tool)

	if denyRule != "" {
		return done(Decision{Effect: Deny, Step: StepDenyRule, Rule: denyRule, Reason: fmt.Sprintf("the rule %s denies this call", denyRule)})
	}

	allowed, askPerm := p.roleGrants(in.Agent.Roles, in.Server, in.Tool)
	if allowed == "" && askPerm == "" {
		return done(Decision{Effect: Deny, Step: StepScope, Reason: p.noRole(in.Agent, call)})
	}
	if in.Claims != nil && len(in.Claims.Scopes) > 0 && !scopesInclude(in.Claims.Scopes, in.Server, in.Tool) {
		return done(Decision{Effect: Deny, Step: StepScope, Reason: fmt.Sprintf("the token's scopes (%s) do not include %s", Clean(strings.Join(in.Claims.Scopes, ", ")), call)})
	}

	if l := p.Risk; l != nil && l.DenyAbove != nil && in.Risk.Score >= *l.DenyAbove {
		return done(Decision{Effect: Deny, Step: StepRiskDeny, Reason: fmt.Sprintf("the agent's risk score %d is at the deny limit %d", in.Risk.Score, *l.DenyAbove)})
	}

	var ask Decision
	switch {
	case askRule != "":
		ask = Decision{Effect: Ask, Step: StepAskRule, Rule: askRule, Reason: fmt.Sprintf("the rule %s asks for approval", askRule)}
	case askPerm != "":
		ask = Decision{Effect: Ask, Step: StepAskRole, Permission: askPerm, Reason: fmt.Sprintf("a role asks for approval of %s", askPerm)}
	case p.Risk != nil && p.Risk.AskAbove != nil && in.Risk.Score >= *p.Risk.AskAbove:
		ask = Decision{Effect: Ask, Step: StepRiskAsk, Reason: fmt.Sprintf("the agent's risk score %d is at the ask limit %d", in.Risk.Score, *p.Risk.AskAbove)}
	}
	if ask.Effect == Ask {
		if allowRule != "" {
			return done(Decision{Effect: Allow, Step: StepAllowRule, Rule: allowRule, Reason: fmt.Sprintf("the rule %s allows this call without asking", allowRule)})
		}
		return done(ask)
	}
	return done(Decision{Effect: Allow, Step: StepAllowed, Permission: allowed, Reason: fmt.Sprintf("a role allows %s", allowed)})
}

// roleGrants finds the permissions of the agent's current roles that match a
// call: one that allows it, and one that asks. A role the policy does not
// define gives nothing.
func (p *Policy) roleGrants(roles []string, server, tool string) (allow, ask string) {
	for _, name := range roles {
		r := p.roles[name]
		if r == nil {
			continue
		}
		for i, g := range r.allow {
			if allow == "" && g.matches(server, tool) {
				allow = r.Allow[i]
			}
		}
		for i, g := range r.ask {
			if ask == "" && g.matches(server, tool) {
				ask = r.Ask[i]
			}
		}
	}
	return allow, ask
}

func (p *Policy) noRole(a *agents.Agent, call string) string {
	var defined []string
	for _, name := range a.Roles {
		if p.roles[name] != nil {
			defined = append(defined, name)
		}
	}
	if len(defined) == 0 {
		return fmt.Sprintf("the agent %s has no role the policy defines, so it may not call %s", a.Name, call)
	}
	return fmt.Sprintf("no role of %s (%s) allows %s", a.Name, strings.Join(defined, ", "), call)
}

// Clean drops control characters from text a caller supplied before it goes
// into a reason that an agent, a log or a terminal will show.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

func scopesInclude(scopes []string, server, tool string) bool {
	for _, s := range scopes {
		if q, ok := parsePerm(s); ok && q.matches(server, tool) {
			return true
		}
	}
	return false
}
