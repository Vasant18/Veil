// Package authz decides, for one tool call by one agent, whether it is
// allowed, denied or needs a person. The policy is a TOML document of roles
// and rules; the decision order is fixed and every decision says which step
// made it.
package authz

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/Vasant18/veil/controlplane/agents"
	"github.com/Vasant18/veil/controlplane/risk"
	"github.com/Vasant18/veil/controlplane/token"
)

const (
	// Effects of a rule, and of a decision.
	Allow = "allow"
	Deny  = "deny"
	Ask   = "ask"

	// What an unregistered caller gets.
	AnonymousDeny  = "deny"
	AnonymousAllow = "allow-and-log"

	DefaultApprovalTTL = 10 * time.Minute
	maxApprovalTTL     = 24 * time.Hour
	maxApprovers       = 5
	maxRoles           = 256
	maxRules           = 256
	maxPerms           = 512
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Policy is a parsed, checked authorization policy.
type Policy struct {
	Anonymous   string `toml:"anonymous,omitempty"`
	ApprovalTTL string `toml:"approval_ttl,omitempty"`
	// Approvers is how many different people must approve an ask.
	Approvers int     `toml:"approvers,omitempty"`
	Roles     []Role  `toml:"role,omitempty"`
	Rules     []Rule  `toml:"rule,omitempty"`
	Risk      *Limits `toml:"risk,omitempty"`

	roles    map[string]*Role
	compiled []*program
	ttl      time.Duration
}

// Role is a name for a set of permissions.
type Role struct {
	Name  string   `toml:"name"`
	Allow []string `toml:"allow,omitempty"`
	Ask   []string `toml:"ask,omitempty"`

	allow, ask []perm
}

// Rule is a condition on a call, in CEL, and what to do when it holds.
type Rule struct {
	Name   string `toml:"name"`
	When   string `toml:"when"`
	Effect string `toml:"effect"`
}

// Limits set what a risk score does. A policy without them leaves risk out
// of the decision, though rules can still read it.
type Limits struct {
	AskAbove  *int `toml:"ask_above,omitempty"`
	DenyAbove *int `toml:"deny_above,omitempty"`
	// Weights caps each factor of the score.
	Weights *Weights `toml:"weights,omitempty"`
}

// Weights are the most each factor adds to the score. A nil weight is the
// default.
type Weights struct {
	Denied    *int `toml:"denied,omitempty"`
	Findings  *int `toml:"findings,omitempty"`
	FirstUse  *int `toml:"first_use,omitempty"`
	Rate      *int `toml:"rate,omitempty"`
	Untrusted *int `toml:"untrusted,omitempty"`
}

// Parse reads and checks a policy. Every mistake is reported at once.
func Parse(text []byte) (*Policy, error) {
	var p Policy
	dec := toml.NewDecoder(bytes.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		var strict *toml.StrictMissingError
		if errors.As(err, &strict) {
			var errs []error
			for _, e := range strict.Errors {
				errs = append(errs, fmt.Errorf("%s is not a policy key", strings.Join(e.Key(), ".")))
			}
			return nil, errors.Join(errs...)
		}
		return nil, fmt.Errorf("not TOML: %w", err)
	}
	if errs := p.check(); len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return &p, nil
}

func (p *Policy) check() []error {
	var errs []error
	add := func(err error) { errs = append(errs, err) }
	switch p.Anonymous {
	case "":
		p.Anonymous = AnonymousDeny
	case AnonymousDeny, AnonymousAllow:
	default:
		add(fmt.Errorf("anonymous = %q: want %s or %s", p.Anonymous, AnonymousDeny, AnonymousAllow))
	}
	p.ttl = DefaultApprovalTTL
	if p.ApprovalTTL != "" {
		d, err := time.ParseDuration(p.ApprovalTTL)
		switch {
		case err != nil:
			add(fmt.Errorf("approval_ttl = %q: %v", p.ApprovalTTL, err))
		case d < time.Minute || d > maxApprovalTTL:
			add(fmt.Errorf("approval_ttl = %q: want 1m to %s", p.ApprovalTTL, maxApprovalTTL))
		default:
			p.ttl = d
		}
	}
	if p.Approvers == 0 {
		p.Approvers = 1
	}
	if p.Approvers < 1 || p.Approvers > maxApprovers {
		add(fmt.Errorf("approvers = %d: want 1 to %d", p.Approvers, maxApprovers))
	}
	if len(p.Roles) > maxRoles {
		add(fmt.Errorf("at most %d roles", maxRoles))
	}
	p.roles = map[string]*Role{}
	for i := range p.Roles {
		r := &p.Roles[i]
		where := fmt.Sprintf("role[%d]", i)
		if !agents.ValidName(r.Name) {
			add(fmt.Errorf("%s: the name %q is 1 to 64 letters, digits, dots, dashes or underscores", where, r.Name))
			continue
		}
		where = fmt.Sprintf("role %q", r.Name)
		if p.roles[r.Name] != nil {
			add(fmt.Errorf("%s is named twice", where))
		}
		p.roles[r.Name] = r
		if len(r.Allow)+len(r.Ask) > maxPerms {
			add(fmt.Errorf("%s: at most %d permissions", where, maxPerms))
			continue
		}
		var err error
		if r.allow, err = perms(where+" allow", r.Allow); err != nil {
			add(err)
		}
		if r.ask, err = perms(where+" ask", r.Ask); err != nil {
			add(err)
		}
	}
	if len(p.Rules) > maxRules {
		add(fmt.Errorf("at most %d rules", maxRules))
	}
	seen := map[string]bool{}
	for i, r := range p.Rules {
		where := fmt.Sprintf("rule[%d]", i)
		if !nameRe.MatchString(r.Name) {
			add(fmt.Errorf("%s: the name %q is 1 to 64 letters, digits, dots, dashes or underscores", where, r.Name))
		} else {
			where = fmt.Sprintf("rule %q", r.Name)
			if seen[r.Name] {
				add(fmt.Errorf("%s is named twice", where))
			}
			seen[r.Name] = true
		}
		switch r.Effect {
		case Allow, Deny, Ask:
		default:
			add(fmt.Errorf("%s: effect = %q: want %s, %s or %s", where, r.Effect, Allow, Ask, Deny))
		}
		prg, err := compile(r.When)
		if err != nil {
			add(fmt.Errorf("%s: %w", where, err))
		}
		p.compiled = append(p.compiled, prg)
	}
	if l := p.Risk; l != nil {
		for name, v := range map[string]*int{"risk.ask_above": l.AskAbove, "risk.deny_above": l.DenyAbove} {
			if v != nil && (*v < 1 || *v > 100) {
				add(fmt.Errorf("%s = %d: want 1 to 100", name, *v))
			}
		}
		if l.AskAbove != nil && l.DenyAbove != nil && *l.AskAbove > *l.DenyAbove {
			add(fmt.Errorf("risk.ask_above = %d is above risk.deny_above = %d", *l.AskAbove, *l.DenyAbove))
		}
		if w := l.Weights; w != nil {
			for name, v := range map[string]*int{"denied": w.Denied, "findings": w.Findings, "first_use": w.FirstUse, "rate": w.Rate, "untrusted": w.Untrusted} {
				if v != nil && (*v < 0 || *v > 100) {
					add(fmt.Errorf("risk.weights.%s = %d: want 0 to 100", name, *v))
				}
			}
		}
	}
	return errs
}

func perms(where string, list []string) ([]perm, error) {
	var errs []error
	out := make([]perm, 0, len(list))
	for _, s := range list {
		p, ok := parsePerm(s)
		if !ok || !token.ValidScope(s) {
			errs = append(errs, fmt.Errorf("%s: %q is not a permission: want server:tool, with * for any run", where, s))
			continue
		}
		out = append(out, p)
	}
	return out, errors.Join(errs...)
}

// RiskWeights are the caps on the risk score's factors: the policy's, or the
// defaults for what it leaves out.
func (p *Policy) RiskWeights() risk.Weights {
	w := risk.Defaults()
	if p.Risk == nil || p.Risk.Weights == nil {
		return w
	}
	for dst, src := range map[*int]*int{&w.Denied: p.Risk.Weights.Denied, &w.Findings: p.Risk.Weights.Findings, &w.FirstUse: p.Risk.Weights.FirstUse, &w.Rate: p.Risk.Weights.Rate, &w.Untrusted: p.Risk.Weights.Untrusted} {
		if src != nil {
			*dst = *src
		}
	}
	return w
}

// ApprovalWindow is how long a person has to decide.
func (p *Policy) ApprovalWindow() time.Duration { return p.ttl }

// Normal is the policy as the control plane stores it: re-encoded, so two
// texts that say the same thing have the same hash.
func (p *Policy) Normal() ([]byte, error) { return toml.Marshal(p) }

// Hash names a policy's content.
func Hash(normal []byte) string {
	sum := sha256.Sum256(normal)
	return hex.EncodeToString(sum[:8])
}

// Grants reports whether any of the roles gives a permission that covers
// scope: a login may narrow what its roles give, never widen it.
func (p *Policy) Grants(roles []string, scope string) bool {
	q, ok := parsePerm(scope)
	if !ok {
		return false
	}
	for _, name := range roles {
		r := p.roles[name]
		if r == nil {
			continue
		}
		for _, list := range [][]perm{r.allow, r.ask} {
			for _, g := range list {
				if g.covers(q) {
					return true
				}
			}
		}
	}
	return false
}

// RoleNames lists the roles the policy defines.
func (p *Policy) RoleNames() []string {
	out := make([]string, 0, len(p.Roles))
	for _, r := range p.Roles {
		out = append(out, r.Name)
	}
	return out
}
