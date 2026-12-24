package assistant

import (
	"fmt"
	"strings"

	"github.com/Vasant18/veil/controlplane/authz"
)

// Explain says what a policy does, read from the policy and not from the
// model's account of it.
func Explain(p *authz.Policy) string {
	var b strings.Builder
	anon := p.Anonymous
	if anon == "" {
		anon = authz.AnonymousDeny
	}
	fmt.Fprintf(&b, "A call with no token is %s.\n", map[string]string{authz.AnonymousDeny: "denied", authz.AnonymousAllow: "allowed and logged"}[anon])
	if p.Approvers > 1 {
		fmt.Fprintf(&b, "A call that needs approval needs %d different approvers.\n", p.Approvers)
	}
	for _, r := range p.Roles {
		fmt.Fprintf(&b, "\nRole %s:\n", r.Name)
		fmt.Fprintf(&b, "  may: %s\n", list(r.Allow))
		fmt.Fprintf(&b, "  needs a person's approval for: %s\n", list(r.Ask))
		fmt.Fprintln(&b, "  denied: everything else")
	}
	if len(p.Rules) > 0 {
		fmt.Fprintln(&b, "\nRules, on top of the roles:")
		for _, r := range p.Rules {
			what := map[string]string{authz.Deny: "denies", authz.Ask: "asks a person about", authz.Allow: "allows, when no deny rule stops it,"}[r.Effect]
			fmt.Fprintf(&b, "  %s %s a call when %s\n", Clean(r.Name), what, Clean(r.When))
		}
	}
	if p.Risk != nil {
		if p.Risk.AskAbove != nil {
			fmt.Fprintf(&b, "\nAn agent whose risk score is above %d needs approval for every call.\n", *p.Risk.AskAbove)
		}
		if p.Risk.DenyAbove != nil {
			fmt.Fprintf(&b, "An agent whose risk score is above %d is denied.\n", *p.Risk.DenyAbove)
		}
	}
	return b.String()
}

func list(l []string) string {
	if len(l) == 0 {
		return "nothing"
	}
	return strings.Join(l, ", ")
}

// Warnings point at what a reader should look at twice: wide grants and
// rules that let calls through. What a permission matches is asked of the
// matcher that enforces it, with probes: names no real server or tool has.
func Warnings(p *authz.Policy) []string {
	var w []string
	if p.Anonymous == authz.AnonymousAllow {
		w = append(w, "calls with no token are allowed")
	}
	for _, r := range p.Roles {
		for _, kind := range []struct {
			what string
			list []string
		}{{"may", r.Allow}, {"may ask a person to approve", r.Ask}} {
			for _, g := range kind.list {
				if why := wide(g); why != "" {
					w = append(w, fmt.Sprintf("role %s %s %s, which %s", Clean(r.Name), kind.what, Clean(g), why))
				}
			}
		}
	}
	for _, r := range p.Rules {
		if r.Effect == authz.Allow {
			w = append(w, fmt.Sprintf("rule %s allows calls without asking anyone", Clean(r.Name)))
		}
	}
	if len(p.Roles) == 0 && len(p.Rules) == 0 {
		w = append(w, "the policy has no roles and no rules, so it grants nothing")
	}
	return w
}

var probes = []string{"zz-probe-one", "qq-probe-two", "x"}

// wide says in words how a permission reaches beyond one named tool of one
// named server, or "" when it does not. A star in the server part reaches
// servers the policy never named; a tool part that is nothing but stars, or
// starts with one, reaches tools it never named; and a permission that
// matches names nothing in it could have been written for is wide whatever
// its text looks like.
func wide(perm string) string {
	pm, ok := authz.ParsePermission(perm)
	if !ok {
		return ""
	}
	var why []string
	server, tool := collapse(pm.Server), collapse(pm.Tool)
	literalTool, literalServer := strings.ReplaceAll(tool, "*", ""), strings.ReplaceAll(server, "*", "")
	switch {
	case strings.Contains(server, "*"):
		why = append(why, "covers servers it does not name")
	case matchesAll(func(probe string) bool { return pm.Matches(probe, literalTool) }):
		why = append(why, "covers every server")
	}
	switch {
	case tool == "*" || strings.HasPrefix(tool, "*"):
		why = append(why, "covers any tool, or tools it does not name")
	case matchesAll(func(probe string) bool { return pm.Matches(literalServer, probe) }):
		why = append(why, "covers every tool")
	}
	return strings.Join(why, " and ")
}

// collapse folds runs of stars into one: "**" matches what "*" does.
func collapse(s string) string {
	for strings.Contains(s, "**") {
		s = strings.ReplaceAll(s, "**", "*")
	}
	return s
}

func matchesAll(f func(string) bool) bool {
	for _, p := range probes {
		if !f(p) {
			return false
		}
	}
	return true
}
