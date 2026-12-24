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
			fmt.Fprintf(&b, "  %s %s a call when %s\n", r.Name, what, r.When)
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
// rules that let calls through.
func Warnings(p *authz.Policy) []string {
	var w []string
	if p.Anonymous == authz.AnonymousAllow {
		w = append(w, "calls with no token are allowed")
	}
	for _, r := range p.Roles {
		for _, g := range r.Allow {
			if strings.HasPrefix(g, "*") || strings.HasSuffix(g, ":*") {
				w = append(w, fmt.Sprintf("role %s may %s, which covers a whole server or everything", r.Name, g))
			}
		}
	}
	for _, r := range p.Rules {
		if r.Effect == authz.Allow {
			w = append(w, fmt.Sprintf("rule %s allows calls without asking anyone", r.Name))
		}
	}
	if len(p.Roles) == 0 && len(p.Rules) == 0 {
		w = append(w, "the policy has no roles and no rules, so it grants nothing")
	}
	return w
}
