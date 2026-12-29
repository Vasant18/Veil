package authz

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/veil/controlplane/agents"
	"github.com/Vasant18/veil/controlplane/token"
)

const example = `
anonymous = "deny"
approval_ttl = "10m"
approvers = 1

[[role]]
name = "finance-reader"
allow = ["files:read_*", "files:list_*", "db:query"]
ask   = ["mail:send_email"]

[[role]]
name = "ops"
allow = ["db:*"]

[[rule]]
name   = "no-deletes-in-prod"
when   = 'call.tool.startsWith("delete") && agent.attrs.env == "prod"'
effect = "deny"

[[rule]]
name   = "external-mail"
when   = 'call.tool == "send_email" && !call.args.to.endsWith("@example.com")'
effect = "ask"

[risk]
ask_above  = 50
deny_above = 85
`

var now = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func mustParse(t *testing.T, text string) *Policy {
	t.Helper()
	p, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func finance() *agents.Agent {
	return &agents.Agent{Name: "finance-agent", Owner: "alice", Roles: []string{"finance-reader"}, Attrs: map[string]string{"team": "finance", "env": "prod"}}
}

func call(a *agents.Agent, server, tool, args string) Input {
	return Input{Agent: a, Plane: "laptop", Server: server, Tool: tool, Args: []byte(args), Now: now}
}

func TestDecisionTable(t *testing.T) {
	p := mustParse(t, example)
	ops := &agents.Agent{Name: "ops-agent", Owner: "bob", Roles: []string{"ops"}, Attrs: map[string]string{"env": "prod"}}
	staging := &agents.Agent{Name: "ops-stage", Owner: "bob", Roles: []string{"ops"}, Attrs: map[string]string{"env": "staging"}}
	nobody := &agents.Agent{Name: "new-agent", Owner: "bob"}
	ghost := &agents.Agent{Name: "ghost", Owner: "bob", Roles: []string{"no-such-role"}}
	scoped := &token.Claims{Scopes: []string{"files:read_*"}, Iat: now.Unix(), Exp: now.Add(time.Minute).Unix()}

	for _, c := range []struct {
		name     string
		in       Input
		effect   string
		step     string
		contains string
	}{
		{"a read the role allows", call(finance(), "files", "read_file", `{"path":"q3.pdf"}`), Allow, StepAllowed, "files:read_*"},
		{"a query the role allows", call(finance(), "db", "query", `{"sql":"select 1"}`), Allow, StepAllowed, "db:query"},
		{"mail to a stranger: the rule asks", call(finance(), "mail", "send_email", `{"to":"x@other.com"}`), Ask, StepAskRule, "external-mail"},
		{"mail inside the company: the role still asks", call(finance(), "mail", "send_email", `{"to":"a@example.com"}`), Ask, StepAskRole, "mail:send_email"},
		{"a delete nobody allows", call(finance(), "db", "delete_rows", `{"table":"customers"}`), Deny, StepDenyRule, "no-deletes-in-prod"},
		{"a delete in prod: the rule beats the role", call(ops, "db", "delete_rows", `{}`), Deny, StepDenyRule, "no-deletes-in-prod"},
		{"the same delete in staging", call(staging, "db", "delete_rows", `{}`), Allow, StepAllowed, "db:*"},
		{"a tool no role allows", call(finance(), "files", "write_file", `{}`), Deny, StepScope, "no role of finance-agent"},
		{"an agent with no roles", call(nobody, "files", "read_file", `{}`), Deny, StepScope, "no role the policy defines"},
		{"a role the policy does not define", call(ghost, "files", "read_file", `{}`), Deny, StepScope, "no role the policy defines"},
		{"a server that is not named", call(finance(), "filesx", "read_file", `{}`), Deny, StepScope, ""},
		{"a star does not cross the colon", call(finance(), "files:read_x", "", `{}`), Deny, StepScope, ""},
	} {
		d := p.Decide(c.in)
		if d.Effect != c.effect || d.Step != c.step || !strings.Contains(d.Reason+d.Rule+d.Permission, c.contains) {
			t.Errorf("%s: %+v", c.name, d)
		}
	}

	// A token's scopes narrow what the roles give.
	in := call(finance(), "db", "query", `{}`)
	in.Claims = scoped
	if d := p.Decide(in); d.Effect != Deny || d.Step != StepScope || !strings.Contains(d.Reason, "scopes") {
		t.Errorf("a call outside the token's scopes: %+v", d)
	}
	in = call(finance(), "files", "read_file", `{}`)
	in.Claims = scoped
	if d := p.Decide(in); d.Effect != Allow {
		t.Errorf("a call inside the token's scopes: %+v", d)
	}
	// Scopes cannot add what the roles lack.
	in = call(finance(), "files", "write_file", `{}`)
	in.Claims = &token.Claims{Scopes: []string{"files:*"}}
	if d := p.Decide(in); d.Effect != Deny {
		t.Errorf("a scope wider than the roles: %+v", d)
	}
}

func TestTheOrderIsDenyThenScopeThenRiskThenAsk(t *testing.T) {
	text := `
[[role]]
name = "r"
allow = ["s:a", "s:b", "s:c"]
ask = ["s:d"]
[[rule]]
name = "deny-a"
when = 'call.tool == "a"'
effect = "deny"
[[rule]]
name = "ask-a"
when = 'call.tool == "a"'
effect = "ask"
[[rule]]
name = "allow-all"
when = 'true'
effect = "allow"
[[rule]]
name = "ask-b"
when = 'call.tool == "b"'
effect = "ask"
[risk]
ask_above = 40
deny_above = 80
`
	p := mustParse(t, text)
	a := &agents.Agent{Name: "x", Owner: "o", Roles: []string{"r"}}
	at := func(tool string, score int) Decision {
		in := call(a, "s", tool, `{}`)
		in.Risk = Risk{Score: score}
		return p.Decide(in)
	}
	// A deny rule beats an allow rule and an ask rule.
	if d := at("a", 0); d.Step != StepDenyRule || d.Effect != Deny {
		t.Errorf("%+v", d)
	}
	// An allow rule cannot undo the scope check.
	if d := at("z", 0); d.Step != StepScope || d.Effect != Deny {
		t.Errorf("%+v", d)
	}
	// Nor the risk deny.
	if d := at("c", 80); d.Step != StepRiskDeny || d.Effect != Deny {
		t.Errorf("%+v", d)
	}
	if d := at("c", 79); d.Effect != Allow {
		t.Errorf("below the deny limit, and not asked: %+v", d)
	}
	// An allow rule skips the question that a rule, a role or the risk asks.
	for tool, score := range map[string]int{"b": 0, "d": 0, "c": 45} {
		d := at(tool, score)
		if d.Effect != Allow || d.Step != StepAllowRule || d.Rule != "allow-all" {
			t.Errorf("%s at %d: %+v", tool, score, d)
		}
	}
	// Without the allow rule the question stands.
	noAllow := mustParse(t, strings.Replace(text, "effect = \"allow\"", "effect = \"ask\"", 1))
	in := call(a, "s", "d", `{}`)
	if d := noAllow.Decide(in); d.Effect != Ask || d.Step != StepAskRule {
		t.Errorf("%+v", d)
	}
	in = call(a, "s", "c", `{}`)
	in.Risk = Risk{Score: 45}
	noAllowRule := mustParse(t, strings.Replace(text, "when = 'true'", "when = 'false'", 1))
	if d := noAllowRule.Decide(in); d.Effect != Ask || d.Step != StepRiskAsk {
		t.Errorf("%+v", d)
	}
	// The limit itself asks; one below does not.
	in.Risk = Risk{Score: 40}
	if d := noAllowRule.Decide(in); d.Effect != Ask || d.Step != StepRiskAsk {
		t.Errorf("at the ask limit: %+v", d)
	}
	in.Risk = Risk{Score: 39}
	if d := noAllowRule.Decide(in); d.Effect != Allow || d.Step != StepAllowed {
		t.Errorf("below the ask limit: %+v", d)
	}
	// With a role's allow and another role's ask on one call, the ask wins.
	both := mustParse(t, `
[[role]]
name = "a"
allow = ["s:x"]
[[role]]
name = "b"
ask = ["s:x"]`)
	if d := both.Decide(call(&agents.Agent{Name: "x", Owner: "o", Roles: []string{"a", "b"}}, "s", "x", `{}`)); d.Effect != Ask {
		t.Errorf("allow in one role, ask in another: %+v", d)
	}
}

func TestARuleThatFailsOnlyMakesTheAnswerStricter(t *testing.T) {
	p := mustParse(t, `
[[role]]
name = "r"
allow = ["s:*"]
[[rule]]
name = "needs-env"
when = 'call.tool == "danger" && agent.attrs.env == "prod"'
effect = "deny"
[[rule]]
name = "needs-team"
when = 'call.tool == "mail" && agent.attrs.team == "x"'
effect = "ask"
[[rule]]
name = "needs-owner-env"
when = 'agent.attrs.env == "prod"'
effect = "allow"
`)
	a := &agents.Agent{Name: "x", Owner: "o", Roles: []string{"r"}} // no attributes at all
	// A rule that does not apply never reads the missing attribute.
	if d := p.Decide(call(a, "s", "read", `{}`)); d.Effect != Allow || len(d.Failed) != 1 || d.Failed[0] != "needs-owner-env" {
		t.Errorf("%+v", d)
	}
	// A deny rule that cannot be evaluated denies.
	if d := p.Decide(call(a, "s", "danger", `{}`)); d.Effect != Deny || d.Step != StepDenyRule || d.Rule != "needs-env" {
		t.Errorf("%+v", d)
	}
	// An ask rule that cannot be evaluated asks; a failed allow rule does not skip it.
	if d := p.Decide(call(a, "s", "mail", `{}`)); d.Effect != Ask || d.Rule != "needs-team" {
		t.Errorf("%+v", d)
	}
	// Arguments that are not JSON are a bad request, not an allow.
	in := call(a, "s", "read", `{nope`)
	if d := p.Decide(in); d.Effect != Deny || d.Step != StepBadRequest {
		t.Errorf("%+v", d)
	}
}

func TestRulesReadTheCallTheTokenTheRiskAndTheClock(t *testing.T) {
	p := mustParse(t, `
[[role]]
name = "r"
allow = ["s:*"]
[[rule]]
name = "night"
when = 'now.hour < 6 || now.hour >= 22'
effect = "deny"
[[rule]]
name = "short-token"
when = 'token.left < 30'
effect = "ask"
[[rule]]
name = "big"
when = 'has(call.args.rows) && call.args.rows > 1000'
effect = "deny"
[[rule]]
name = "risky"
when = 'risk.factors.denied >= 20'
effect = "ask"
[[rule]]
name = "scoped"
when = '"s:read" in token.scopes'
effect = "deny"
[[rule]]
name = "owner"
when = 'agent.owner == "mallory" && "r" in agent.roles'
effect = "deny"
`)
	a := &agents.Agent{Name: "x", Owner: "o", Roles: []string{"r"}}
	base := func(args string) Input {
		in := call(a, "s", "t", args)
		in.Claims = &token.Claims{Iat: now.Unix(), Exp: now.Add(10 * time.Minute).Unix()}
		in.Risk = Risk{Factors: map[string]int{"denied": 0}}
		return in
	}
	if d := p.Decide(base(`{"rows": 5}`)); d.Effect != Allow {
		t.Fatalf("%+v", d)
	}
	in := base(`{"rows": 5}`)
	in.Now = time.Date(2026, 3, 1, 23, 0, 0, 0, time.UTC)
	in.Claims.Iat, in.Claims.Exp = in.Now.Unix(), in.Now.Add(10*time.Minute).Unix()
	if d := p.Decide(in); d.Rule != "night" {
		t.Errorf("%+v", d)
	}
	if d := p.Decide(base(`{"rows": 5000}`)); d.Rule != "big" {
		t.Errorf("a number in the arguments: %+v", d)
	}
	if d := p.Decide(base(`{"rows": 5.5e3}`)); d.Rule != "big" {
		t.Errorf("a float in the arguments: %+v", d)
	}
	in = base(`{}`)
	in.Claims.Exp = now.Add(10 * time.Second).Unix()
	in.Claims.Scopes = []string{"s:read"}
	if d := p.Decide(in); d.Rule != "scoped" {
		t.Errorf("%+v", d)
	}
	in.Claims.Scopes = nil
	if d := p.Decide(in); d.Rule != "short-token" || d.Effect != Ask {
		t.Errorf("%+v", d)
	}
	in = base(`{}`)
	in.Risk = Risk{Score: 30, Factors: map[string]int{"denied": 25}}
	if d := p.Decide(in); d.Rule != "risky" {
		t.Errorf("%+v", d)
	}
	a.Owner = "mallory"
	if d := p.Decide(base(`{}`)); d.Rule != "owner" {
		t.Errorf("%+v", d)
	}
}

func TestParseReportsEveryMistakeAtOnce(t *testing.T) {
	_, err := Parse([]byte(`
anonymous = "maybe"
approval_ttl = "10s"
approvers = 9
[[role]]
name = "r"
allow = ["nocolon", "a:b:c", "x:*"]
[[role]]
name = "r"
[[rule]]
name = "bad when"
when = 'call.tool'
effect = "deny"
[[rule]]
name = "bad call"
when = 'call.tool.reverse() == "x"'
effect = "deny"
[[rule]]
name = "bad effect"
when = 'true'
effect = "block"
[[rule]]
name = "bad effect"
when = 'true'
effect = "deny"
[[rule]]
name = "empty"
when = ' '
effect = "deny"
[risk]
ask_above = 90
deny_above = 50
[risk.weights]
denied = 500
`))
	if err == nil {
		t.Fatal("a bad policy was accepted")
	}
	for _, want := range []string{
		"anonymous", "approval_ttl", "approvers", `"nocolon" is not a permission`, `"a:b:c" is not a permission`,
		`role "r" is named twice`, "not true or false", "reverse", `effect = "block"`, `named twice`, "when is empty",
		"ask_above = 90 is above", "risk.weights.denied",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("no complaint about %q in:\n%v", want, err)
		}
	}
	if _, err := Parse([]byte(`surprise = 1`)); err == nil || !strings.Contains(err.Error(), "not a policy key") {
		t.Errorf("an unknown key: %v", err)
	}
	if _, err := Parse([]byte(`[[rule]]
name = "a"
when = 'true'
effect = "deny"
unknown = 1`)); err == nil {
		t.Error("an unknown key in a rule")
	}
	if _, err := Parse([]byte(`not toml [`)); err == nil {
		t.Error("not TOML")
	}
}

func TestTheNormalFormIsStableAndReparses(t *testing.T) {
	p := mustParse(t, example)
	a, err := p.Normal()
	if err != nil {
		t.Fatal(err)
	}
	q, err := Parse(a)
	if err != nil {
		t.Fatalf("%v\n%s", err, a)
	}
	b, _ := q.Normal()
	if string(a) != string(b) || Hash(a) != Hash(b) {
		t.Errorf("not stable:\n%s\n%s", a, b)
	}
	loose := mustParse(t, strings.Replace(example, `anonymous = "deny"`, "# comment\nanonymous   =   \"deny\"", 1))
	c, _ := loose.Normal()
	if Hash(c) != Hash(a) {
		t.Error("two texts that say the same thing have different hashes")
	}
	if p.ApprovalWindow() != 10*time.Minute {
		t.Errorf("%v", p.ApprovalWindow())
	}
	if d := mustParse(t, ``).ApprovalWindow(); d != DefaultApprovalTTL {
		t.Errorf("%v", d)
	}
	if mustParse(t, ``).ForAnonymous().Effect != Deny {
		t.Error("anonymous calls are not denied by default")
	}
	if d := mustParse(t, `anonymous = "allow-and-log"`).ForAnonymous(); d.Effect != Allow || d.Step != StepAnonymous {
		t.Errorf("%+v", d)
	}
}

func TestAScopeMayNarrowTheRolesButNeverWidenThem(t *testing.T) {
	p := mustParse(t, example)
	roles := []string{"finance-reader"}
	for scope, want := range map[string]bool{
		"files:read_*":     true,
		"files:read_file":  true,
		"files:read_f*":    true,
		"files:*":          false,
		"files:write_file": false,
		"*:*":              false,
		"db:query":         true,
		"db:*":             false,
		"mail:send_email":  true, // asking is still a grant
		"nocolon":          false,
	} {
		if got := p.Grants(roles, scope); got != want {
			t.Errorf("%s: %v", scope, got)
		}
	}
	if !p.Grants([]string{"ops"}, "db:drop_everything") {
		t.Error("db:* does not cover a db tool")
	}
	if p.Grants([]string{"nobody"}, "db:query") {
		t.Error("an unknown role grants")
	}
	if !p.Grants([]string{"nobody", "ops"}, "db:query") {
		t.Error("a second role is ignored")
	}
}

// covers must never say yes where some call the scope allows is outside the
// permission.
func TestCoverageIsSound(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	alphabet := []string{"a", "b", "*"}
	word := func(max int) string {
		var b strings.Builder
		for i := rng.Intn(max) + 1; i > 0; i-- {
			b.WriteString(alphabet[rng.Intn(len(alphabet))])
		}
		return b.String()
	}
	// Every string over {a, b} up to length 5, to expand a pattern's stars with.
	var strs []string
	var gen func(prefix string, n int)
	gen = func(prefix string, n int) {
		strs = append(strs, prefix)
		if n == 0 {
			return
		}
		gen(prefix+"a", n-1)
		gen(prefix+"b", n-1)
	}
	gen("", 4)
	expand := func(pat string) []string {
		out := []string{""}
		for _, ch := range pat {
			var next []string
			for _, o := range out {
				if ch == '*' {
					for _, s := range strs {
						if len(o)+len(s) <= 7 {
							next = append(next, o+s)
						}
					}
				} else {
					next = append(next, o+string(ch))
				}
			}
			out = next
			if len(out) > 3000 {
				out = out[:3000]
			}
		}
		return out
	}
	yes := 0
	for i := 0; i < 4000; i++ {
		p, q := word(4), word(4)
		if !glob(p, q) {
			continue
		}
		yes++
		for _, s := range expand(q) {
			if !glob(p, s) {
				t.Fatalf("%q covers %q but not its expansion %q", p, q, s)
			}
		}
	}
	if yes < 100 {
		t.Fatalf("only %d covering pairs tried", yes)
	}
	for _, c := range []struct {
		pat, s string
		want   bool
	}{
		{"*", "", true}, {"a*", "abc", true}, {"a*c", "abbc", true}, {"a*c", "ab", false}, {"*a*", "bab", true},
		{"a**", "a", true}, {"ab", "a*", false}, {"", "", true}, {"", "a", false}, {"a", "", false},
	} {
		if got := glob(c.pat, c.s); got != c.want {
			t.Errorf("glob(%q, %q) = %v", c.pat, c.s, got)
		}
	}
}

func TestArgumentsThatTwoReadersCouldReadTwoWaysAreRefused(t *testing.T) {
	p := mustParse(t, `
[[role]]
name = "r"
allow = ["files:*"]
[[rule]]
name = "no-etc"
when = 'has(call.args.path) && call.args.path.startsWith("/etc")'
effect = "deny"
`)
	a := &agents.Agent{Name: "x", Owner: "o", Roles: []string{"r"}}
	deep := strings.Repeat(`{"a":`, 70) + "1" + strings.Repeat("}", 70)
	for name, args := range map[string]string{
		"a key twice":              `{"path":"src/ok","path":"/etc/hosts"}`,
		"a key twice by an escape": `{"path":"src/ok","\u0070ath":"/etc/hosts"}`,
		"a key twice deeper":       `{"x":[{"k":1,"k":2}]}`,
		"too deep":                 deep,
		"two values":               `{} {"path":"/etc"}`,
		"trailing text":            `{} x`,
		"truncated":                `{"path":`,
	} {
		d := p.Decide(call(a, "files", "read", args))
		if d.Effect != Deny || d.Step != StepBadRequest {
			t.Errorf("%s: %+v", name, d)
		}
	}
	// The same names in different objects are fine.
	for _, args := range []string{`{"a":{"k":1},"b":{"k":2}}`, `{"xs":[{"k":1},{"k":2}]}`, `{"path":"src/ok"}`, `{}`, ``, `  `} {
		if d := p.Decide(call(a, "files", "read", args)); d.Effect != Allow {
			t.Errorf("%q: %+v", args, d)
		}
	}
	// What the rule reads is what a person sees.
	if d := p.Decide(call(a, "files", "read", `{"path":"/etc/hosts"}`)); d.Rule != "no-etc" {
		t.Errorf("%+v", d)
	}
}

// Each of these could be read two ways by a rule's parser and a server's. The
// answer must be a deny that says what is wrong, never an error that reads as
// "the rule did not match".
func TestAmbiguousArgumentsAreDeniedAndSaySo(t *testing.T) {
	p := mustParse(t, `
[[role]]
name = "r"
allow = ["files:*"]
[[rule]]
name = "no-etc"
when = 'has(call.args.path) && call.args.path.startsWith("/etc")'
effect = "deny"
`)
	a := &agents.Agent{Name: "x", Owner: "o", Roles: []string{"r"}}
	for name, c := range map[string]struct{ args, why string }{
		"an exact duplicate":              {`{"path":"src/ok","path":"/etc/hosts"}`, "given twice"},
		"a duplicate by escape":           {`{"path":"src/ok","p\u0061th":"/etc/hosts"}`, "given twice"},
		"a duplicate by another case":     {`{"path":"src/ok","PATH":"/etc/hosts"}`, "differ only in case"},
		"a duplicate by mixed case":       {`{"pAtH":"src/ok","Path":"/etc/hosts"}`, "differ only in case"},
		"a case duplicate in a list":      {`{"xs":[{"k":1,"K":2}]}`, "differ only in case"},
		"a case duplicate by escape":      {`{"path":"a","\u0050ATH":"/etc/hosts"}`, "differ only in case"},
		"invalid UTF-8 in a value":        {"{\"path\":\"src/\xff\"}", "not valid UTF-8"},
		"invalid UTF-8 in a key":          {"{\"pa\xfeth\":\"x\"}", "not valid UTF-8"},
		"a truncated UTF-8 sequence":      {"{\"path\":\"\xe2\x82\"}", "not valid UTF-8"},
		"a lone high surrogate":           {`{"path":"a\ud800b"}`, "half of a surrogate pair"},
		"a lone low surrogate":            {`{"path":"a\udc00b"}`, "half of a surrogate pair"},
		"a high surrogate then not a low": {`{"path":"\ud83d\u0041"}`, "half of a surrogate pair"},
		"a surrogate in a key":            {`{"pa\ud800th":"x"}`, "half of a surrogate pair"},
		"a NUL escape in a value":         {`{"path":"/etc/hosts\u0000.txt"}`, "NUL"},
		"a NUL escape in a key":           {`{"pa\u0000th":"x"}`, "NUL"},
		"a precomposed non-ASCII key":     {"{\"caf\u00e9\":1}", "other than printable ASCII"},
		"a decomposed non-ASCII key":      {"{\"cafe\u0301\":1}", "other than printable ASCII"},
		"a non-ASCII key by escape":       {`{"caf\u00e9":1}`, "other than printable ASCII"},
		"a control character in a key":    {`{"a\nb":1}`, "other than printable ASCII"},
		"an empty key":                    {`{"":1}`, "key is empty"},
		"a DEL in a key":                  {`{"a\u007fb":1}`, "other than printable ASCII"},
		"a Kelvin sign for a K":           {"{\"k\":1,\"\u212a\":2}", "other than printable ASCII"},
	} {
		d := p.Decide(call(a, "files", "read", c.args))
		if d.Effect != Deny || d.Step != StepBadRequest || !strings.Contains(d.Reason, c.why) {
			t.Errorf("%s: %+v", name, d)
		}
	}
	// Valid text that looks alike is let through, and judged by its value.
	for name, args := range map[string]string{
		"a pair of surrogates":    `{"path":"\ud83d\ude00"}`,
		"non-ASCII text in value": "{\"path\":\"caf\u00e9 \u212a\"}",
		"the same key apart":      `{"a":{"path":1},"b":{"PATH":2}}`,
		"digits and punctuation":  `{"a-b_c.d":1,"A-B_C.E":2}`,
		"an escaped quote":        `{"path":"a\"b"}`,
		"an escaped backslash u":  `{"path":"\\u0000"}`,
	} {
		if d := p.Decide(call(a, "files", "read", args)); d.Effect != Allow {
			t.Errorf("%s: %+v", name, d)
		}
	}
	if d := p.Decide(call(a, "files", "read", `{"path":"/etc/hosts"}`)); d.Rule != "no-etc" {
		t.Errorf("%+v", d)
	}
}

func TestReasonsDoNotCarryControlCharacters(t *testing.T) {
	p := mustParse(t, example)
	d := p.Decide(call(finance(), "files", "evil\x1b[2J\x07", `{}`))
	if strings.ContainsAny(d.Reason, "\x1b\x07") {
		t.Errorf("%q", d.Reason)
	}
	in := call(finance(), "db", "query", `{}`)
	in.Claims = &token.Claims{Scopes: []string{"files:read_*\x1b[31m"}}
	if d := p.Decide(in); strings.ContainsRune(d.Reason, 0x1b) {
		t.Errorf("%q", d.Reason)
	}
}

func TestARuleCannotRunAway(t *testing.T) {
	p := mustParse(t, `
[[role]]
name = "r"
allow = ["s:*"]
[[rule]]
name = "loop"
when = 'call.args.xs.all(a, call.args.xs.all(b, call.args.xs.all(c, call.args.xs.all(d, a + b + c + d >= 0))))'
effect = "deny"
`)
	a := &agents.Agent{Name: "x", Owner: "o", Roles: []string{"r"}}
	xs := make([]string, 120)
	for i := range xs {
		xs[i] = fmt.Sprint(i)
	}
	start := time.Now()
	d := p.Decide(call(a, "s", "t", `{"xs":[`+strings.Join(xs, ",")+`]}`))
	if time.Since(start) > 5*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
	if d.Effect != Deny || len(d.Failed) != 1 {
		t.Errorf("a rule over its cost limit did not fail closed: %+v", d)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(example)
	f.Add(`[[rule]]
name="a"
when="true"
effect="deny"`)
	f.Fuzz(func(t *testing.T, s string) {
		p, err := Parse([]byte(s))
		if err != nil {
			return
		}
		a := &agents.Agent{Name: "x", Owner: "o", Roles: p.RoleNames()}
		d := p.Decide(call(a, "s", "t", `{}`))
		if d.Effect != Allow && d.Effect != Deny && d.Effect != Ask {
			t.Fatalf("%+v", d)
		}
		norm, err := p.Normal()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(norm); err != nil {
			t.Fatalf("the normal form does not reparse: %v\n%s", err, norm)
		}
	})
}

// FuzzDecide feeds a policy whose rules read arguments, attributes and scores
// whatever a call carries: any server, tool, arguments, attribute, scope list
// and risk. A decision is always one of the three, a call whose arguments are
// ambiguous is refused as a bad request, and an allow never has a reason to
// have skipped a deny.
func FuzzDecide(f *testing.F) {
	f.Add("mail", "send_email", `{"to":"a@example.com"}`, "prod", "files:read_*", 10)
	f.Add("db", "delete_rows", `{"to":1,"to":2}`, "staging", "", 99)
	f.Add("\x00", "t‮", `{"to":"\ud800"}`, "", "*:*", -5)
	f.Add("s", "t", `[[[[[[[[[[`, "x", "a:b", 1<<40)
	p, err := Parse([]byte(example))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, server, tool, args, env, scope string, score int) {
		a := &agents.Agent{Name: "ops-agent", Owner: "bob", Roles: []string{"ops", "finance-reader"}, Attrs: map[string]string{"env": env}}
		in := call(a, server, tool, args)
		in.Risk = Risk{Score: score}
		in.Claims = &token.Claims{Scopes: []string{scope}, Iat: now.Unix(), Exp: now.Add(time.Minute).Unix()}
		d := p.Decide(in)
		if d.Effect != Allow && d.Effect != Deny && d.Effect != Ask {
			t.Fatalf("%+v", d)
		}
		if d.Step == "" || d.Reason == "" {
			t.Fatalf("a decision that does not say why: %+v", d)
		}
		if strings.ContainsAny(d.Reason, "\x1b\x00‮") {
			t.Fatalf("a reason that carries what the caller sent raw: %q", d.Reason)
		}
		// The same call decides the same.
		if again := p.Decide(in); again.Effect != d.Effect || again.Step != d.Step {
			t.Fatalf("%+v then %+v", d, again)
		}
	})
}

func TestCleanWritesOutEveryUnseenCharacter(t *testing.T) {
	for _, r := range []rune{
		0, 0x1b, '\r', 0x7f, 0x85, 0xa0, 0x2028, 0x2029, 0xfeff,
		0x200b, 0x200f, 0x202a, 0x202e, 0x2066, 0x2069,
		0x2800, 0x1d159, 0x3164, 0xfe0f, 0xe0041, 0xe000, 0x378,
	} {
		out := Clean("a" + string(r) + "b")
		if !strings.HasPrefix(out, `a\u`) || !strings.HasSuffix(out, "b") {
			t.Errorf("U+%04X: %q", r, out)
		}
	}
	if got := Clean("fs:read\u00e9\u65e5"); got != "fs:read\u00e9\u65e5" {
		t.Errorf("Clean changed what is visible: %q", got)
	}
}
