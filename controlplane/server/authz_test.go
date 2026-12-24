package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Vasant18/veil/controlplane/authz"
	"github.com/Vasant18/veil/controlplane/token"
)

const financePolicy = `
anonymous = "deny"

[[role]]
name = "finance-reader"
allow = ["files:read_*", "files:list_*", "db:query"]
ask   = ["mail:send_email"]

[[rule]]
name   = "no-deletes-in-prod"
when   = 'call.tool.startsWith("delete") && has(agent.attrs.env) && agent.attrs.env == "prod"'
effect = "deny"

[[rule]]
name   = "external-mail"
when   = 'call.tool == "send_email" && !call.args.to.endsWith("@example.com")'
effect = "ask"
`

func (s *shield) policy(t *testing.T, text string) {
	t.Helper()
	if code, out := call(t, s.Server, adminToken, "POST", "/v1/authz/policies?activate=1", text); code != http.StatusCreated {
		t.Fatalf("policy: %d %s", code, out)
	}
}

func (s *shield) authorize(t *testing.T, planeTok, tok, server, tool, args string) Answer {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"server": server, "tool": tool, "token": tok, "args": json.RawMessage(args)})
	code, out := call(t, s.Server, planeTok, "POST", "/v1/plane/authorize", string(b))
	if code != http.StatusOK {
		t.Fatalf("authorize: %d %s", code, out)
	}
	var a Answer
	if err := json.Unmarshal([]byte(out), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestOneCallThroughTheWholeWay(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	call(t, s.Server, adminToken, "POST", "/v1/agents/finance-agent", `{"owner":"alice","roles":["finance-reader"],"attrs":{"env":"prod"}}`)
	tok, _ := s.token(t, nil)

	for _, c := range []struct {
		server, tool, args string
		decision, step     string
	}{
		{"files", "read_file", `{"path":"reports/q3.pdf"}`, authz.Allow, authz.StepAllowed},
		{"db", "query", `{"sql":"select 1"}`, authz.Allow, authz.StepAllowed},
		{"mail", "send_email", `{"to":"x@other.com"}`, authz.Ask, authz.StepAskRule},
		{"mail", "send_email", `{"to":"a@example.com"}`, authz.Ask, authz.StepAskRole},
		{"db", "delete_rows", `{"table":"customers"}`, authz.Deny, authz.StepDenyRule},
		{"files", "write_file", `{}`, authz.Deny, authz.StepScope},
	} {
		a := s.authorize(t, planeToken, tok, c.server, c.tool, c.args)
		if a.Effect != c.decision || a.Step != c.step || a.Agent != "finance-agent" || a.Reason == "" {
			t.Errorf("%s:%s %s: %+v", c.server, c.tool, c.args, a)
		}
	}
}

func TestOnlyADataPlaneAsksAndOnlyTheAdminWritesPolicy(t *testing.T) {
	s := startShield(t)
	for _, c := range []struct{ token, method, path string }{
		{"", "POST", "/v1/plane/authorize"},
		{adminToken, "POST", "/v1/plane/authorize"},
		{planeToken, "POST", "/v1/authz/policies"},
		{planeToken, "GET", "/v1/authz/policies"},
		{planeToken, "POST", "/v1/authz/explain"},
		{planeToken, "GET", "/v1/agents/unknown"},
		{planeToken, "POST", "/v1/authz/policies/1/activate"},
	} {
		if code, _ := call(t, s.Server, c.token, c.method, c.path, "{}"); code != http.StatusUnauthorized {
			t.Errorf("%s %s with %q: %d", c.method, c.path, c.token, code)
		}
	}
}

func TestEveryCallIsRefusedUntilAPolicyIsActive(t *testing.T) {
	s := startShield(t)
	tok, _ := s.token(t, nil)
	a := s.authorize(t, planeToken, tok, "files", "read_file", `{}`)
	if a.Effect != authz.Deny || a.Step != authz.StepNoPolicy {
		t.Errorf("%+v", a)
	}
	a = s.authorize(t, planeToken, "", "files", "read_file", `{}`)
	if a.Effect != authz.Deny || a.Step != authz.StepNoPolicy {
		t.Errorf("a call with no token: %+v", a)
	}
}

func TestACallThatComesWithoutATokenIsDeniedOrAllowedByPolicyAndNoted(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	for i := 0; i < 3; i++ {
		a := s.authorize(t, planeToken, "", "files", "read_file", `{}`)
		if a.Effect != authz.Deny || a.Step != authz.StepAnonymous {
			t.Fatalf("%+v", a)
		}
	}
	s.authorize(t, ciToken, "", "db", "query\x1b[2J", `{}`)
	code, out := call(t, s.Server, adminToken, "GET", "/v1/agents/unknown", "")
	var list []struct {
		Plane, Server, Tool string
		Calls               int
	}
	if code != 200 || json.Unmarshal([]byte(out), &list) != nil || len(list) != 2 {
		t.Fatalf("%d %s", code, out)
	}
	for _, u := range list {
		if strings.ContainsRune(u.Tool, 0x1b) {
			t.Errorf("a control character reached the list: %q", u.Tool)
		}
		if u.Plane == "laptop" && u.Calls != 3 {
			t.Errorf("%+v", u)
		}
	}
	// Letting unregistered callers through while they are found.
	s.policy(t, strings.Replace(financePolicy, `anonymous = "deny"`, `anonymous = "allow-and-log"`, 1))
	a := s.authorize(t, planeToken, "", "files", "read_file", `{}`)
	if a.Effect != authz.Allow || a.Step != authz.StepAnonymous {
		t.Errorf("%+v", a)
	}
}

func TestABadTokenIsRefusedWhateverThePolicyLetsAnonymousCallersDo(t *testing.T) {
	s := startShield(t)
	s.policy(t, strings.Replace(financePolicy, `anonymous = "deny"`, `anonymous = "allow-and-log"`, 1))
	tok, jti := s.token(t, nil)
	if a := s.authorize(t, planeToken, tok, "files", "read_file", `{}`); a.Effect != authz.Allow {
		t.Fatalf("%+v", a)
	}
	call(t, s.Server, adminToken, "POST", "/v1/tokens/"+jti+"/revoke", "")
	a := s.authorize(t, planeToken, tok, "files", "read_file", `{}`)
	if a.Effect != authz.Deny || a.Step != authz.StepBadToken || !strings.Contains(a.Reason, "revoked") {
		t.Errorf("a revoked token: %+v", a)
	}
	a = s.authorize(t, planeToken, "garbage", "files", "read_file", `{}`)
	if a.Effect != authz.Deny || a.Step != authz.StepBadToken {
		t.Errorf("a token that is not one: %+v", a)
	}
	// A token for the other plane.
	scoped, _ := s.token(t, func(r *token.LoginRequest) { r.Aud = []string{"ci"} })
	if a := s.authorize(t, planeToken, scoped, "files", "read_file", `{}`); a.Step != authz.StepBadToken {
		t.Errorf("a token for another plane: %+v", a)
	}
	if a := s.authorize(t, ciToken, scoped, "files", "read_file", `{}`); a.Effect != authz.Allow {
		t.Errorf("a token for this plane: %+v", a)
	}
}

func TestPolicyAndRoleChangesTakeEffectAtOnce(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	if a := s.authorize(t, planeToken, tok, "db", "query", `{}`); a.Effect != authz.Allow {
		t.Fatalf("%+v", a)
	}
	// A stricter policy.
	s.policy(t, strings.Replace(financePolicy, `"db:query"`, `"db:nothing"`, 1))
	if a := s.authorize(t, planeToken, tok, "db", "query", `{}`); a.Effect != authz.Deny || a.Step != authz.StepScope {
		t.Errorf("a new policy did not apply at once: %+v", a)
	}
	// Going back to the earlier version.
	if code, out := call(t, s.Server, adminToken, "POST", "/v1/authz/policies/1/activate", ""); code != 200 {
		t.Fatalf("%d %s", code, out)
	}
	if a := s.authorize(t, planeToken, tok, "db", "query", `{}`); a.Effect != authz.Allow {
		t.Errorf("%+v", a)
	}
	// Taking the role away from the agent stops the token's calls, though the
	// token was made while it had the role.
	call(t, s.Server, adminToken, "POST", "/v1/agents/finance-agent", `{"owner":"alice","roles":[]}`)
	if a := s.authorize(t, planeToken, tok, "db", "query", `{}`); a.Effect != authz.Deny {
		t.Errorf("a removed role still allows: %+v", a)
	}
}

func TestATokenIsNarrowedByItsScopes(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, func(r *token.LoginRequest) { r.Scopes = []string{"files:read_*"} })
	if a := s.authorize(t, planeToken, tok, "files", "read_file", `{}`); a.Effect != authz.Allow {
		t.Errorf("%+v", a)
	}
	if a := s.authorize(t, planeToken, tok, "db", "query", `{}`); a.Effect != authz.Deny || a.Step != authz.StepScope || !strings.Contains(a.Reason, "scopes") {
		t.Errorf("a call outside the token's scopes: %+v", a)
	}
}

func TestPolicyRoutes(t *testing.T) {
	s := startShield(t)
	code, out := call(t, s.Server, adminToken, "POST", "/v1/authz/policies", "[[rule]]\nname='a b'\nwhen='x'\neffect='boom'\n")
	if code != http.StatusBadRequest || !strings.Contains(out, "effect") {
		t.Errorf("a bad policy: %d %s", code, out)
	}
	if code, out = call(t, s.Server, adminToken, "POST", "/v1/authz/policies?note=first", financePolicy); code != http.StatusCreated || !strings.Contains(out, `"active":false`) {
		t.Fatalf("%d %s", code, out)
	}
	if code, _ = call(t, s.Server, adminToken, "GET", "/v1/authz/policies/active", ""); code != http.StatusNotFound {
		t.Errorf("active before any is: %d", code)
	}
	// The same policy written another way is the same version.
	code, out = call(t, s.Server, adminToken, "POST", "/v1/authz/policies", "# a comment\n"+financePolicy)
	if code != http.StatusCreated || !strings.Contains(out, `"version":1`) {
		t.Errorf("a repeat: %d %s", code, out)
	}
	if code, _ = call(t, s.Server, adminToken, "POST", "/v1/authz/policies/1/activate", ""); code != 200 {
		t.Errorf("activate: %d", code)
	}
	if code, _ = call(t, s.Server, adminToken, "POST", "/v1/authz/policies/9/activate", ""); code != http.StatusNotFound {
		t.Errorf("activate a missing one: %d", code)
	}
	if code, _ = call(t, s.Server, adminToken, "POST", "/v1/authz/policies/x/activate", ""); code != http.StatusBadRequest {
		t.Errorf("activate a bad version: %d", code)
	}
	code, out = call(t, s.Server, adminToken, "GET", "/v1/authz/policies", "")
	if code != 200 || !strings.Contains(out, `"active":true`) || strings.Contains(out, "body") {
		t.Errorf("%d %s", code, out)
	}
	if code, out = call(t, s.Server, adminToken, "GET", "/v1/authz/policies/active", ""); code != 200 || !strings.Contains(out, "finance-reader") {
		t.Errorf("%d %s", code, out)
	}
}

func TestExplainAnswersWithoutATokenOrARecord(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	ask := func(body string) Answer {
		code, out := call(t, s.Server, adminToken, "POST", "/v1/authz/explain", body)
		if code != 200 {
			t.Fatalf("%d %s", code, out)
		}
		var a Answer
		json.Unmarshal([]byte(out), &a)
		return a
	}
	if a := ask(`{"agent":"finance-agent","server":"db","tool":"query","args":{}}`); a.Effect != authz.Allow {
		t.Errorf("%+v", a)
	}
	if a := ask(`{"agent":"finance-agent","server":"db","tool":"query","scopes":["files:*"]}`); a.Effect != authz.Deny {
		t.Errorf("%+v", a)
	}
	stricter := strings.Replace(financePolicy, `"db:query"`, `"db:nothing"`, 1)
	call(t, s.Server, adminToken, "POST", "/v1/authz/policies", stricter)
	if a := ask(`{"agent":"finance-agent","server":"db","tool":"query","policy":"2"}`); a.Effect != authz.Deny {
		t.Errorf("the other version: %+v", a)
	}
	if code, _ := call(t, s.Server, adminToken, "POST", "/v1/authz/explain", `{"agent":"nobody","server":"a","tool":"b"}`); code != http.StatusNotFound {
		t.Errorf("an unknown agent: %d", code)
	}
}

func TestAuthorizeChecksItsInput(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	for name, body := range map[string]string{
		"no tool":      `{"server":"files"}`,
		"no server":    `{"tool":"read_file"}`,
		"long tool":    fmt.Sprintf(`{"server":"files","tool":%q}`, strings.Repeat("t", 200)),
		"unknown":      `{"server":"a","tool":"b","extra":1}`,
		"not json":     `nope`,
		"args too big": fmt.Sprintf(`{"server":"files","tool":"t","args":{"x":%q}}`, strings.Repeat("a", maxCallArgs)),
	} {
		if code, _ := call(t, s.Server, planeToken, "POST", "/v1/plane/authorize", body); code != http.StatusBadRequest && code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s: %d", name, code)
		}
	}
	tok, _ := s.token(t, nil)
	// Arguments that are not an object still get an answer.
	if a := s.authorize(t, planeToken, tok, "files", "read_file", `"nope"`); a.Effect != authz.Allow {
		t.Errorf("a string for arguments: %+v", a)
	}
	if code, _ := call(t, s.Server, planeToken, "POST", "/v1/plane/authorize", fmt.Sprintf(`{"server":"files","tool":"read_file","token":%q}`, tok)); code != 200 {
		t.Errorf("no arguments at all: %d", code)
	}
}

func TestAnActivationDuringALoadDoesNotLeaveTheOldPolicyInTheCache(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	ctx := t.Context()
	if _, v, err := s.srv.activeAuthz(ctx); err != nil || v != 1 {
		t.Fatalf("%v %d", err, v)
	}
	s.policy(t, strings.Replace(financePolicy, `"db:query"`, `"db:q2"`, 1))
	if _, v, err := s.srv.activeAuthz(ctx); err != nil || v != 2 {
		t.Fatalf("the cache kept the old policy: %v %d", err, v)
	}
	// The generation rule: a load that began before a clear must not fill the cache.
	c := &s.srv.authzCache
	c.mu.Lock()
	gen := c.gen
	c.mu.Unlock()
	c.clear()
	c.mu.Lock()
	stale := c.gen == gen
	c.mu.Unlock()
	if stale {
		t.Error("clear does not move the generation")
	}
}
