package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Vasant18/veil/controlplane/authz"
)

// authorizeRequiring is an authorize call by a data plane that wants a person
// to approve.
func (s *shield) authorizeRequiring(t *testing.T, tok, server, tool, args string) Answer {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"server": server, "tool": tool, "token": tok, "args": json.RawMessage(args), "require_approval": true})
	code, out := call(t, s.Server, planeToken, "POST", "/v1/plane/authorize", string(b))
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, out)
	}
	var a Answer
	if err := json.Unmarshal([]byte(out), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestADataPlaneCanRequireAPerson(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)

	if a := s.authorize(t, planeToken, tok, "db", "query", `{"q":1}`); a.Effect != authz.Allow {
		t.Fatalf("without the field: %+v", a)
	}
	a := s.authorizeRequiring(t, tok, "db", "query", `{"q":1}`)
	if a.Effect != authz.Ask || a.Step != authz.StepPlaneAsk || a.Approval == "" || a.ExpiresMs == 0 || a.Rule != "" {
		t.Fatalf("%+v", a)
	}
	if d := s.lastDecision(t); !d.RequireApproval || d.Decision != authz.Ask || d.Step != authz.StepPlaneAsk || d.Approval != a.Approval {
		t.Errorf("the log: %+v", d)
	}
	if code, out := s.vote(t, carolToken, a.Approval, "approve", ""); code != http.StatusOK {
		t.Fatalf("%d %s", code, out)
	}
	b := s.authorizeRequiring(t, tok, "db", "query", `{"q":1}`)
	if b.Effect != authz.Allow || b.Step != authz.StepApproved || b.Approval != a.Approval {
		t.Fatalf("an approved call: %+v", b)
	}
	if d := s.lastDecision(t); !d.RequireApproval || d.Step != authz.StepApproved {
		t.Errorf("the log: %+v", d)
	}
	// Spent: the next one needs a person again.
	if c := s.authorizeRequiring(t, tok, "db", "query", `{"q":1}`); c.Effect != authz.Ask || c.Approval == a.Approval {
		t.Errorf("after it was spent: %+v", c)
	}
	if err := s.verify(t); err != nil {
		t.Errorf("the log does not verify: %v", err)
	}
}

func TestRequiringAPersonNeverMakesADecisionLooser(t *testing.T) {
	s := startShield(t)
	tok, _ := s.token(t, nil)
	same := func(name, tk, server, tool, args string) {
		t.Helper()
		plain := s.authorize(t, planeToken, tk, server, tool, args)
		required := s.authorizeRequiring(t, tk, server, tool, args)
		if required.Effect != plain.Effect || required.Step != plain.Step || required.Approval != plain.Approval {
			t.Errorf("%s: %+v became %+v", name, plain, required)
		}
	}
	same("no policy", tok, "db", "query", `{}`)
	s.policy(t, financePolicy)
	same("no permission", tok, "payments", "transfer", `{}`)
	same("bad token", "v1.not.atoken", "db", "query", `{}`)
	same("anonymous refused", "", "db", "query", `{}`)
	same("already asked", tok, "mail", "send_email", outside)

	// A person's no stands, whether or not the plane asks for one.
	a := s.authorizeRequiring(t, tok, "db", "query", `{"q":2}`)
	s.vote(t, carolToken, a.Approval, "deny", "no")
	if b := s.authorizeRequiring(t, tok, "db", "query", `{"q":2}`); b.Effect != authz.Deny || b.Step != authz.StepDenied {
		t.Errorf("after a denial: %+v", b)
	}
}

func TestRequiringAPersonOverridesAnAllowRule(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy+`
[[rule]]
name = "queries-are-fine"
when = 'call.tool == "query"'
effect = "allow"
`)
	tok, _ := s.token(t, nil)
	if a := s.authorizeRequiring(t, tok, "db", "query", `{}`); a.Effect != authz.Ask || a.Step != authz.StepPlaneAsk {
		t.Errorf("%+v", a)
	}
}

func TestRequiringAPersonRefusesAnUnregisteredCaller(t *testing.T) {
	s := startShield(t)
	s.policy(t, strings.Replace(financePolicy, `anonymous = "deny"`, `anonymous = "allow-and-log"`, 1))
	// There is no agent to bind an approval to, so it cannot be asked.
	a := s.authorizeRequiring(t, "", "files", "read_file", `{}`)
	if a.Effect != authz.Deny || a.Step != authz.StepPlaneAsk || a.Approval != "" {
		t.Errorf("%+v", a)
	}
}

func TestARequiredApprovalStillNeedsEverythingShown(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	a := s.authorizeRequiring(t, tok, "db", "query", `{"password":"x"}`)
	if a.Effect != authz.Deny || a.Step != authz.StepUnshowable {
		t.Errorf("%+v", a)
	}
}

func TestTheDryRunKeepsWhatTheDataPlaneRequired(t *testing.T) {
	s := startShield(t)
	s.srv.SetRecordArgs(true)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	s.authorizeRequiring(t, tok, "db", "query", `{}`)
	code, out := call(t, s.Server, adminToken, "POST", "/v1/authz/dryrun?since_ms=0", financePolicy)
	var rep authz.Report
	if code != http.StatusOK || json.Unmarshal([]byte(out), &rep) != nil {
		t.Fatalf("%d %s", code, out)
	}
	if rep.Checked != 1 || rep.Unchanged != 1 {
		t.Errorf("the same policy changes nothing: %s", out)
	}
}
