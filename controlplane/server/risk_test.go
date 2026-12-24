package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/veil/controlplane/authz"
	"github.com/Vasant18/veil/controlplane/risk"
	"github.com/Vasant18/veil/controlplane/token"
)

const riskPolicy = `
[[role]]
name = "finance-reader"
allow = ["db:query", "files:read_*"]

[risk]
ask_above = 30
deny_above = 50
`

func (s *shield) lastDecision(t *testing.T) decisionBody {
	t.Helper()
	recs := s.log(t).Records
	for i := len(recs) - 1; i >= 0; i-- {
		if recs[i].Kind == "decision" {
			var b decisionBody
			json.Unmarshal([]byte(recs[i].Body), &b)
			return b
		}
	}
	t.Fatal("no decision in the log")
	return decisionBody{}
}

func (s *shield) riskOf(t *testing.T, agent string) risk.Score {
	t.Helper()
	code, out := call(t, s.Server, adminToken, "GET", "/v1/agents/"+agent+"/risk", "")
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, out)
	}
	var sc risk.Score
	if err := json.Unmarshal([]byte(out), &sc); err != nil {
		t.Fatal(err)
	}
	return sc
}

func TestTheFirstCallToAToolIsRiskierThanTheNext(t *testing.T) {
	s := startShield(t)
	s.policy(t, riskPolicy)
	tok, _ := s.token(t, nil)
	s.authorize(t, planeToken, tok, "db", "query", `{}`)
	if b := s.lastDecision(t); b.Factors["first_use"] != 10 || b.Risk != 10 {
		t.Errorf("%+v", b)
	}
	s.authorize(t, planeToken, tok, "db", "query", `{}`)
	if b := s.lastDecision(t); b.Factors["first_use"] != 0 || b.Risk != 0 {
		t.Errorf("%+v", b)
	}
	s.authorize(t, planeToken, tok, "files", "read_file", `{}`)
	if b := s.lastDecision(t); b.Factors["first_use"] != 10 {
		t.Errorf("a different tool: %+v", b)
	}
}

func TestRefusedCallsRaiseRiskUntilTheAgentIsAskedAboutAndThenRefused(t *testing.T) {
	s := startShield(t)
	s.policy(t, riskPolicy)
	tok, _ := s.token(t, func(r *token.LoginRequest) { r.TTLSeconds = 900 })
	s.authorize(t, planeToken, tok, "db", "query", `{}`) // a known tool now
	for i := 0; i < 10; i++ {
		s.advance(15 * time.Second) // slowly enough that the rate stays unremarkable
		if a := s.authorize(t, planeToken, tok, "files", "write_file", `{}`); a.Step != authz.StepScope {
			t.Fatalf("%+v", a)
		}
	}
	s.advance(15 * time.Second)
	sc := s.riskOf(t, "finance-agent")
	if sc.Factors["denied"] != 30 || sc.Total != 30 {
		t.Fatalf("%+v", sc)
	}
	// At the ask limit a call the roles allow is asked about.
	a := s.authorize(t, planeToken, tok, "db", "query", `{}`)
	if a.Effect != authz.Ask || a.Step != authz.StepRiskAsk {
		t.Errorf("%+v", a)
	}
	if b := s.lastDecision(t); b.Risk != 30 || b.Factors["denied"] != 30 {
		t.Errorf("the decision does not say why: %+v", b)
	}
	// At the deny limit it is refused.
	call(t, s.Server, adminToken, "POST", "/v1/agents/finance-agent", `{"owner":"alice","roles":["finance-reader"],"attrs":{"tier":"untrusted"}}`)
	a = s.authorize(t, planeToken, tok, "db", "query", `{}`)
	if a.Effect != authz.Deny || a.Step != authz.StepRiskDeny {
		t.Errorf("%+v", a)
	}
	before := s.riskOf(t, "finance-agent").Total
	// Asking again and again, refused for its risk each time, does not raise it.
	for i := 0; i < 20; i++ {
		s.advance(15 * time.Second)
		if a := s.authorize(t, planeToken, tok, "db", "query", `{}`); a.Step != authz.StepRiskDeny {
			t.Fatalf("%+v", a)
		}
	}
	if after := s.riskOf(t, "finance-agent").Total; after != before {
		t.Errorf("refusals for risk raised it from %d to %d", before, after)
	}
	// After the hour the old refusals count for nothing: only the tier is left.
	s.advance(61 * time.Minute)
	if sc := s.riskOf(t, "finance-agent"); sc.Factors["denied"] != 0 || sc.Total != 20 {
		t.Errorf("%+v", sc)
	}
	tok2, _ := s.token(t, nil)
	if a := s.authorize(t, planeToken, tok2, "db", "query", `{}`); a.Effect != authz.Allow {
		t.Errorf("an agent that has been quiet for an hour: %+v", a)
	}
}

func TestFindingsInAnAgentsTrafficRaiseItsRisk(t *testing.T) {
	s := startShield(t)
	s.policy(t, riskPolicy)
	tok, _ := s.token(t, nil)
	audit := strings.Join([]string{
		`{"kind":"mcp","action":"redacted","agent":"finance-agent","findings":[{"category":"secret","count":2}]}`,
		`{"kind":"mcp","action":"forwarded","agent":"finance-agent","findings":[{"category":"injection","count":1}]}`,
		`{"kind":"mcp","action":"redacted","agent":"someone-else","findings":[{"category":"secret","count":9}]}`,
	}, "\n")
	if code, out := call(t, s.Server, planeToken, "POST", "/v1/plane/audit", audit); code != http.StatusAccepted {
		t.Fatalf("%d %s", code, out)
	}
	sc := s.riskOf(t, "finance-agent")
	if sc.Factors["findings"] != 15 {
		t.Errorf("%+v", sc)
	}
	s.authorize(t, planeToken, tok, "db", "query", `{}`)
	if b := s.lastDecision(t); b.Factors["findings"] != 15 {
		t.Errorf("%+v", b)
	}
}

func TestABurstOfCallsRaisesRisk(t *testing.T) {
	s := startShield(t)
	s.policy(t, riskPolicy)
	tok, _ := s.token(t, nil)
	for i := 0; i < 25; i++ {
		s.authorize(t, planeToken, tok, "db", "query", `{}`)
	}
	sc := s.riskOf(t, "finance-agent")
	if sc.Factors["rate"] == 0 || sc.Factors["rate"] > 20 {
		t.Errorf("%+v", sc)
	}
	if !strings.Contains(strings.Join(sc.Why, " "), "calls in the last minute") {
		t.Errorf("%v", sc.Why)
	}
	// A minute later, with the burst behind it, it has eased.
	s.advance(2 * time.Minute)
	if sc := s.riskOf(t, "finance-agent"); sc.Factors["rate"] != 0 {
		t.Errorf("%+v", sc)
	}
}

func TestRulesAndWeightsCanUseTheScore(t *testing.T) {
	s := startShield(t)
	s.policy(t, `
[[role]]
name = "finance-reader"
allow = ["db:query", "files:read_*"]

[[rule]]
name = "after-refusals"
when = 'risk.factors.denied >= 6'
effect = "ask"

[[rule]]
name = "any-risk"
when = 'risk.score >= 100'
effect = "deny"

[risk.weights]
denied = 6
`)
	tok, _ := s.token(t, nil)
	if a := s.authorize(t, planeToken, tok, "db", "query", `{}`); a.Effect != authz.Allow {
		t.Fatalf("%+v", a)
	}
	for i := 0; i < 5; i++ {
		s.authorize(t, planeToken, tok, "files", "write_file", `{}`)
	}
	// Five refusals are 15 points, capped at the policy's 6.
	if sc := s.riskOf(t, "finance-agent"); sc.Factors["denied"] != 6 {
		t.Fatalf("%+v", sc)
	}
	if a := s.authorize(t, planeToken, tok, "db", "query", `{}`); a.Effect != authz.Ask || a.Rule != "after-refusals" {
		t.Errorf("%+v", a)
	}
}

func TestOnlyTheAdminReadsAnAgentsRisk(t *testing.T) {
	s := startShield(t)
	if code, _ := call(t, s.Server, planeToken, "GET", "/v1/agents/finance-agent/risk", ""); code != http.StatusUnauthorized {
		t.Errorf("%d", code)
	}
	if code, _ := call(t, s.Server, adminToken, "GET", "/v1/agents/nobody/risk", ""); code != http.StatusNotFound {
		t.Errorf("%d", code)
	}
	sc := s.riskOf(t, "finance-agent")
	if sc.Total != 0 || len(sc.Factors) != 5 {
		t.Errorf("%+v", sc)
	}
}

func TestRefusalsForRiskDoNotFeedBackIntoRisk(t *testing.T) {
	s := startShield(t)
	s.policy(t, `
[[role]]
name = "finance-reader"
allow = ["db:query"]

[risk]
deny_above = 12

[risk.weights]
denied = 100
`)
	tok, _ := s.token(t, func(r *token.LoginRequest) { r.TTLSeconds = 900 })
	s.authorize(t, planeToken, tok, "db", "query", `{}`)
	for i := 0; i < 4; i++ {
		s.advance(15 * time.Second)
		if a := s.authorize(t, planeToken, tok, "files", "write_file", `{}`); a.Step != authz.StepScope {
			t.Fatalf("%+v", a)
		}
	}
	if sc := s.riskOf(t, "finance-agent"); sc.Total != 12 {
		t.Fatalf("%+v", sc)
	}
	for i := 0; i < 20; i++ {
		s.advance(15 * time.Second)
		if a := s.authorize(t, planeToken, tok, "db", "query", `{}`); a.Step != authz.StepRiskDeny {
			t.Fatalf("%+v", a)
		}
	}
	if sc := s.riskOf(t, "finance-agent"); sc.Total != 12 {
		t.Errorf("twenty refusals for risk moved the score to %d", sc.Total)
	}
}
