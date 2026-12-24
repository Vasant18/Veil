package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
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
	s.authorize(t, planeToken, tok, "db", "query", `{}`) // laptop now serves finance-agent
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

func TestADataPlaneCannotMoveAnAgentsRiskThatItDoesNotServe(t *testing.T) {
	s := startShield(t)
	s.policy(t, riskPolicy)
	tok, _ := s.token(t, nil)
	s.authorize(t, planeToken, tok, "db", "query", `{}`) // laptop serves finance-agent; ci does not
	line := `{"kind":"mcp","action":"redacted","agent":"finance-agent","findings":[{"category":"secret","count":50}]}`
	if code, out := call(t, s.Server, ciToken, "POST", "/v1/plane/audit", line); code != http.StatusAccepted {
		t.Fatalf("%d %s", code, out)
	}
	if sc := s.riskOf(t, "finance-agent"); sc.Factors["findings"] != 0 {
		t.Errorf("another plane's lines raised the score: %+v", sc)
	}
	// The admin sees the claim.
	if code, _ := call(t, s.Server, planeToken, "GET", "/v1/audit/claimed-agents", ""); code != http.StatusUnauthorized {
		t.Errorf("a plane read the claims: %d", code)
	}
	code, out := call(t, s.Server, adminToken, "GET", "/v1/audit/claimed-agents", "")
	var claims []struct {
		Plane, Agent string
		Lines        int
	}
	if code != 200 || json.Unmarshal([]byte(out), &claims) != nil || len(claims) != 1 || claims[0].Plane != "ci" || claims[0].Agent != "finance-agent" || claims[0].Lines != 1 {
		t.Fatalf("%d %s", code, out)
	}
	// The plane that serves the agent may name it, and a token for one plane
	// does not make an agent served by another.
	scoped, _ := s.token(t, func(r *token.LoginRequest) { r.Aud = []string{"laptop"} })
	if a := s.authorize(t, ciToken, scoped, "db", "query", `{}`); a.Step != authz.StepBadToken {
		t.Fatalf("%+v", a)
	}
	call(t, s.Server, ciToken, "POST", "/v1/plane/audit", line)
	if sc := s.riskOf(t, "finance-agent"); sc.Factors["findings"] != 0 {
		t.Errorf("a refused token made ci a plane that serves the agent: %+v", sc)
	}
	call(t, s.Server, planeToken, "POST", "/v1/plane/audit", line)
	if sc := s.riskOf(t, "finance-agent"); sc.Factors["findings"] != 30 {
		t.Errorf("%+v", sc)
	}
}

func TestHostileCountsInAuditLinesCannotMoveTheScore(t *testing.T) {
	s := startShield(t)
	s.policy(t, riskPolicy)
	tok, _ := s.token(t, nil)
	s.authorize(t, planeToken, tok, "db", "query", `{}`)
	hostile := strings.Join([]string{
		`{"action":"x","agent":"finance-agent","findings":[{"category":"secret","count":-100000}]}`,
		`{"action":"x","agent":"finance-agent","findings":[{"category":"secret","count":99999999999999}]}`,
		`{"action":"x","agent":"finance-agent","findings":[{"category":"secret","count":1.5}]}`,
		`{"action":"x","agent":"finance-agent","findings":[7,"x",null]}`,
	}, "\n")
	call(t, s.Server, planeToken, "POST", "/v1/plane/audit", hostile)
	if sc := s.riskOf(t, "finance-agent"); sc.Factors["findings"] != 0 || sc.Total != 0 {
		t.Errorf("%+v", sc)
	}
	// A real finding still counts beside them.
	call(t, s.Server, planeToken, "POST", "/v1/plane/audit", `{"action":"x","agent":"finance-agent","findings":[{"category":"secret","count":2}]}`)
	if sc := s.riskOf(t, "finance-agent"); sc.Factors["findings"] != 10 {
		t.Errorf("%+v", sc)
	}
}

// Many calls at once must see each other: only one is the first call to a tool,
// and the score of each reflects the calls decided before it.
func TestCallsAtTheSameTimeSeeEachOther(t *testing.T) {
	s := startShield(t)
	s.policy(t, riskPolicy)
	tok, _ := s.token(t, func(r *token.LoginRequest) { r.TTLSeconds = 900 })
	const rounds, parallel = 8, 12
	for round := 0; round < rounds; round++ {
		tool := fmt.Sprintf("read_%d", round)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < parallel; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				b, _ := json.Marshal(map[string]any{"server": "files", "tool": tool, "token": tok})
				if code, out := call(t, s.Server, planeToken, "POST", "/v1/plane/authorize", string(b)); code != http.StatusOK {
					t.Errorf("%d %s", code, out)
				}
			}()
		}
		close(start)
		wg.Wait()
	}
	first := map[string]int{}
	lastRate := -1
	total := 0
	for _, rec := range s.log(t).Records {
		if rec.Kind != "decision" {
			continue
		}
		var b decisionBody
		json.Unmarshal([]byte(rec.Body), &b)
		total++
		if b.Factors["first_use"] > 0 {
			first[b.Tool]++
		}
		// Calls are all in one minute, so each decision sees more calls than
		// the one before it, in the order they were logged.
		if b.Factors["rate"] < lastRate {
			t.Errorf("decision %d saw less activity (%d) than the one before it (%d)", rec.Seq, b.Factors["rate"], lastRate)
		}
		lastRate = b.Factors["rate"]
	}
	if total != rounds*parallel {
		t.Fatalf("%d decisions logged", total)
	}
	for round := 0; round < rounds; round++ {
		if n := first[fmt.Sprintf("read_%d", round)]; n != 1 {
			t.Errorf("read_%d was the first call to its tool for %d callers at once", round, n)
		}
	}
	if lastRate != 20 {
		t.Errorf("ninety-six calls in a minute earned a rate of %d, not the full 20", lastRate)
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
