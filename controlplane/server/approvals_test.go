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
	"github.com/Vasant18/veil/controlplane/store"
	"github.com/Vasant18/veil/controlplane/token"
)

const outside = `{"to":"x@other.com","subject":"q3"}`

func (s *shield) askForMail(t *testing.T, tok, args string) Answer {
	t.Helper()
	return s.authorize(t, planeToken, tok, "mail", "send_email", args)
}

func (s *shield) vote(t *testing.T, approver, id, kind, note string) (int, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"note": note})
	return call(t, s.Server, approver, "POST", "/v1/approvals/"+id+"/"+kind, string(body))
}

func (s *shield) approval(t *testing.T, id string) store.Approval {
	t.Helper()
	code, out := call(t, s.Server, adminToken, "GET", "/v1/approvals/"+id, "")
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, out)
	}
	var a store.Approval
	if err := json.Unmarshal([]byte(out), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func (s *shield) wait(t *testing.T, planeTok, id string, secs int) (int, map[string]any) {
	t.Helper()
	code, out := call(t, s.Server, planeTok, "GET", fmt.Sprintf("/v1/plane/approvals/%s?wait=%d", id, secs), "")
	var m map[string]any
	json.Unmarshal([]byte(out), &m)
	return code, m
}

func twoApprovers(t *testing.T, s *shield) {
	s.policy(t, strings.Replace(financePolicy, `anonymous = "deny"`, "anonymous = \"deny\"\napprovers = 2", 1))
}

func TestAnAskBecomesARequestBoundToTheCall(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	a := s.askForMail(t, tok, outside)
	if a.Effect != authz.Ask || a.Approval == "" || a.ExpiresMs == 0 || !strings.Contains(a.Reason, a.Approval) {
		t.Fatalf("%+v", a)
	}
	ap := s.approval(t, a.Approval)
	if ap.Agent != "finance-agent" || ap.Plane != "laptop" || ap.Server != "mail" || ap.Tool != "send_email" || ap.Status != store.ApprovalPending || ap.Need != 1 || ap.Rule != "external-mail" {
		t.Errorf("%+v", ap)
	}
	if ap.ArgsSHA256 != argsHash([]byte(outside)) || !strings.Contains(string(ap.Args), "x@other.com") {
		t.Errorf("an approver must see what they approve: %+v", ap)
	}
	// Asking again is the same request, and the log has it once.
	if b := s.askForMail(t, tok, ` {"subject":"q3", "to":"x@other.com"} `); b.Approval != a.Approval {
		t.Errorf("the same call asked twice made %s and %s", a.Approval, b.Approval)
	}
	n := 0
	for _, k := range s.kinds(t) {
		if k == "approval.request" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d requests logged", n)
	}
	// Approvers and the admin see it waiting; a plane or an agent does not list.
	for _, tk := range []string{carolToken, adminToken} {
		code, out := call(t, s.Server, tk, "GET", "/v1/approvals", "")
		if code != 200 || !strings.Contains(out, a.Approval) {
			t.Errorf("%d %s", code, out)
		}
	}
	for _, tk := range []string{planeToken, tok, ""} {
		if code, _ := call(t, s.Server, tk, "GET", "/v1/approvals", ""); code != http.StatusUnauthorized {
			t.Errorf("%q listed approvals: %d", tk, code)
		}
	}
}

func TestWaitingReportsAnApprovalAndOnlyDecidingTheCallAgainSpendsIt(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	a := s.askForMail(t, tok, outside)
	if code, m := s.wait(t, planeToken, a.Approval, 0); code != 200 || m["status"] != "pending" {
		t.Fatalf("%d %v", code, m)
	}
	if code, out := s.vote(t, carolToken, a.Approval, "approve", "looks fine"); code != 200 || !strings.Contains(out, `"approved"`) {
		t.Fatalf("%d %s", code, out)
	}
	// Any number of waits report it, and none spends it.
	for i := 0; i < 3; i++ {
		code, m := s.wait(t, planeToken, a.Approval, 0)
		if code != 200 || m["status"] != "approved" || m["approvers"] != "carol" {
			t.Fatalf("%d %v", code, m)
		}
	}
	// Deciding the call again spends it, once.
	b := s.askForMail(t, tok, outside)
	if b.Effect != authz.Allow || b.Step != authz.StepApproved {
		t.Fatalf("%+v", b)
	}
	if _, m := s.wait(t, planeToken, a.Approval, 0); m["status"] != "used" {
		t.Errorf("%v", m)
	}
	if c := s.askForMail(t, tok, outside); c.Effect != authz.Ask || c.Approval == a.Approval {
		t.Errorf("the same call went through on a spent approval: %+v", c)
	}
	got := strings.Join(s.kinds(t), " ")
	for _, want := range []string{"approval.request", "approval.approve", "approval.grant", "approval.use"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s in %s", want, got)
		}
	}
}

func TestAnApprovedCallRetriedAtOnceGoesThroughAndSpendsIt(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	a := s.askForMail(t, tok, outside)
	s.vote(t, carolToken, a.Approval, "approve", "")
	b := s.askForMail(t, tok, outside)
	if b.Effect != authz.Allow || b.Step != authz.StepApproved || b.Approval != a.Approval || !strings.Contains(b.Reason, "carol") || !strings.Contains(b.Reason, a.Approval) {
		t.Fatalf("%+v", b)
	}
	if got := s.lastDecision(t); got.Approval != a.Approval || got.Decision != "allow" {
		t.Errorf("%+v", got)
	}
	if _, m := s.wait(t, planeToken, a.Approval, 0); m["status"] != "used" {
		t.Errorf("spent by the retry, then by the wait: %v", m)
	}
	if c := s.askForMail(t, tok, outside); c.Effect != authz.Ask {
		t.Errorf("a second identical call went through: %+v", c)
	}
}

func TestAnApprovalCannotBeSpentOnADifferentCall(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	a := s.askForMail(t, tok, outside)
	s.vote(t, carolToken, a.Approval, "approve", "")
	for name, args := range map[string]string{
		"another recipient": `{"to":"y@other.com","subject":"q3"}`,
		"an added field":    `{"to":"x@other.com","subject":"q3","bcc":"z@other.com"}`,
		"a changed value":   `{"to":"x@other.com","subject":"q4"}`,
	} {
		b := s.askForMail(t, tok, args)
		if b.Effect != authz.Ask || b.Approval == a.Approval || b.Approval == "" {
			t.Errorf("%s: %+v", name, b)
		}
	}
	// Another agent's identical call is not covered either.
	call(t, s.Server, adminToken, "POST", "/v1/agents", `{"name":"ops-agent","owner":"bob","roles":["finance-reader"]}`)
	// The approval is still there for the call it was for.
	if b := s.askForMail(t, tok, outside); b.Effect != authz.Allow {
		t.Errorf("%+v", b)
	}
}

func TestADenialStopsTheCallUntilTheRequestRunsOut(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, func(r *token.LoginRequest) { r.TTLSeconds = 900 })
	a := s.askForMail(t, tok, outside)
	if code, out := s.vote(t, daveToken, a.Approval, "deny", "not to this address"); code != 200 {
		t.Fatalf("%d %s", code, out)
	}
	b := s.askForMail(t, tok, outside)
	if b.Effect != authz.Deny || b.Step != authz.StepDenied || !strings.Contains(b.Reason, "dave") || !strings.Contains(b.Reason, "not to this address") {
		t.Errorf("%+v", b)
	}
	if _, m := s.wait(t, planeToken, a.Approval, 0); m["status"] != "denied" || !strings.Contains(fmt.Sprint(m["note"]), "dave") {
		t.Errorf("%v", m)
	}
	// Asking over and over does not make new requests for someone to wear down.
	for i := 0; i < 5; i++ {
		s.askForMail(t, tok, outside)
	}
	if list := s.listApprovals(t, "all"); len(list) != 1 {
		t.Errorf("%d requests after repeated asks of a denied call", len(list))
	}
	// After the request has run out the call can be asked about afresh.
	s.advance(11 * time.Minute)
	if c := s.askForMail(t, tok, outside); c.Effect != authz.Ask || c.Approval == a.Approval {
		t.Errorf("%+v", c)
	}
}

func (s *shield) listApprovals(t *testing.T, status string) []store.Approval {
	t.Helper()
	code, out := call(t, s.Server, adminToken, "GET", "/v1/approvals?status="+status, "")
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, out)
	}
	var list []store.Approval
	json.Unmarshal([]byte(out), &list)
	return list
}

func TestAnApprovalNobodyUsedRunsOut(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, func(r *token.LoginRequest) { r.TTLSeconds = 900 })
	a := s.askForMail(t, tok, outside)
	s.vote(t, carolToken, a.Approval, "approve", "")
	s.advance(10 * time.Minute)
	if code, m := s.wait(t, planeToken, a.Approval, 0); code != 200 || m["status"] != "expired" {
		t.Errorf("%d %v", code, m)
	}
	if b := s.askForMail(t, tok, outside); b.Effect != authz.Ask || b.Approval == a.Approval {
		t.Errorf("an expired approval let a call through: %+v", b)
	}
	// And one that was never answered cannot be answered after it ran out.
	s.advance(11 * time.Minute)
	tok2, _ := s.token(t, nil)
	c := s.askForMail(t, tok2, `{"to":"late@other.com"}`)
	s.advance(11 * time.Minute)
	if code, _ := s.vote(t, carolToken, c.Approval, "approve", ""); code != http.StatusConflict {
		t.Errorf("a vote after the request ran out: %d", code)
	}
	if got := s.listApprovals(t, "expired"); len(got) < 2 {
		t.Errorf("%d expired", len(got))
	}
}

func TestNeitherAnAgentNorAPlaneNorTheAdminCanSayYes(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	a := s.askForMail(t, tok, outside)
	for name, bearer := range map[string]string{"the agent's own token": tok, "a data plane": planeToken, "another plane": ciToken, "the admin": adminToken, "no token": "", "a guess": "approver-carol-0123456788"} {
		for _, kind := range []string{"approve", "deny"} {
			if code, _ := s.vote(t, bearer, a.Approval, kind, ""); code != http.StatusUnauthorized {
				t.Errorf("%s could %s: %d", name, kind, code)
			}
		}
	}
	if got := s.approval(t, a.Approval); got.Status != store.ApprovalPending || len(got.Votes) != 0 {
		t.Errorf("%+v", got)
	}
	// An approver's token opens nothing else.
	for _, c := range []struct{ method, path string }{
		{"POST", "/v1/authz/policies"}, {"POST", "/v1/agents"}, {"GET", "/v1/decisions"}, {"POST", "/v1/plane/authorize"},
		{"GET", "/v1/plane/approvals/" + a.Approval}, {"POST", "/v1/tokens/abcdefgh12/revoke"},
	} {
		if code, _ := call(t, s.Server, carolToken, c.method, c.path, "{}"); code != http.StatusUnauthorized {
			t.Errorf("an approver's token reached %s %s: %d", c.method, c.path, code)
		}
	}
}

func TestTwoApproversAreTwoDifferentPeopleAndNotTheOwner(t *testing.T) {
	s := startShield(t)
	twoApprovers(t, s)
	tok, _ := s.token(t, nil)
	a := s.askForMail(t, tok, outside) // finance-agent's owner is alice
	if code, _ := s.vote(t, aliceToken, a.Approval, "approve", ""); code != http.StatusForbidden {
		t.Errorf("the owner approved her own agent's call: %d", code)
	}
	if code, out := s.vote(t, carolToken, a.Approval, "approve", ""); code != 200 || !strings.Contains(out, `"pending"`) {
		t.Fatalf("%d %s", code, out)
	}
	if code, _ := s.vote(t, carolToken, a.Approval, "approve", ""); code != http.StatusConflict {
		t.Errorf("one person counted twice: %d", code)
	}
	if b := s.askForMail(t, tok, outside); b.Effect != authz.Ask || b.Approval != a.Approval {
		t.Errorf("one of two approvals let the call through: %+v", b)
	}
	if code, out := s.vote(t, daveToken, a.Approval, "approve", ""); code != 200 || !strings.Contains(out, `"approved"`) {
		t.Fatalf("%d %s", code, out)
	}
	b := s.askForMail(t, tok, outside)
	if b.Effect != authz.Allow || !strings.Contains(b.Reason, "carol, dave") {
		t.Errorf("%+v", b)
	}
}

func TestOneApproverMayBeTheOwnerWhenOnePersonIsEnough(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	a := s.askForMail(t, tok, outside)
	if code, out := s.vote(t, aliceToken, a.Approval, "approve", ""); code != 200 {
		t.Errorf("%d %s", code, out)
	}
	if b := s.askForMail(t, tok, outside); b.Effect != authz.Allow {
		t.Errorf("%+v", b)
	}
}

func TestOneNoEndsATwoApproverRequestEvenAfterAYes(t *testing.T) {
	s := startShield(t)
	twoApprovers(t, s)
	tok, _ := s.token(t, nil)
	a := s.askForMail(t, tok, outside)
	s.vote(t, carolToken, a.Approval, "approve", "")
	if code, out := s.vote(t, daveToken, a.Approval, "deny", "no"); code != 200 || !strings.Contains(out, `"denied"`) {
		t.Fatalf("%d %s", code, out)
	}
	if b := s.askForMail(t, tok, outside); b.Effect != authz.Deny {
		t.Errorf("%+v", b)
	}
}

func TestOnlyTheAskingPlaneMayWaitOnARequest(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	a := s.askForMail(t, tok, outside)
	s.vote(t, carolToken, a.Approval, "approve", "")
	if code, _ := s.wait(t, ciToken, a.Approval, 0); code != http.StatusNotFound {
		t.Errorf("another plane read a request: %d", code)
	}
	// And it did not spend it.
	if code, m := s.wait(t, planeToken, a.Approval, 0); code != 200 || m["status"] != "approved" {
		t.Errorf("%d %v", code, m)
	}
	if code, _ := s.wait(t, planeToken, "0000000000000000", 0); code != http.StatusNotFound {
		t.Errorf("%d", code)
	}
}

func TestTheWaitReturnsAtOnceWhenAPersonAnswers(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	a := s.askForMail(t, tok, outside)
	// Nobody answers: the wait ends at its deadline, still pending.
	start := time.Now()
	if _, m := s.wait(t, planeToken, a.Approval, 1); m["status"] != "pending" || time.Since(start) < 900*time.Millisecond {
		t.Errorf("%v after %v", m, time.Since(start))
	}
	// Someone answers during the wait.
	done := make(chan map[string]any)
	go func() { _, m := s.wait(t, planeToken, a.Approval, 20); done <- m }()
	time.Sleep(200 * time.Millisecond)
	s.vote(t, carolToken, a.Approval, "approve", "")
	select {
	case m := <-done:
		if m["status"] != "approved" {
			t.Errorf("%v", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the wait did not wake when a person approved")
	}
}

func TestOneApprovalIsSpentByExactlyOneOfManyAtOnce(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, func(r *token.LoginRequest) { r.TTLSeconds = 900 })
	a := s.askForMail(t, tok, outside)
	s.vote(t, carolToken, a.Approval, "approve", "")
	var wg sync.WaitGroup
	var mu sync.Mutex
	through := 0
	start := make(chan struct{})
	for i := 0; i < 12; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			b, _ := json.Marshal(map[string]any{"server": "mail", "tool": "send_email", "token": tok, "args": json.RawMessage(outside)})
			_, out := call(t, s.Server, planeToken, "POST", "/v1/plane/authorize", string(b))
			if strings.Contains(out, `"step":"approved"`) {
				mu.Lock()
				through++
				mu.Unlock()
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			s.wait(t, planeToken, a.Approval, 0) // reports; spends nothing
		}()
	}
	close(start)
	wg.Wait()
	if through != 1 {
		t.Errorf("%d callers were let through on one approval", through)
	}
}

// What was true when a person said yes must still be true when the call is
// made: the approval is spent through the whole decision, not on its own.
func TestAnApprovalIsCheckedAgainWhenItIsSpent(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, s *shield, jti string){
		"the agent is disabled": func(t *testing.T, s *shield, _ string) {
			call(t, s.Server, adminToken, "POST", "/v1/agents/finance-agent/disable", "")
		},
		"the agent loses its role": func(t *testing.T, s *shield, _ string) {
			call(t, s.Server, adminToken, "POST", "/v1/agents/finance-agent", `{"owner":"alice","roles":[]}`)
		},
		"the login key is removed": func(t *testing.T, s *shield, _ string) {
			call(t, s.Server, adminToken, "DELETE", "/v1/agents/finance-agent/keys/"+s.kid, "")
		},
		"the token is revoked": func(t *testing.T, s *shield, jti string) {
			call(t, s.Server, adminToken, "POST", "/v1/tokens/"+jti+"/revoke", "")
		},
		"the policy now denies the call": func(t *testing.T, s *shield, _ string) {
			s.policy(t, financePolicy+"\n[[rule]]\nname = \"no-mail\"\nwhen = 'call.tool == \"send_email\"'\neffect = \"deny\"\n")
		},
		"the policy no longer lets the role send mail": func(t *testing.T, s *shield, _ string) {
			s.policy(t, strings.Replace(financePolicy, `ask   = ["mail:send_email"]`, "", 1))
		},
	} {
		s := startShield(t)
		s.policy(t, financePolicy)
		tok, jti := s.token(t, nil)
		a := s.askForMail(t, tok, outside)
		s.vote(t, carolToken, a.Approval, "approve", "")
		change(t, s, jti)
		// The wait still says what the person said.
		if _, m := s.wait(t, planeToken, a.Approval, 0); m["status"] != "approved" {
			t.Errorf("%s: %v", name, m)
		}
		// But the call is not let through, and the approval is not spent.
		if b := s.askForMail(t, tok, outside); b.Effect == authz.Allow {
			t.Errorf("%s: an approval was spent: %+v", name, b)
		}
		if got := s.approval(t, a.Approval); got.Status != store.ApprovalApproved {
			t.Errorf("%s: the approval should be unspent: %+v", name, got)
		}
	}
}

func TestAPolicyChangeStillBeatsAnApproval(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	a := s.askForMail(t, tok, outside)
	s.vote(t, carolToken, a.Approval, "approve", "")
	s.policy(t, financePolicy+`
[[rule]]
name = "no-mail"
when = 'call.tool == "send_email"'
effect = "deny"
`)
	if b := s.askForMail(t, tok, outside); b.Effect != authz.Deny || b.Step != authz.StepDenyRule {
		t.Errorf("an approval overrode a deny rule: %+v", b)
	}
	if got := s.approval(t, a.Approval); got.Status != store.ApprovalApproved {
		t.Errorf("the approval should be unspent: %+v", got)
	}
}

func TestVotesCarryTheirNoteAndNoControlCharacters(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	a := s.askForMail(t, tok, outside)
	s.vote(t, daveToken, a.Approval, "deny", "no\x1b[2J way")
	got := s.approval(t, a.Approval)
	if len(got.Votes) != 1 || got.Votes[0].Approver != "dave" || strings.ContainsRune(got.Votes[0].Note, 0x1b) || !strings.Contains(got.Votes[0].Note, "way") {
		t.Errorf("%+v", got.Votes)
	}
	if code, _ := call(t, s.Server, carolToken, "POST", "/v1/approvals/"+a.Approval+"/approve", `{"unknown":1}`); code != http.StatusBadRequest {
		t.Errorf("%d", code)
	}
}

func TestApproverTokensMustBeTheirOwn(t *testing.T) {
	s := startShield(t)
	for name, approvers := range map[string]map[string]string{
		"the admin's token":  {"carol": adminToken},
		"a plane's token":    {"carol": planeToken},
		"each other's token": {"carol": "shared-token-0123456789", "dave": "shared-token-0123456789"},
		"a short token":      {"carol": "short"},
		"a bad name":         {"car ol": "approver-carol-0123456789"},
	} {
		if err := s.srv.SetApprovers(approvers); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestACallWithArgumentsTwoReadersCouldReadTwoWaysIsNeverAskedAbout(t *testing.T) {
	s := startShield(t)
	s.policy(t, `
[[role]]
name = "finance-reader"
allow = ["mail:*"]
[[rule]]
name = "ask-about-everything"
when = 'true'
effect = "ask"
`)
	tok, _ := s.token(t, nil)
	for name, args := range map[string]string{
		"a key twice":        `{"to":"a@example.com","to":"x@other.com"}`,
		"a key in two cases": `{"to":"a@example.com","TO":"x@other.com"}`,
		"a key by escape":    `{"to":"a@example.com","t\u006f":"x@other.com"}`,
		"a surrogate":        `{"to":"a\ud800"}`,
		"a non-ASCII key":    `{"caf\u00e9":1}`,
	} {
		a := s.askForMail(t, tok, args)
		if a.Effect != authz.Deny || a.Step != authz.StepBadRequest || a.Approval != "" {
			t.Errorf("%s: %+v", name, a)
		}
	}
	if list := s.listApprovals(t, "all"); len(list) != 0 {
		t.Errorf("%d approvals were made for calls that could not be read one way", len(list))
	}
	// The same call written plainly is asked about.
	if a := s.askForMail(t, tok, `{"to":"x@other.com"}`); a.Effect != authz.Ask || a.Approval == "" {
		t.Errorf("%+v", a)
	}
}

func TestAnApproverSeesTheWholeCallOrNoApprovalIsMade(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	long := strings.Repeat("a long paragraph of a message. ", 30)
	a := s.askForMail(t, tok, fmt.Sprintf(`{"to":"x@other.com","body":%q,"tags":["a","b"],"n":12345678901234567890}`, long))
	if a.Effect != authz.Ask {
		t.Fatalf("%+v", a)
	}
	got := s.approval(t, a.Approval)
	text := string(got.Args)
	if !strings.Contains(text, long) || !strings.Contains(text, "12345678901234567890") || !strings.Contains(text, `"tags":["a","b"]`) {
		t.Errorf("the approver was not shown all of the arguments: %s", text)
	}
	// Everything the approver needs to know who and what.
	if got.Agent != "finance-agent" || got.Server != "mail" || got.Tool != "send_email" || len(got.ArgsSHA256) != 64 || got.ExpiresMs == 0 || got.Plane != "laptop" {
		t.Errorf("%+v", got)
	}
	// The agent's own words are listed as data.
	_, out := call(t, s.Server, carolToken, "GET", "/v1/approvals/"+a.Approval, "")
	var view struct{ Untrusted []string }
	json.Unmarshal([]byte(out), &view)
	if strings.Join(view.Untrusted, ",") != "server,tool,args" {
		t.Errorf("%s", out)
	}
	_, out = call(t, s.Server, carolToken, "GET", "/v1/approvals", "")
	var listed []struct{ Untrusted []string }
	if json.Unmarshal([]byte(out), &listed) != nil || len(listed) == 0 || strings.Join(listed[0].Untrusted, ",") != "server,tool,args" {
		t.Errorf("the list does not mark the agent's words: %s", out)
	}

	// A call whose arguments hold something that looks like a secret cannot be
	// approved: nobody could see what they were approving.
	b := s.askForMail(t, tok, `{"to":"x@other.com","smtp":{"password":"hunter2"}}`)
	if b.Effect != authz.Deny || b.Step != authz.StepUnshowable || !strings.Contains(b.Reason, "/smtp/password") || b.Approval != "" {
		t.Errorf("%+v", b)
	}
	if strings.Contains(b.Reason, "hunter2") {
		t.Errorf("the secret is in the reason: %s", b.Reason)
	}
	// Nor can one that is too large to read.
	c := s.askForMail(t, tok, fmt.Sprintf(`{"to":"x@other.com","body":%q}`, strings.Repeat("x", maxApprovalArgs)))
	if c.Effect != authz.Deny || c.Step != authz.StepUnshowable {
		t.Errorf("%+v", c)
	}
	if list := s.listApprovals(t, "all"); len(list) != 1 {
		t.Errorf("%d approvals; only the first could be shown", len(list))
	}
}

func TestWhatAnApproverReadsHasNoControlOrBidiCharactersInIt(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	args := `{"to":"x@other.com","note":"safe\u202etxt.exe\u0085\u001b[2J\u200b\u2066"}`
	a := s.askForMail(t, tok, args)
	_, out := call(t, s.Server, carolToken, "GET", "/v1/approvals/"+a.Approval, "")
	for _, r := range out {
		if (r < 0x20 && r != '\n') || (r >= 0x7f && r <= 0x9f) || (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2060 && r <= 0x2069) {
			t.Errorf("U+%04X reaches the approver as it is", r)
		}
	}
	if !strings.Contains(out, "safe") || !strings.Contains(out, "txt.exe") {
		t.Errorf("the text itself is gone: %s", out)
	}
	// And the same call, hashed with or without them, is the same request.
	if b := s.askForMail(t, tok, args); b.Approval != a.Approval {
		t.Errorf("%s %s", a.Approval, b.Approval)
	}
}
