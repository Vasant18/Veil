package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Vasant18/veil/controlplane/agents"
	"github.com/Vasant18/veil/controlplane/authz"
	"github.com/Vasant18/veil/controlplane/decisions"
	"github.com/Vasant18/veil/controlplane/token"
	_ "modernc.org/sqlite"
)

type logView struct {
	Records []decisions.Record `json:"records"`
	Head    *decisions.Record  `json:"head"`
}

func (s *shield) log(t *testing.T) logView {
	t.Helper()
	code, out := call(t, s.Server, adminToken, "GET", "/v1/decisions?limit=10000", "")
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, out)
	}
	var v logView
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (s *shield) verify(t *testing.T) error {
	t.Helper()
	v := s.log(t)
	var cps []decisions.Checkpoint
	_, out := call(t, s.Server, adminToken, "GET", "/v1/decisions/checkpoints", "")
	json.Unmarshal([]byte(out), &cps)
	var pubs []token.PublicKey
	_, out = call(t, s.Server, "", "GET", "/v1/agent/keys", "")
	json.Unmarshal([]byte(out), &pubs)
	keys, err := decisions.Keys(pubs)
	if err != nil {
		t.Fatal(err)
	}
	return decisions.Verify(v.Records, "", cps, keys, true)
}

func (s *shield) kinds(t *testing.T) []string {
	var k []string
	for _, r := range s.log(t).Records {
		k = append(k, r.Kind)
	}
	return k
}

func TestEveryChangeAndDecisionIsInTheLog(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	_, jti := s.token(t, nil)
	tok, _ := s.token(t, nil)
	s.authorize(t, planeToken, tok, "db", "query", `{}`)
	call(t, s.Server, adminToken, "POST", "/v1/tokens/"+jti+"/revoke", "")
	call(t, s.Server, adminToken, "POST", "/v1/issuer/rotate", "")
	call(t, s.Server, adminToken, "POST", "/v1/agents/finance-agent/disable", "")
	call(t, s.Server, adminToken, "POST", "/v1/agents/finance-agent", `{"owner":"alice","roles":["finance-reader","ops"]}`)
	_, pub := newKey(t)
	call(t, s.Server, adminToken, "POST", "/v1/agents/finance-agent/keys", fmt.Sprintf(`{"key":%q}`, pubB64(pub)))
	got := strings.Join(s.kinds(t), " ")
	want := "agent.add authz.add authz.activate token.issue token.issue decision token.revoke issuer.rotate agent.status agent.update agent.key.add"
	if got != want {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
	if err := s.verify(t); err != nil {
		t.Errorf("the log does not verify: %v", err)
	}
	// What a decision entry holds.
	var d decisionBody
	for _, r := range s.log(t).Records {
		if r.Kind == "decision" {
			json.Unmarshal([]byte(r.Body), &d)
		}
	}
	if d.Plane != "laptop" || d.Agent != "finance-agent" || d.Server != "db" || d.Tool != "query" || d.Decision != "allow" || d.Step != "allowed" || d.JTI == "" || d.ArgsSHA256 == "" || d.Exp == 0 {
		t.Errorf("%+v", d)
	}
}

func pubB64(pub []byte) string { return agents.EncodePublic(pub) }

func TestARefusedLoginIsNotLogged(t *testing.T) {
	s := startShield(t)
	s.login(t, func(r *token.LoginRequest) { r.Agent = "nobody" })
	s.login(t, func(r *token.LoginRequest) { r.KeyID = "0123456789abcdef" })
	if n := len(s.log(t).Records); n != 1 {
		t.Errorf("%d entries; only the agent's registration belongs", n)
	}
}

func TestADecisionNeverShowsTheRawArgumentsUnlessAskedAndThenRedacted(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	args := `{"to":"a@example.com", "password":"hunter2", "nested":{"api_key":"k","note":"` + strings.Repeat("x", 300) + `"}}`
	s.authorize(t, planeToken, tok, "mail", "send_email", args)
	last := func() decisionBody {
		recs := s.log(t).Records
		var b decisionBody
		json.Unmarshal([]byte(recs[len(recs)-1].Body), &b)
		return b
	}
	b := last()
	if len(b.Args) != 0 || len(b.ArgsSHA256) != 64 {
		t.Errorf("by default only the hash is kept: %+v", b)
	}
	first := b.ArgsSHA256
	s.srv.SetRecordArgs(true)
	// The same arguments written another way have the same hash.
	reordered := `{"nested":{"note":"` + strings.Repeat("x", 300) + `","api_key":"k"},"password":"hunter2","to":"a@example.com"}`
	s.authorize(t, planeToken, tok, "mail", "send_email", reordered)
	b = last()
	if b.ArgsSHA256 != first {
		t.Errorf("the hash depends on the spelling:\n%s\n%s", first, b.ArgsSHA256)
	}
	text := string(b.Args)
	if strings.Contains(text, "hunter2") || strings.Contains(text, `"k"`) || !strings.Contains(text, "[redacted]") || !strings.Contains(text, "a@example.com") {
		t.Errorf("%s", text)
	}
	if strings.Contains(text, strings.Repeat("x", 250)) || !strings.Contains(text, "more bytes") {
		t.Errorf("a long value was kept whole: %d bytes", len(text))
	}
	s.authorize(t, planeToken, tok, "mail", "send_email", `{"to":"a@example.com","cc":"b@example.com"}`)
	if last().ArgsSHA256 == first {
		t.Error("different arguments have the same hash")
	}
}

func TestEveryEntryIsWrittenBeforeTheAnswer(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	s.authorize(t, planeToken, tok, "db", "query", `{}`) // warms the policy cache
	raw, err := sql.Open("sqlite", s.db)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`CREATE TRIGGER refuse BEFORE INSERT ON decisions BEGIN SELECT RAISE(ABORT, 'no room'); END`); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"server": "db", "tool": "query", "token": tok})
	code, out := call(t, s.Server, planeToken, "POST", "/v1/plane/authorize", string(b))
	if code != http.StatusInternalServerError || strings.Contains(out, `"decision"`) {
		t.Errorf("a decision that could not be recorded was answered: %d %s", code, out)
	}
	// An admin change says it could not be logged.
	code, out = call(t, s.Server, adminToken, "POST", "/v1/agents/finance-agent/disable", "")
	if code != http.StatusInternalServerError || !strings.Contains(out, "decision log") {
		t.Errorf("%d %s", code, out)
	}
	// No token is issued when the issue cannot be logged.
	call(t, s.Server, adminToken, "POST", "/v1/agents/finance-agent/enable", "") // applies, though it cannot be logged
	if code, out := s.login(t, nil); code != http.StatusInternalServerError || strings.Contains(out, `"token"`) {
		t.Errorf("a token was issued that was not recorded: %d %s", code, out)
	}
}

func TestACheckpointIsSignedEveryHundredEntriesAndOnDemand(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	for len(s.log(t).Records) < checkpointEvery-1 {
		s.authorize(t, planeToken, tok, "db", "query", `{}`)
	}
	var cps []decisions.Checkpoint
	_, out := call(t, s.Server, adminToken, "GET", "/v1/decisions/checkpoints", "")
	json.Unmarshal([]byte(out), &cps)
	if len(cps) != 0 {
		t.Fatalf("a checkpoint before %d entries: %+v", checkpointEvery, cps)
	}
	s.authorize(t, planeToken, tok, "db", "query", `{}`)
	_, out = call(t, s.Server, adminToken, "GET", "/v1/decisions/checkpoints", "")
	json.Unmarshal([]byte(out), &cps)
	if len(cps) != 1 || cps[0].Seq != checkpointEvery {
		t.Fatalf("%+v", cps)
	}
	// On demand, once per head.
	s.authorize(t, planeToken, tok, "db", "query", `{}`)
	if code, out := call(t, s.Server, planeToken, "POST", "/v1/decisions/checkpoint", ""); code != http.StatusUnauthorized {
		t.Errorf("a plane forced a checkpoint: %d %s", code, out)
	}
	if code, out := call(t, s.Server, adminToken, "POST", "/v1/decisions/checkpoint", ""); code != http.StatusCreated {
		t.Errorf("%d %s", code, out)
	}
	if code, out := call(t, s.Server, adminToken, "POST", "/v1/decisions/checkpoint", ""); code != http.StatusOK || !strings.Contains(out, "already") {
		t.Errorf("%d %s", code, out)
	}
	if err := s.verify(t); err != nil {
		t.Error(err)
	}
}

func TestTamperingWithTheStoredLogIsFoundByVerifying(t *testing.T) {
	setup := func() (*shield, *sql.DB, int) {
		s := startShield(t)
		s.policy(t, financePolicy)
		tok, _ := s.token(t, nil)
		for i := 0; i < 5; i++ {
			s.authorize(t, planeToken, tok, "db", "query", `{}`)
		}
		call(t, s.Server, adminToken, "POST", "/v1/decisions/checkpoint", "")
		if err := s.verify(t); err != nil {
			t.Fatal(err)
		}
		raw, err := sql.Open("sqlite", s.db)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { raw.Close() })
		return s, raw, len(s.log(t).Records)
	}
	for name, stmt := range map[string]string{
		"a body changed":      `UPDATE decisions SET body = replace(body, 'allow', 'deny') WHERE seq = 5`,
		"a record removed":    `DELETE FROM decisions WHERE seq = 4`,
		"a time changed":      `UPDATE decisions SET time_ms = time_ms + 1 WHERE seq = 6`,
		"a checkpoint forged": `UPDATE decision_checkpoints SET head = (SELECT hash FROM decisions WHERE seq = 3)`,
	} {
		s, raw, _ := setup()
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatal(err)
		}
		if err := s.verify(t); err == nil {
			t.Errorf("%s: the log still verifies", name)
		}
	}
	// The tail cut off: the checkpoint covers records that are gone.
	s, raw, n := setup()
	if _, err := raw.Exec(fmt.Sprintf(`DELETE FROM decisions WHERE seq > %d`, n-3)); err != nil {
		t.Fatal(err)
	}
	if err := s.verify(t); err == nil || !strings.Contains(err.Error(), "cut short") {
		t.Errorf("a cut log: %v", err)
	}
}

func TestDryRunSaysWhichLoggedDecisionsWouldChange(t *testing.T) {
	s := startShield(t)
	s.srv.SetRecordArgs(true)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	s.authorize(t, planeToken, tok, "db", "query", `{"sql":"select 1"}`)
	s.authorize(t, planeToken, tok, "files", "read_file", `{"path":"/etc/passwd"}`)
	s.authorize(t, planeToken, tok, "files", "write_file", `{}`)
	s.authorize(t, planeToken, "", "files", "read_file", `{}`)
	s.authorize(t, planeToken, "garbage", "files", "read_file", `{}`)

	stricter := strings.Replace(financePolicy, `"db:query"`, `"db:nothing"`, 1) + `
[[rule]]
name = "no-etc"
when = 'has(call.args.path) && call.args.path.startsWith("/etc")'
effect = "deny"
`
	code, out := call(t, s.Server, adminToken, "POST", "/v1/authz/dryrun?since_ms=0", stricter)
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, out)
	}
	var rep authz.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Checked != 4 || rep.Unchanged != 2 || rep.Transitions["allow → deny"] != 2 || len(rep.Changed) != 2 {
		t.Fatalf("%+v", rep)
	}
	for _, c := range rep.Changed {
		if c.Agent != "finance-agent" || !strings.Contains(c.Was, "allow") || !strings.Contains(c.Now, "deny") {
			t.Errorf("%+v", c)
		}
	}
	if len(rep.Unchecked) != 1 || !strings.Contains(rep.Unchecked[0], "refusals of a bad token") {
		t.Errorf("%v", rep.Unchecked)
	}
	// Letting anonymous callers through changes the one that had none.
	code, out = call(t, s.Server, adminToken, "POST", "/v1/authz/dryrun?since_ms=0", strings.Replace(financePolicy, `anonymous = "deny"`, `anonymous = "allow-and-log"`, 1))
	json.Unmarshal([]byte(out), &rep)
	if code != 200 || rep.Transitions["deny → allow"] != 1 {
		t.Errorf("%d %+v", code, rep)
	}
	// Only the admin replays; a bad policy is refused.
	if code, _ := call(t, s.Server, planeToken, "POST", "/v1/authz/dryrun", financePolicy); code != http.StatusUnauthorized {
		t.Errorf("%d", code)
	}
	if code, _ := call(t, s.Server, adminToken, "POST", "/v1/authz/dryrun", `[[rule]]`); code != http.StatusBadRequest {
		t.Errorf("%d", code)
	}
}

func TestDryRunWillNotGuessWhatTheLogDidNotKeep(t *testing.T) {
	s := startShield(t) // arguments are not recorded
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	s.authorize(t, planeToken, tok, "files", "read_file", `{"path":"/etc/passwd"}`)
	withRule := financePolicy + `
[[rule]]
name = "no-etc"
when = 'has(call.args.path) && call.args.path.startsWith("/etc")'
effect = "deny"
`
	_, out := call(t, s.Server, adminToken, "POST", "/v1/authz/dryrun?since_ms=0", withRule)
	var rep, rep2 authz.Report
	json.Unmarshal([]byte(out), &rep)
	if rep.Checked != 0 || len(rep.Unchecked) != 1 || !strings.Contains(rep.Unchecked[0], "did not keep them") {
		t.Errorf("%+v", rep)
	}
	// A policy whose rules do not read arguments can be replayed without them.
	_, out = call(t, s.Server, adminToken, "POST", "/v1/authz/dryrun?since_ms=0", "[[role]]\nname = \"finance-reader\"\nallow = [\"files:*\"]\n")
	json.Unmarshal([]byte(out), &rep2)
	if rep2.Checked != 1 || rep2.Unchanged != 1 {
		t.Errorf("%+v", rep2)
	}
}

func TestArgumentsThatAreAmbiguousAreDeniedAndLogged(t *testing.T) {
	s := startShield(t)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	a := s.authorize(t, planeToken, tok, "files", "read_file", `{"path":"a","PATH":"/etc/passwd"}`)
	if a.Effect != authz.Deny || a.Step != authz.StepBadRequest || !strings.Contains(a.Reason, "differ only in case") {
		t.Errorf("%+v", a)
	}
	recs := s.log(t).Records
	var b decisionBody
	json.Unmarshal([]byte(recs[len(recs)-1].Body), &b)
	if b.Decision != "deny" || b.Step != "bad-request" {
		t.Errorf("%+v", b)
	}
}
