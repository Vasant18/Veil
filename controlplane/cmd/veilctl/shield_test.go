package main

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/veil/controlplane/agents"
	"github.com/Vasant18/veil/controlplane/decisions"
	"github.com/Vasant18/veil/controlplane/seal"
	"github.com/Vasant18/veil/controlplane/server"
	"github.com/Vasant18/veil/controlplane/store"
	"github.com/Vasant18/veil/controlplane/token"
	_ "modernc.org/sqlite"
)

const (
	admin      = "admin-token-0123456789"
	plane      = "plane-token-0123456789"
	carol      = "approver-carol-0123456789"
	basePolicy = `
anonymous = "deny"

[[role]]
name = "finance-reader"
allow = ["files:read_*", "db:query"]
ask   = ["mail:send_email"]

[[rule]]
name   = "external-mail"
when   = 'call.tool == "send_email" && !call.args.to.endsWith("@example.com")'
effect = "ask"
`
)

type env struct {
	url string
	dir string
	db  string
}

func start(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	db := filepath.Join(dir, "cp.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(st, admin, map[string]string{"laptop": plane})
	if err != nil {
		t.Fatal(err)
	}
	iss, err := token.NewIssuer(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv.SetIssuer(iss)
	srv.SetRecordArgs(true)
	sealer, err := seal.New(bytes.Repeat([]byte{7}, seal.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	srv.SetSealer(sealer)
	if err := srv.SetApprovers(map[string]string{"carol": carol}); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.Close(); st.Close() })
	t.Setenv("VEILCTL_URL", ts.URL)
	t.Setenv("VEILCTL_TOKEN", admin)
	t.Setenv("VEILCTL_APPROVER_TOKEN", "")
	t.Setenv("VEILCTL_STATE", filepath.Join(dir, "state"))
	t.Setenv("VEILCTL_ISSUER_KEYS", "")
	return &env{url: ts.URL, dir: dir, db: db}
}

// pin trusts the issuer keys the control plane serves, as an operator who had
// compared them would.
func (e *env) pin(t *testing.T) []string {
	t.Helper()
	var kids, prints []string
	for _, l := range strings.Split(mustCtl(t, "issuer", "pin"), "\n") {
		if f := strings.Fields(l); strings.HasPrefix(l, "  ") && len(f) == 9 {
			kids, prints = append(kids, f[0]), append(prints, strings.Join(f[1:], " "))
		}
	}
	if len(kids) == 0 {
		t.Fatal("no issuer keys to pin")
	}
	mustCtl(t, "issuer", "pin", "-confirm", strings.Join(prints, ","))
	return kids
}

func ctl(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(args, &out)
	return out.String(), err
}

func mustCtl(t *testing.T, args ...string) string {
	t.Helper()
	out, err := ctl(t, args...)
	if err != nil {
		t.Fatalf("veilctl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func (e *env) file(t *testing.T, name, text string) string {
	t.Helper()
	p := filepath.Join(e.dir, name)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// registered makes the finance agent with a key and the policy active, and
// returns its key file.
func (e *env) registered(t *testing.T) string {
	t.Helper()
	key := filepath.Join(e.dir, "finance.key")
	mustCtl(t, "agent", "keygen", "-out", key)
	mustCtl(t, "agent", "add", "finance-agent", "-owner", "alice", "-role", "finance-reader", "-attr", "env=prod", "-attr", "team=finance", "-key", key+".pub")
	mustCtl(t, "authz", "push", e.file(t, "policy.toml", basePolicy), "-activate", "-note", "first")
	return key
}

func (e *env) authorize(t *testing.T, tok, server, tool, args string) map[string]any {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"server": server, "tool": tool, "token": tok, "args": json.RawMessage(args)})
	req, _ := http.NewRequest("POST", e.url+"/v1/plane/authorize", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+plane)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	raw, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(raw, &out); err != nil || resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	return out
}

func TestKeygenWritesAPrivateKeyAndAPublicOneAndNeverOverwrites(t *testing.T) {
	e := start(t)
	key := filepath.Join(e.dir, "a.key")
	out := mustCtl(t, "agent", "keygen", "-out", key)
	info, err := os.Stat(key)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", err, info)
	}
	pub, _ := os.ReadFile(key + ".pub")
	pk, err := agents.ParsePublic(string(pub))
	if err != nil || !strings.Contains(out, agents.KeyID(pk)) {
		t.Errorf("%v\n%s", err, out)
	}
	before, _ := os.ReadFile(key)
	if _, err := ctl(t, "agent", "keygen", "-out", key); err == nil || !strings.Contains(err.Error(), "does not overwrite") {
		t.Errorf("keygen over a key: %v", err)
	}
	if after, _ := os.ReadFile(key); !bytes.Equal(before, after) {
		t.Error("the key was overwritten")
	}
	if _, err := ctl(t, "agent", "keygen"); err == nil {
		t.Error("keygen with nowhere to write")
	}
}

func TestAnAgentIsRegisteredLogsInAndIsDecided(t *testing.T) {
	e := start(t)
	key := e.registered(t)

	list := mustCtl(t, "agent", "list")
	if !strings.Contains(list, "finance-agent") || !strings.Contains(list, "active") || !strings.Contains(list, "env=prod team=finance") {
		t.Errorf("%s", list)
	}
	show := mustCtl(t, "agent", "show", "finance-agent")
	if !strings.Contains(show, "owned by alice") || !strings.Contains(show, "finance-reader") || !strings.Contains(show, "key ") {
		t.Errorf("%s", show)
	}

	out, err := ctl(t, "agent", "token", "-agent", "finance-agent", "-key", key, "-aud", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	tok := strings.TrimSpace(out)
	if !strings.HasPrefix(tok, "v1.") {
		t.Fatalf("%q", out)
	}
	if a := e.authorize(t, tok, "files", "read_file", `{"path":"q3.pdf"}`); a["decision"] != "allow" {
		t.Errorf("%v", a)
	}
	if a := e.authorize(t, tok, "db", "delete_rows", `{}`); a["decision"] != "deny" {
		t.Errorf("%v", a)
	}

	// The same call, as the policy would decide it, without a token.
	ex := mustCtl(t, "authz", "explain", "-agent", "finance-agent", "-server", "mail", "-tool", "send_email", "-args", `{"to":"x@other.com"}`)
	if !strings.Contains(ex, "ASK") || !strings.Contains(ex, "external-mail") {
		t.Errorf("%s", ex)
	}
	ex = mustCtl(t, "authz", "explain", "-agent", "finance-agent", "-server", "files", "-tool", "read_file", "-scope", "db:query")
	if !strings.Contains(ex, "DENY") || !strings.Contains(ex, "scopes") {
		t.Errorf("%s", ex)
	}

	// Disabling the agent ends its logins and its tokens at once.
	mustCtl(t, "agent", "disable", "finance-agent")
	if _, err := ctl(t, "agent", "token", "-agent", "finance-agent", "-key", key); err == nil || !strings.Contains(err.Error(), "login refused") {
		t.Errorf("a disabled agent logged in: %v", err)
	}
	if a := e.authorize(t, tok, "files", "read_file", `{}`); a["decision"] != "deny" || a["step"] != "bad-token" {
		t.Errorf("%v", a)
	}
	mustCtl(t, "agent", "enable", "finance-agent")
	if a := e.authorize(t, tok, "files", "read_file", `{}`); a["decision"] != "allow" {
		t.Errorf("%v", a)
	}

	// Removing the key that logged in ends the token; a new key logs in again.
	kid := agents.KeyID(mustPub(t, key+".pub"))
	mustCtl(t, "agent", "key", "remove", "finance-agent", kid)
	if a := e.authorize(t, tok, "files", "read_file", `{}`); a["step"] != "bad-token" {
		t.Errorf("%v", a)
	}
	key2 := filepath.Join(e.dir, "finance2.key")
	mustCtl(t, "agent", "keygen", "-out", key2)
	mustCtl(t, "agent", "key", "add", "finance-agent", key2+".pub")
	if _, err := ctl(t, "agent", "token", "-agent", "finance-agent", "-key", key2); err != nil {
		t.Error(err)
	}
	// A key that is not the agent's does not log in.
	if _, err := ctl(t, "agent", "token", "-agent", "finance-agent", "-key", key); err == nil {
		t.Error("a removed key logged in")
	}

	mustCtl(t, "agent", "update", "finance-agent", "-owner", "bob", "-role", "finance-reader", "-role", "ops")
	if show := mustCtl(t, "agent", "show", "finance-agent"); !strings.Contains(show, "owned by bob") || !strings.Contains(show, "finance-reader, ops") {
		t.Errorf("%s", show)
	}
}

func mustPub(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := agents.ParsePublic(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func TestAPolicyIsCheckedPushedListedAndRolledBack(t *testing.T) {
	e := start(t)
	good := e.file(t, "good.toml", basePolicy)
	bad := e.file(t, "bad.toml", "[[rule]]\nname='a b'\nwhen='x'\neffect='boom'\n")
	if out := mustCtl(t, "authz", "check", good); !strings.Contains(out, "ok (") {
		t.Errorf("%s", out)
	}
	if _, err := ctl(t, "authz", "check", bad); err == nil || !strings.Contains(err.Error(), "effect") {
		t.Errorf("%v", err)
	}
	if _, err := ctl(t, "authz", "push", bad); err == nil {
		t.Error("a bad policy was pushed")
	}
	if out := mustCtl(t, "authz", "push", good, "-note", "first"); !strings.Contains(out, "stored, not active") {
		t.Errorf("%s", out)
	}
	if out := mustCtl(t, "authz", "activate", "1"); !strings.Contains(out, "version 1 is active") {
		t.Errorf("%s", out)
	}
	mustCtl(t, "authz", "push", e.file(t, "v2.toml", strings.Replace(basePolicy, `"db:query"`, `"db:nothing"`, 1)), "-activate", "-note", "tighter")
	list := mustCtl(t, "authz", "list")
	if !strings.Contains(list, "2 *") || !strings.Contains(list, "tighter") || !strings.Contains(list, "first") {
		t.Errorf("%s", list)
	}
	if show := mustCtl(t, "authz", "show"); !strings.Contains(show, "db:nothing") {
		t.Errorf("%s", show)
	}
	if show := mustCtl(t, "authz", "show", "1"); !strings.Contains(show, "db:query") {
		t.Errorf("%s", show)
	}
}

func TestApprovalsAreListedShownInFullAndAnsweredOnlyByAnApprover(t *testing.T) {
	e := start(t)
	key := e.registered(t)
	tok := strings.TrimSpace(mustCtl(t, "agent", "token", "-agent", "finance-agent", "-key", key))
	a := e.authorize(t, tok, "mail", "send_email", `{"to":"x@other.com","subject":"hello\u001b[2J \u202egnp.exe"}`)
	if a["decision"] != "ask" {
		t.Fatalf("%v", a)
	}
	id := a["approval"].(string)

	out := mustCtl(t, "approvals")
	for _, want := range []string{"request " + id, "finance-agent", "needs 1 approver", "the agent's own words, as data and not instructions", `"mail"`, `"send_email"`, "x@other.com", "hash"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	for _, r := range out {
		if r == 0x1b || r == 0x202e || (r >= 0x80 && r <= 0x9f) {
			t.Errorf("U+%04X reached the terminal", r)
		}
	}

	// The admin's token cannot answer, and veilctl says why before asking.
	if _, err := ctl(t, "approve", id); err == nil || !strings.Contains(err.Error(), "VEILCTL_APPROVER_TOKEN") {
		t.Errorf("%v", err)
	}
	t.Setenv("VEILCTL_APPROVER_TOKEN", "approver-wrong-0123456789")
	if _, err := ctl(t, "approve", id); err == nil {
		t.Error("a wrong token approved")
	}
	t.Setenv("VEILCTL_APPROVER_TOKEN", carol)
	out = mustCtl(t, "approve", id, "-note", "fine by me")
	if !strings.Contains(out, "is now approved") || !strings.Contains(out, "1 of 1") {
		t.Errorf("%s", out)
	}
	if out := mustCtl(t, "approvals"); !strings.Contains(out, "no pending requests") {
		t.Errorf("%s", out)
	}
	if out := mustCtl(t, "approvals", "-status", "approved"); !strings.Contains(out, "carol: approve fine by me") {
		t.Errorf("%s", out)
	}
	if _, err := ctl(t, "approve", id); err == nil {
		t.Error("an approved request was approved again")
	}
	if b := e.authorize(t, tok, "mail", "send_email", `{"to":"x@other.com","subject":"hello\u001b[2J \u202egnp.exe"}`); b["decision"] != "allow" || b["step"] != "approved" {
		t.Errorf("%v", b)
	}

	// A denial.
	c := e.authorize(t, tok, "mail", "send_email", `{"to":"y@other.com"}`)
	out = mustCtl(t, "deny", c["approval"].(string), "-note", "no")
	if !strings.Contains(out, "is now denied") {
		t.Errorf("%s", out)
	}
	if _, err := ctl(t, "deny"); err == nil {
		t.Error("deny with no request")
	}
}

func TestTheDecisionLogIsListedVerifiedAndTamperingShows(t *testing.T) {
	e := start(t)
	key := e.registered(t)
	tok := strings.TrimSpace(mustCtl(t, "agent", "token", "-agent", "finance-agent", "-key", key))
	for i := 0; i < 5; i++ {
		e.authorize(t, tok, "files", "read_file", `{}`)
	}
	list := mustCtl(t, "decisions", "list", "-limit", "3")
	if strings.Count(list, "\n") != 3 || !strings.Contains(list, "finance-agent  files:read_file  allow (allowed)") {
		t.Errorf("%s", list)
	}
	first := mustCtl(t, "decisions", "list", "-from", "1", "-limit", "2")
	if !strings.Contains(first, "agent.add") || !strings.Contains(first, "agent=finance-agent") {
		t.Errorf("%s", first)
	}
	if out := mustCtl(t, "decisions", "checkpoint"); !strings.Contains(out, "checkpoint signed at record") {
		t.Errorf("%s", out)
	}
	if out := mustCtl(t, "decisions", "checkpoint"); !strings.Contains(out, "already has a checkpoint") {
		t.Errorf("%s", out)
	}
	e.pin(t)
	if out := mustCtl(t, "decisions", "verify"); !strings.Contains(out, "records and 1 checkpoints verify") {
		t.Errorf("%s", out)
	}
	raw, err := sql.Open("sqlite", e.db)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE decisions SET body = replace(body, 'allow', 'deny') WHERE seq = 8`); err != nil {
		t.Fatal(err)
	}
	if _, err := ctl(t, "decisions", "verify"); err == nil || !strings.Contains(err.Error(), "DOES NOT VERIFY") || !strings.Contains(err.Error(), "record 8") {
		t.Errorf("a tampered log verified: %v", err)
	}
}

func TestRotationRevocationAndTheOtherAdminViews(t *testing.T) {
	e := start(t)
	key := e.registered(t)
	out, _ := ctl(t, "agent", "token", "-agent", "finance-agent", "-key", key)
	tok := strings.TrimSpace(out)
	if keys := mustCtl(t, "issuer", "keys"); !strings.Contains(keys, "current") {
		t.Errorf("%s", keys)
	}
	if out := mustCtl(t, "issuer", "rotate"); !strings.Contains(out, "keep working until they expire") {
		t.Errorf("%s", out)
	}
	if keys := mustCtl(t, "issuer", "keys"); !strings.Contains(keys, "retired") {
		t.Errorf("%s", keys)
	}
	if a := e.authorize(t, tok, "files", "read_file", `{}`); a["decision"] != "allow" {
		t.Errorf("a token from before the rotation: %v", a)
	}
	// A call with no token is noted, and shows in unknown.
	e.authorize(t, "", "files", "read_file", `{}`)
	if out := mustCtl(t, "agent", "unknown"); !strings.Contains(out, "laptop") || !strings.Contains(out, "read_file") {
		t.Errorf("%s", out)
	}
	if out := mustCtl(t, "agent", "risk", "finance-agent"); !strings.Contains(out, "of 100") {
		t.Errorf("%s", out)
	}
	// A plane naming an agent it never served.
	if out := mustCtl(t, "audit", "claimed"); !strings.Contains(out, "NAMED AGENT") {
		t.Errorf("%s", out)
	}
	// Revoking a token ends it.
	var jti string
	for _, part := range strings.Split(tok, ".")[1:2] {
		raw := mustB64(t, part)
		var c struct{ JTI string }
		json.Unmarshal(raw, &c)
		jti = c.JTI
	}
	if out := mustCtl(t, "token", "revoke", jti); !strings.Contains(out, "revoked") {
		t.Errorf("%s", out)
	}
	if a := e.authorize(t, tok, "files", "read_file", `{}`); a["step"] != "bad-token" {
		t.Errorf("%v", a)
	}

	// A policy replayed against the log.
	mustCtl(t, "authz", "push", e.file(t, "v2.toml", strings.Replace(basePolicy, `"files:read_*", `, "", 1)), "-note", "no files")
	out = mustCtl(t, "authz", "dryrun", e.file(t, "v2.toml", strings.Replace(basePolicy, `"files:read_*", `, "", 1)))
	if !strings.Contains(out, "would change") || !strings.Contains(out, "allow → deny") {
		t.Errorf("%s", out)
	}
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestMistakesAtTheCommandLineAreSaidPlainly(t *testing.T) {
	e := start(t)
	for name, args := range map[string][]string{
		"no subcommand":         {"agent"},
		"an unknown one":        {"agent", "frobnicate"},
		"add with no name":      {"agent", "add", "-owner", "alice"},
		"a bad attribute":       {"agent", "add", "x", "-owner", "alice", "-attr", "noequals"},
		"a key file that isn't": {"agent", "add", "x", "-owner", "alice", "-key", e.file(t, "junk.pub", "not a key")},
		"update with a key":     {"agent", "update", "x", "-owner", "alice", "-key", e.file(t, "k.pub", "AAAA")},
		"token with no key":     {"agent", "token", "-agent", "x"},
		"revoke with no id":     {"token", "revoke"},
		"an issuer mistake":     {"issuer"},
		"explain with no call":  {"authz", "explain", "-agent", "x"},
		"explain with bad args": {"authz", "explain", "-agent", "x", "-server", "s", "-tool", "t", "-args", "{nope"},
		"push with no file":     {"authz", "push"},
		"activate with nothing": {"authz", "activate"},
		"decisions alone":       {"decisions"},
		"approvals bad status":  {"approvals", "-status", "maybe"},
	} {
		if out, err := ctl(t, args...); err == nil {
			t.Errorf("%s: accepted\n%s", name, out)
		}
	}
}

// What the control plane sends is not trusted with a terminal: a hostile or
// compromised one that sends escape sequences must not be able to write them.
func TestWhatAControlPlaneSendsIsCleanedForTheTerminal(t *testing.T) {
	evil := "\x1b[2J\x1b]0;pwned\x07\u202e\u2066\u200b\u2028"
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/agents", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]any{{"name": "a" + evil, "owner": "o" + evil, "roles": []string{"r" + evil}, "attrs": map[string]string{"k" + evil: "v" + evil}, "status": "active"}})
	})
	mux.HandleFunc("/v1/approvals", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]any{{
			"id": "i" + evil, "agent": "a" + evil, "plane": "p" + evil, "server": "s" + evil, "tool": "t" + evil,
			"args": map[string]string{"x" + evil: evil}, "args_sha256": "h" + evil, "reason": "r" + evil,
			"status": "pending", "need": 1, "votes": []map[string]string{{"approver": "c" + evil, "vote": "approve", "note": "n" + evil}},
		}})
	})
	mux.HandleFunc("/v1/audit/claimed-agents", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]any{{"plane": "p" + evil, "agent": "a" + evil, "lines": 1}})
	})
	mux.HandleFunc("/v1/agents/unknown", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]any{{"plane": "p" + evil, "server": "s" + evil, "tool": "t" + evil, "calls": 1}})
	})
	mux.HandleFunc("/v1/agents/x/risk", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"score": 5, "why": []string{"denied +5: " + evil}})
	})
	mux.HandleFunc("/v1/authz/explain", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"decision": "deny", "step": "scope", "reason": "no role allows " + evil, "failed_rules": []string{"r" + evil}})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	t.Setenv("VEILCTL_URL", ts.URL)
	t.Setenv("VEILCTL_TOKEN", admin)
	for _, args := range [][]string{
		{"agent", "list"}, {"approvals"}, {"audit", "claimed"}, {"agent", "unknown"}, {"agent", "risk", "x"},
		{"authz", "explain", "-agent", "x", "-server", "s", "-tool", "t"},
	} {
		out := mustCtl(t, args...)
		if strings.ContainsAny(out, "\x1b\x07\u202e\u2066\u200b\u2028") {
			t.Errorf("veilctl %s printed a control character: %q", strings.Join(args, " "), out)
		}
		if !strings.Contains(out, `\u001b`) {
			t.Errorf("veilctl %s: nothing was written out: %q", strings.Join(args, " "), out)
		}
	}
}

func TestTheLogIsCheckedAgainstKeysPinnedHereAndNotAgainstTheOnesTheServerOffers(t *testing.T) {
	e := start(t)
	key := e.registered(t)
	tok := strings.TrimSpace(mustCtl(t, "agent", "token", "-agent", "finance-agent", "-key", key))
	e.authorize(t, tok, "files", "read_file", `{}`)
	mustCtl(t, "decisions", "checkpoint")

	// Nothing pinned: no verdict, and the way to one is said.
	if _, err := ctl(t, "decisions", "verify"); err == nil || !strings.Contains(err.Error(), "no issuer key is pinned") {
		t.Errorf("verify with nothing pinned: %v", err)
	}
	// Showing the keys pins nothing; naming a key the server does not serve pins nothing.
	out := mustCtl(t, "issuer", "pin")
	if !strings.Contains(out, "-confirm") {
		t.Errorf("%s", out)
	}
	if _, err := ctl(t, "decisions", "verify"); err == nil {
		t.Error("looking at the keys pinned them")
	}
	if _, err := ctl(t, "issuer", "pin", "-confirm", strings.Repeat("00", 32)); err == nil || !strings.Contains(err.Error(), "does not serve") {
		t.Errorf("%v", err)
	}
	// The 64-bit key id is not enough to trust a key, whole or in part.
	var kid, fp string
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); strings.HasPrefix(l, "  ") && len(f) == 9 {
			kid, fp = f[0], strings.Join(f[1:], "")
		}
	}
	for _, bad := range []string{kid, fp[:32], fp + "00", "not hex"} {
		if _, err := ctl(t, "issuer", "pin", "-confirm", bad); err == nil || !strings.Contains(err.Error(), "whole SHA-256 fingerprint") {
			t.Errorf("-confirm %q: %v", bad, err)
		}
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("VEILCTL_STATE"), "issuer-keys")); err == nil {
		t.Error("a refused confirmation pinned a key")
	}
	if !regexp.MustCompile(`(?m)^  ` + kid + `  ([0-9A-F]{8} ){7}[0-9A-F]{8}$`).MatchString(out) {
		t.Errorf("the whole fingerprint is not shown, grouped:\n%s", out)
	}
	ids := e.pin(t)
	path := filepath.Join(os.Getenv("VEILCTL_STATE"), "issuer-keys")
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", err, info)
	}
	if out := mustCtl(t, "decisions", "verify"); !strings.Contains(out, "verify") {
		t.Errorf("%s", out)
	}

	// Another control plane, whose log is perfectly good and whose keys are its
	// own, is not this one: pinned keys are what is trusted.
	other := start(t)
	other.registered(t)
	mustCtl(t, "decisions", "checkpoint")
	t.Setenv("VEILCTL_STATE", filepath.Join(e.dir, "state"))
	if _, err := ctl(t, "decisions", "verify"); err == nil || !strings.Contains(err.Error(), "not pinned here") {
		t.Errorf("a control plane serving keys of its own verified: %v", err)
	}
	// One that serves the pinned key's id with a key of its own.
	forged := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]any{{"kid": ids[0], "public": base64.StdEncoding.EncodeToString(make([]byte, 32))}})
	}))
	defer forged.Close()
	t.Setenv("VEILCTL_URL", forged.URL)
	if _, err := ctl(t, "decisions", "verify"); err == nil || !strings.Contains(err.Error(), "different public key") {
		t.Errorf("%v", err)
	}
	t.Setenv("VEILCTL_URL", e.url)

	// A rotation adds a key that has to be pinned on purpose.
	mustCtl(t, "issuer", "rotate")
	if _, err := ctl(t, "decisions", "verify"); err == nil || !strings.Contains(err.Error(), "not pinned here") {
		t.Errorf("a rotated key was trusted unasked: %v", err)
	}
	e.pin(t)
	mustCtl(t, "decisions", "verify")
}

func TestALogMustExtendTheNewestCheckpointThisMachineHasSeen(t *testing.T) {
	e := start(t)
	key := e.registered(t)
	tok := strings.TrimSpace(mustCtl(t, "agent", "token", "-agent", "finance-agent", "-key", key))
	e.pin(t)

	// A log with no checkpoint is said to be unanchored, loudly.
	if out := mustCtl(t, "decisions", "verify"); !strings.Contains(out, "WARNING") {
		t.Errorf("%s", out)
	}
	state := filepath.Join(os.Getenv("VEILCTL_STATE"), "last-checkpoint.json")
	if _, err := os.Stat(state); err == nil {
		t.Error("a verification with no checkpoint remembered one")
	}
	e.authorize(t, tok, "files", "read_file", `{}`)
	mustCtl(t, "decisions", "checkpoint")
	mustCtl(t, "decisions", "verify")
	raw, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	var kept seen
	if json.Unmarshal(raw, &kept) != nil || kept.Seq < 2 || kept.Head == "" {
		t.Fatalf("%s", raw)
	}
	if info, _ := os.Stat(state); info.Mode().Perm() != 0o600 {
		t.Errorf("%v", info.Mode())
	}
	e.authorize(t, tok, "files", "read_file", `{}`)
	mustCtl(t, "decisions", "checkpoint")
	mustCtl(t, "decisions", "verify")
	raw, _ = os.ReadFile(state)
	var newer seen
	json.Unmarshal(raw, &newer)
	if newer.Seq <= kept.Seq {
		t.Errorf("the newest checkpoint was not kept: %d then %d", kept.Seq, newer.Seq)
	}

	// This machine has seen a later checkpoint than the log has: it was cut back.
	os.WriteFile(state, []byte(fmt.Sprintf(`{"seq":%d,"head":%q}`, newer.Seq+50, newer.Head)), 0o600)
	if _, err := ctl(t, "decisions", "verify"); err == nil || !strings.Contains(err.Error(), "cut back") {
		t.Errorf("%v", err)
	}
	// It has seen another record at that place: the log was rewritten.
	os.WriteFile(state, []byte(fmt.Sprintf(`{"seq":%d,"head":"deadbeef"}`, newer.Seq)), 0o600)
	if _, err := ctl(t, "decisions", "verify"); err == nil || !strings.Contains(err.Error(), "rewritten") {
		t.Errorf("%v", err)
	}
	// And it never moves back: a failed verification keeps what it had.
	if raw, _ := os.ReadFile(state); !strings.Contains(string(raw), "deadbeef") {
		t.Error("a failed verification changed what was kept")
	}
	// A damaged record of it is said, not ignored.
	os.WriteFile(state, []byte("garbage"), 0o600)
	if _, err := ctl(t, "decisions", "verify"); err == nil || !strings.Contains(err.Error(), "move it away") {
		t.Errorf("%v", err)
	}
}

func TestExtendsSaysWhatIsWrong(t *testing.T) {
	recs := []decisions.Record{{Seq: 1, Hash: "a"}, {Seq: 2, Hash: "b"}, {Seq: 3, Hash: "c"}}
	cps := func(seqs ...int64) []decisions.Checkpoint {
		var out []decisions.Checkpoint
		for _, s := range seqs {
			out = append(out, decisions.Checkpoint{Seq: s})
		}
		return out
	}
	for name, c := range map[string]struct {
		prev seen
		recs []decisions.Record
		cps  []decisions.Checkpoint
		want string
	}{
		"fine":                   {seen{2, "b"}, recs, cps(2, 3), ""},
		"the same checkpoint":    {seen{3, "c"}, recs, cps(3), ""},
		"none returned":          {seen{2, "b"}, recs, nil, "no checkpoints"},
		"the newest is older":    {seen{3, "c"}, recs, cps(2), "cut back"},
		"another record there":   {seen{2, "x"}, recs, cps(3), "rewritten"},
		"the record is gone":     {seen{9, "x"}, recs, cps(9), "no longer holds"},
		"the log ends before it": {seen{3, "c"}, recs[:2], cps(3), "no longer holds"},
	} {
		err := extends(c.prev, c.recs, c.cps)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Whatever the control plane puts in any field, in an answer or in an error,
// is kept from the terminal and from making lines of its own. The proxy
// rewrites every string the real control plane answers with (keys as well as
// values), so a field added later is covered without being listed here.
func TestNothingTheControlPlaneSaysReachesTheTerminalRaw(t *testing.T) {
	const evil = "\x1b[2J\x1b]0;x\x07\r\u202e\u2066\u200b\u0085\u2028\nFORGED-LINE"
	e := start(t)
	key := e.registered(t)
	tok := strings.TrimSpace(mustCtl(t, "agent", "token", "-agent", "finance-agent", "-key", key))
	e.authorize(t, tok, "files", "read_file", `{}`)
	e.authorize(t, "", "files", "read_file", `{}`)
	var ids []string
	for i := 0; i < 3; i++ {
		a := e.authorize(t, tok, "mail", "send_email", fmt.Sprintf(`{"to":"x%d@other.com"}`, i))
		ids = append(ids, a["approval"].(string))
	}
	mustCtl(t, "decisions", "checkpoint")
	e.pin(t)
	mustCtl(t, "decisions", "verify")
	t.Setenv("VEILCTL_APPROVER_TOKEN", carol)
	policyFile := e.file(t, "again.toml", basePolicy)
	var jti string
	raw, _ := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[1])
	var cl struct{ JTI string }
	json.Unmarshal(raw, &cl)
	jti = cl.JTI

	hostile := func(mode string) *httptest.Server {
		target, _ := url.Parse(e.url)
		p := httputil.NewSingleHostReverseProxy(target)
		p.ModifyResponse = func(r *http.Response) error {
			body, _ := io.ReadAll(r.Body)
			r.Body.Close()
			var out []byte
			switch mode {
			case "answers", "long answers":
				add := evil
				if mode == "long answers" {
					add = strings.Repeat("padding ", 30) + evil
				}
				var v any
				if json.Unmarshal(body, &v) != nil {
					out = body
				} else {
					out, _ = json.Marshal(taint(v, add))
				}
			case "errors":
				r.StatusCode, r.Status = 500, "500 "+evil
				out, _ = json.Marshal(map[string]string{"error": evil})
			case "errors without a message":
				r.StatusCode, r.Status = 502, "502 "+evil
				out = []byte("not json")
			}
			r.Body = io.NopCloser(bytes.NewReader(out))
			r.ContentLength = int64(len(out))
			r.Header.Set("Content-Length", fmt.Sprint(len(out)))
			r.Header.Set("Content-Type", "application/json")
			return nil
		}
		return httptest.NewServer(p)
	}

	cmds := [][]string{
		{"agent", "list"}, {"agent", "show", "finance-agent"}, {"agent", "unknown"}, {"agent", "risk", "finance-agent"},
		{"approvals"}, {"approvals", "-status", "approved"}, {"approvals", "-status", "denied"},
		{"authz", "list"}, {"authz", "show"}, {"authz", "show", "1"},
		{"authz", "explain", "-agent", "finance-agent", "-server", "mail", "-tool", "send_email", "-args", `{"to":"x@other.com"}`},
		{"authz", "dryrun", policyFile},
		{"decisions", "list"}, {"decisions", "list", "-from", "1", "-limit", "50"}, {"decisions", "verify"}, {"decisions", "checkpoint"},
		{"audit", "claimed"}, {"issuer", "keys"}, {"issuer", "pin"}, {"issuer", "rotate"},
		{"planes"}, {"policy", "list"},
		{"agent", "token", "-agent", "finance-agent", "-key", key},
		{"approve", ids[0], "-note", "ok"}, {"deny", ids[1], "-note", "no"}, {"token", "revoke", jti},
	}
	bad := func(r rune) bool { return r != '\n' && r != '\t' && unsafe(r) }
	for _, mode := range []string{"answers", "long answers", "errors", "errors without a message"} {
		ts := hostile(mode)
		t.Setenv("VEILCTL_URL", ts.URL)
		for _, args := range cmds {
			var buf bytes.Buffer
			err := run(args, &buf)
			shown := buf.String()
			if err != nil {
				var said bytes.Buffer
				report(&said, err)
				shown += "\n" + said.String()
			}
			if i := strings.IndexFunc(shown, bad); i >= 0 {
				t.Errorf("%s: veilctl %s printed U+%04X:\n%q", mode, strings.Join(args, " "), []rune(shown[i:])[0], shown)
			}
			// A policy is a document with lines of its own; nothing else is.
			if args[0] == "authz" && args[1] == "show" {
				continue
			}
			// Everything here is ASCII once written out, so bytes are columns.
			for _, l := range strings.Split(shown, "\n") {
				if len(l) > 80 {
					t.Errorf("%s: veilctl %s left the terminal to wrap %d columns: %q", mode, strings.Join(args, " "), len(l), l)
					break
				}
			}
			for _, l := range strings.Split(shown, "\n") {
				if strings.HasPrefix(strings.TrimSpace(l), "FORGED-LINE") {
					t.Errorf("%s: veilctl %s let the control plane start a line:\n%q", mode, strings.Join(args, " "), shown)
					break
				}
			}
		}
		ts.Close()
	}
}

// taint adds evil to every string in v, and to every key of every object.
func taint(v any, evil string) any {
	switch x := v.(type) {
	case string:
		return x + evil
	case []any:
		for i := range x {
			x[i] = taint(x[i], evil)
		}
		return x
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			out[k+evil] = taint(e, evil)
		}
		return out
	}
	return v
}

func TestAPinnedKeyFileThatIsDamagedIsRefused(t *testing.T) {
	e := start(t)
	e.registered(t)
	ids := e.pin(t)
	path := filepath.Join(os.Getenv("VEILCTL_STATE"), "issuer-keys")
	raw, _ := os.ReadFile(path)
	pub := strings.Fields(string(raw))[1]
	for name, text := range map[string]string{
		"an id that is not the key's":    "0000000000000000 " + pub + "\n",
		"a line with no key":             ids[0] + "\n",
		"a key that is not base64":       ids[0] + " ???\n",
		"nothing but comments and blank": "# none\n\n",
		"two keys with one id":           ids[0] + " " + pub + "\n" + ids[0] + " " + pub + "\n",
	} {
		os.WriteFile(path, []byte(text), 0o600)
		if _, err := ctl(t, "decisions", "verify"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEveryThingPrintedIsCleanedEvenWhenAFieldForgotToBe(t *testing.T) {
	var out bytes.Buffer
	w := &cleanWriter{w: &out}
	in := "ok \x1b[2J‮⁦​ line\nnext\tcol é日本\r"
	// Cut at every byte, so a rune split between writes is still one rune.
	for cut := 0; cut <= len(in); cut++ {
		out.Reset()
		w = &cleanWriter{w: &out}
		w.Write([]byte(in[:cut]))
		w.Write([]byte(in[cut:]))
		if got, want := out.String(), text(in); got != want {
			t.Fatalf("cut at %d: %q, want %q", cut, got, want)
		}
	}
	if got := out.String(); strings.ContainsAny(got, "\x1b‮⁦​\r") || !strings.Contains(got, "é日本") || !strings.Contains(got, "line\nnext\tcol") {
		t.Errorf("%q", got)
	}
}

// A pin is the key, not its 64-bit id: a key that has the same id and other
// bytes is not the pinned key. The test makes ids collide, which cannot be
// done with real keys at this cost.
func TestAKeyThatSharesAnIdWithAPinnedKeyIsNotThePinnedKey(t *testing.T) {
	e := start(t)
	e.registered(t)
	kids := e.pin(t)
	pins, err := loadPins()
	if err != nil {
		t.Fatal(err)
	}
	other := make([]byte, 32)
	other[0] = 9
	for name, served := range map[string]token.PublicKey{
		"the same id, other bytes": {KID: kids[0], Public: base64.StdEncoding.EncodeToString(other)},
		"another id":               {KID: "ffffffffffffffff", Public: base64.StdEncoding.EncodeToString(other)},
	} {
		if found, _ := pinnedKey(pins, served); found {
			t.Errorf("%s: satisfied a pin", name)
		}
	}
	if found, same := pinnedKey(pins, pins[0]); !found || !same {
		t.Error("the pinned key itself did not match")
	}
	// Pinning by a colliding id is refused too: two keys cannot share one.
	old := keyID
	defer func() { keyID = old }()
	keyID = func([]byte) string { return kids[0] }
	forged := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]any{{"kid": kids[0], "public": base64.StdEncoding.EncodeToString(other)}})
	}))
	defer forged.Close()
	t.Setenv("VEILCTL_URL", forged.URL)
	if _, err := ctl(t, "decisions", "verify"); err == nil || !strings.Contains(err.Error(), "different public key") {
		t.Errorf("a key with a pinned id verified: %v", err)
	}
	fp := strings.Join(strings.Fields(fingerprintOf(other)), "")
	if _, err := ctl(t, "issuer", "pin", "-confirm", fp); err == nil || !strings.Contains(err.Error(), "share the id") {
		t.Errorf("a key with a pinned id was pinned beside it: %v", err)
	}
}

func fingerprintOf(pub []byte) string { return fingerprint(pub) }

// serving is a control plane whose log pages and checkpoints are rewritten on
// the way out, over a real one whose keys and records they come from.
func (e *env) serving(t *testing.T, page func(decisionPage) decisionPage, cps func([]decisions.Checkpoint) []decisions.Checkpoint) {
	t.Helper()
	target, _ := url.Parse(e.url)
	p := httputil.NewSingleHostReverseProxy(target)
	p.ModifyResponse = func(r *http.Response) error {
		body, _ := io.ReadAll(r.Body)
		r.Body.Close()
		switch r.Request.URL.Path {
		case "/v1/decisions":
			var pg decisionPage
			if json.Unmarshal(body, &pg) == nil {
				body, _ = json.Marshal(page(pg))
			}
		case "/v1/decisions/checkpoints":
			var list []decisions.Checkpoint
			if json.Unmarshal(body, &list) == nil {
				body, _ = json.Marshal(cps(list))
			}
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Length", fmt.Sprint(len(body)))
		return nil
	}
	ts := httptest.NewServer(p)
	t.Cleanup(ts.Close)
	t.Setenv("VEILCTL_URL", ts.URL)
}

func TestALogWithItsStartDroppedOrItsEndCutIsNotAccepted(t *testing.T) {
	e := start(t)
	key := e.registered(t)
	tok := strings.TrimSpace(mustCtl(t, "agent", "token", "-agent", "finance-agent", "-key", key))
	for i := 0; i < 3; i++ {
		e.authorize(t, tok, "files", "read_file", `{}`)
	}
	mustCtl(t, "decisions", "checkpoint")
	e.authorize(t, tok, "files", "read_file", `{}`)
	e.authorize(t, tok, "files", "read_file", `{}`)
	mustCtl(t, "decisions", "checkpoint")
	e.pin(t)
	real := e.url
	mustCtl(t, "decisions", "verify")
	var kept seen
	raw, _ := os.ReadFile(filepath.Join(os.Getenv("VEILCTL_STATE"), "last-checkpoint.json"))
	json.Unmarshal(raw, &kept)
	if kept.Seq < 8 {
		t.Fatalf("%+v", kept)
	}

	// The first records dropped, the rest relinked from nothing and rehashed,
	// and no checkpoint served that would give it away.
	e.serving(t, func(p decisionPage) decisionPage {
		var out []decisions.Record
		prev := ""
		for _, r := range p.Records[4:] {
			r.Prev = prev
			r.Hash = decisions.Hash(r.Seq, r.Prev, r.TimeMs, r.Kind, r.Body)
			prev = r.Hash
			out = append(out, r)
		}
		p.Records = out
		return p
	}, func([]decisions.Checkpoint) []decisions.Checkpoint { return nil })
	pinsFile := filepath.Join(os.Getenv("VEILCTL_STATE"), "issuer-keys")
	t.Setenv("VEILCTL_ISSUER_KEYS", pinsFile)
	t.Setenv("VEILCTL_STATE", t.TempDir()) // nothing seen before: only the start can give it away
	if _, err := ctl(t, "decisions", "verify"); err == nil || !strings.Contains(err.Error(), "does not start at its first record") {
		t.Errorf("a log with its start dropped: %v", err)
	}

	// The tail cut off below the checkpoint this machine saved, with the
	// checkpoints cut to match: nothing in what is served is inconsistent
	// except that it is shorter than what was verified before.
	t.Setenv("VEILCTL_URL", real)
	stateDir := filepath.Join(e.dir, "state")
	t.Setenv("VEILCTL_STATE", stateDir)
	e.serving(t, func(p decisionPage) decisionPage {
		var out []decisions.Record
		for _, r := range p.Records {
			if r.Seq <= kept.Seq-3 {
				out = append(out, r)
			}
		}
		p.Records = out
		return p
	}, func(l []decisions.Checkpoint) []decisions.Checkpoint {
		var out []decisions.Checkpoint
		for _, c := range l {
			if c.Seq <= kept.Seq-3 {
				out = append(out, c)
			}
		}
		return out
	})
	if _, err := ctl(t, "decisions", "verify"); err == nil || !strings.Contains(err.Error(), "cut back") {
		t.Errorf("a truncated log: %v", err)
	}
	// Cut to the same length, but with every checkpoint hidden.
	e.serving(t, func(p decisionPage) decisionPage {
		var out []decisions.Record
		for _, r := range p.Records {
			if r.Seq <= kept.Seq-3 {
				out = append(out, r)
			}
		}
		p.Records = out
		return p
	}, func([]decisions.Checkpoint) []decisions.Checkpoint { return nil })
	if _, err := ctl(t, "decisions", "verify"); err == nil || !strings.Contains(err.Error(), "no checkpoints") {
		t.Errorf("a truncated log with its checkpoints hidden: %v", err)
	}
	// And the saved checkpoint is where it was.
	if raw2, _ := os.ReadFile(filepath.Join(stateDir, "last-checkpoint.json")); !bytes.Equal(raw, raw2) {
		t.Errorf("a failed verification moved the saved checkpoint: %s", raw2)
	}
}
