package server

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/veil/controlplane/agents"
	"github.com/Vasant18/veil/controlplane/store"
	"github.com/Vasant18/veil/controlplane/token"
)

const (
	carolToken = "approver-carol-0123456789"
	daveToken  = "approver-dave-0123456789"
	aliceToken = "approver-alice-0123456789"
)

var epoch = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

type shield struct {
	*httptest.Server
	srv   *Server
	st    *store.Store
	db    string
	mu    sync.Mutex
	now   time.Time
	priv  ed25519.PrivateKey
	kid   string
	agent string
}

func (s *shield) clockNow() time.Time { s.mu.Lock(); defer s.mu.Unlock(); return s.now }
func (s *shield) advance(d time.Duration) {
	s.mu.Lock()
	s.now = s.now.Add(d)
	s.mu.Unlock()
}

// startShield starts a control plane with tokens on, a clock the test moves,
// and one registered agent, finance-agent.
func startShield(t *testing.T) *shield {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "cp.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, adminToken, map[string]string{"laptop": planeToken, "ci": ciToken})
	if err != nil {
		t.Fatal(err)
	}
	sh := &shield{srv: srv, st: st, db: dbPath, now: epoch, agent: "finance-agent"}
	srv.clock = sh.clockNow
	st.SetClock(sh.clockNow)
	iss, err := token.NewIssuer(epoch)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetIssuer(iss)
	if err := srv.SetApprovers(map[string]string{"carol": carolToken, "dave": daveToken, "alice": aliceToken}); err != nil {
		t.Fatal(err)
	}
	sh.Server = httptest.NewServer(srv.Handler())
	t.Cleanup(func() { sh.Close(); st.Close() })

	priv, pub := newKey(t)
	sh.priv, sh.kid = priv, agents.KeyID(pub)
	body := fmt.Sprintf(`{"name":"finance-agent","owner":"alice","roles":["finance-reader"],"keys":[%q]}`, agents.EncodePublic(pub))
	if code, out := call(t, sh.Server, adminToken, "POST", "/v1/agents", body); code != http.StatusCreated {
		t.Fatalf("%d %s", code, out)
	}
	return sh
}

func newKey(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func (s *shield) login(t *testing.T, mod func(*token.LoginRequest)) (int, string) {
	t.Helper()
	nonce, _ := token.NewNonce()
	req := token.LoginRequest{Agent: s.agent, KeyID: s.kid, TimeMs: s.clockNow().UnixMilli(), Nonce: nonce}
	if mod != nil {
		mod(&req)
	}
	body, err := token.SignLogin(s.priv, req)
	if err != nil {
		t.Fatal(err)
	}
	return call(t, s.Server, "", "POST", "/v1/agent/token", string(body))
}

func (s *shield) token(t *testing.T, mod func(*token.LoginRequest)) (string, string) {
	t.Helper()
	code, out := s.login(t, mod)
	if code != http.StatusOK {
		t.Fatalf("login: %d %s", code, out)
	}
	var r struct{ Token, JTI string }
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Token == "" || r.JTI == "" {
		t.Fatalf("%v %s", err, out)
	}
	return r.Token, r.JTI
}

func TestAnAgentLogsInWithItsKey(t *testing.T) {
	s := startShield(t)
	tok, jti := s.token(t, nil)
	a, c, err := s.srv.principal(context.Background(), tok, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if a.Name != "finance-agent" || c.JTI != jti || c.Exp-c.Iat != int64(token.DefaultTTL.Seconds()) {
		t.Fatalf("%+v %+v", a, c)
	}
	// A shorter lifetime is honoured; a longer one is refused outright.
	short, _ := s.token(t, func(r *token.LoginRequest) { r.TTLSeconds = 30 })
	_, c, _ = s.srv.principal(context.Background(), short, "laptop")
	if c.Exp-c.Iat != 30 {
		t.Errorf("ttl %d", c.Exp-c.Iat)
	}
	if code, _ := s.login(t, func(r *token.LoginRequest) { r.TTLSeconds = 3600 }); code != http.StatusBadRequest {
		t.Errorf("an hour-long token: %d", code)
	}
}

func TestEveryWayALoginFailsBeforeProofReadsTheSame(t *testing.T) {
	s := startShield(t)
	otherPriv, otherPub := newKey(t)
	call(t, s.Server, adminToken, "POST", "/v1/agents", fmt.Sprintf(`{"name":"ops-agent","owner":"bob","keys":[%q]}`, agents.EncodePublic(otherPub)))
	call(t, s.Server, adminToken, "POST", "/v1/agents", `{"name":"idle-agent","owner":"bob"}`)

	_, strangerPub := newKey(t)
	strangerPriv, _ := newKey(t)
	cases := map[string]func(*token.LoginRequest){
		"an unknown key":          func(r *token.LoginRequest) { r.KeyID = agents.KeyID(strangerPub) },
		"another agent's name":    func(r *token.LoginRequest) { r.Agent = "ops-agent" },
		"a name that is not real": func(r *token.LoginRequest) { r.Agent = "nobody" },
	}
	var messages []string
	for name, mod := range cases {
		code, out := s.login(t, mod)
		if code != http.StatusUnauthorized {
			t.Errorf("%s: %d %s", name, code, out)
		}
		messages = append(messages, out)
	}
	// A signature from a key that is not the claimed one.
	nonce, _ := token.NewNonce()
	body, _ := token.SignLogin(strangerPriv, token.LoginRequest{Agent: "finance-agent", KeyID: s.kid, TimeMs: epoch.UnixMilli(), Nonce: nonce})
	code, out := call(t, s.Server, "", "POST", "/v1/agent/token", string(body))
	if code != http.StatusUnauthorized {
		t.Errorf("a forged signature: %d %s", code, out)
	}
	messages = append(messages, out)
	// ops-agent's key signing a request for finance-agent.
	body, _ = token.SignLogin(otherPriv, token.LoginRequest{Agent: "finance-agent", KeyID: agents.KeyID(otherPub), TimeMs: epoch.UnixMilli(), Nonce: nonce})
	if code, out = call(t, s.Server, "", "POST", "/v1/agent/token", string(body)); code != http.StatusUnauthorized {
		t.Errorf("one agent logging in as another: %d %s", code, out)
	}
	messages = append(messages, out)
	// A disabled agent.
	call(t, s.Server, adminToken, "POST", "/v1/agents/finance-agent/disable", "")
	code, out = s.login(t, nil)
	if code != http.StatusUnauthorized {
		t.Errorf("a disabled agent: %d %s", code, out)
	}
	messages = append(messages, out)
	for _, m := range messages {
		if m != messages[0] {
			t.Errorf("failures can be told apart:\n%s\n%s", messages[0], m)
		}
	}
	// Garbage is a bad request, not a refusal.
	for _, b := range []string{`{}`, `not json`, `{"request":"!!","signature":"!!"}`, `{"request":"e30=","signature":"AAAA"}`} {
		if code, _ := call(t, s.Server, "", "POST", "/v1/agent/token", b); code != http.StatusBadRequest {
			t.Errorf("%q: %d", b, code)
		}
	}
}

func TestALoginCannotBeReplayedOrAged(t *testing.T) {
	s := startShield(t)
	nonce, _ := token.NewNonce()
	body, _ := token.SignLogin(s.priv, token.LoginRequest{Agent: s.agent, KeyID: s.kid, TimeMs: epoch.UnixMilli(), Nonce: nonce})
	if code, out := call(t, s.Server, "", "POST", "/v1/agent/token", string(body)); code != 200 {
		t.Fatalf("%d %s", code, out)
	}
	code, out := call(t, s.Server, "", "POST", "/v1/agent/token", string(body))
	if code != http.StatusUnauthorized || !strings.Contains(out, "used before") {
		t.Errorf("a replayed login: %d %s", code, out)
	}
	// Still a replay long after, while the request would be fresh no longer.
	s.advance(token.LoginWindow + time.Second)
	if code, out = call(t, s.Server, "", "POST", "/v1/agent/token", string(body)); code != http.StatusUnauthorized {
		t.Errorf("a replay past the window: %d %s", code, out)
	}
	// Clock skew in either direction.
	if code, out = s.login(t, func(r *token.LoginRequest) { r.TimeMs = s.clockNow().Add(-token.LoginWindow - time.Second).UnixMilli() }); code != http.StatusUnauthorized || !strings.Contains(out, "clock") {
		t.Errorf("an old request: %d %s", code, out)
	}
	if code, out = s.login(t, func(r *token.LoginRequest) { r.TimeMs = s.clockNow().Add(token.LoginWindow + time.Second).UnixMilli() }); code != http.StatusUnauthorized || !strings.Contains(out, "clock") {
		t.Errorf("a request from the future: %d %s", code, out)
	}
	if code, out = s.login(t, func(r *token.LoginRequest) { r.TimeMs = s.clockNow().Add(-token.LoginWindow + time.Second).UnixMilli() }); code != 200 {
		t.Errorf("a request just inside the window: %d %s", code, out)
	}
}

func TestANonceOutlivesTheWholeFreshnessWindowOfItsRequest(t *testing.T) {
	s := startShield(t)
	// An agent whose clock runs a minute fast is fresh for two minutes.
	nonce, _ := token.NewNonce()
	ahead := token.LoginRequest{Agent: s.agent, KeyID: s.kid, TimeMs: epoch.Add(59 * time.Second).UnixMilli(), Nonce: nonce}
	body, _ := token.SignLogin(s.priv, ahead)
	if code, out := call(t, s.Server, "", "POST", "/v1/agent/token", string(body)); code != 200 {
		t.Fatalf("%d %s", code, out)
	}
	s.advance(118 * time.Second)
	code, out := call(t, s.Server, "", "POST", "/v1/agent/token", string(body))
	if code != http.StatusUnauthorized || !strings.Contains(out, "used before") {
		t.Errorf("a replay still inside its window: %d %s", code, out)
	}
}

func TestScopesNeedAPolicyAndStayInsideTheRoles(t *testing.T) {
	s := startShield(t)
	if code, out := s.login(t, func(r *token.LoginRequest) { r.Scopes = []string{"files:read_*"} }); code != http.StatusConflict {
		t.Errorf("scopes with no policy: %d %s", code, out)
	}
	if code, out := call(t, s.Server, adminToken, "POST", "/v1/authz/policies?activate=1", `
[[role]]
name = "finance-reader"
allow = ["files:read_*", "db:query"]`); code != http.StatusCreated {
		t.Fatalf("%d %s", code, out)
	}
	tok, _ := s.token(t, func(r *token.LoginRequest) { r.Scopes = []string{"files:read_file", "files:read_*"} })
	_, c, _ := s.srv.principal(context.Background(), tok, "laptop")
	if len(c.Scopes) != 2 {
		t.Errorf("%v", c.Scopes)
	}
	if code, out := s.login(t, func(r *token.LoginRequest) { r.Scopes = []string{"files:read_x", "db:drop"} }); code != http.StatusForbidden || !strings.Contains(out, "db:drop") {
		t.Errorf("a scope beyond the roles: %d %s", code, out)
	}
	if code, out := s.login(t, func(r *token.LoginRequest) { r.Scopes = []string{"files:*"} }); code != http.StatusForbidden {
		t.Errorf("a scope wider than the role's permission: %d %s", code, out)
	}
}

func TestEverythingThatCanEndATokenEndsIt(t *testing.T) {
	ctx := context.Background()
	s := startShield(t)
	bad := func(tok, plane, want string) {
		t.Helper()
		_, _, err := s.srv.principal(ctx, tok, plane)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}

	tok, jti := s.token(t, nil)
	parts := strings.Split(tok, ".")
	sig := []byte(parts[2])
	if sig[3] == 'A' {
		sig[3] = 'B'
	} else {
		sig[3] = 'A'
	}
	bad(parts[0]+"."+parts[1]+"."+string(sig), "laptop", "signature")
	bad("garbage", "laptop", "not a token")
	bad("", "laptop", "not a token")

	// It is for the plane it names, or for any.
	scoped, _ := s.token(t, func(r *token.LoginRequest) { r.Aud = []string{"ci"} })
	if _, _, err := s.srv.principal(ctx, scoped, "ci"); err != nil {
		t.Errorf("the plane it names: %v", err)
	}
	bad(scoped, "laptop", "not for this data plane")
	if _, _, err := s.srv.principal(ctx, tok, "anything"); err != nil {
		t.Errorf("a token for any plane: %v", err)
	}

	// Revoking one token leaves the others.
	other, _ := s.token(t, nil)
	if code, _ := call(t, s.Server, planeToken, "POST", "/v1/tokens/"+jti+"/revoke", ""); code != http.StatusUnauthorized {
		t.Errorf("a plane revoked a token: %d", code)
	}
	if code, out := call(t, s.Server, adminToken, "POST", "/v1/tokens/"+jti+"/revoke", ""); code != http.StatusNoContent {
		t.Fatalf("%d %s", code, out)
	}
	bad(tok, "laptop", "revoked")
	if _, _, err := s.srv.principal(ctx, other, "laptop"); err != nil {
		t.Errorf("an unrelated token: %v", err)
	}
	for _, bad := range []string{"x", "abcdefgh%20ij", "abcdefgh.ij"} {
		if code, _ := call(t, s.Server, adminToken, "POST", "/v1/tokens/"+bad+"/revoke", ""); code != http.StatusBadRequest {
			t.Errorf("the id %q: %d", bad, code)
		}
	}

	// A disabled agent's tokens stop, and work again with the agent.
	call(t, s.Server, adminToken, "POST", "/v1/agents/finance-agent/disable", "")
	bad(other, "laptop", "disabled")
	call(t, s.Server, adminToken, "POST", "/v1/agents/finance-agent/enable", "")
	if _, _, err := s.srv.principal(ctx, other, "laptop"); err != nil {
		t.Errorf("an enabled agent: %v", err)
	}

	// Taking away the key that logged in ends the token; another key does not.
	_, pub2 := newKey(t)
	call(t, s.Server, adminToken, "POST", "/v1/agents/finance-agent/keys", fmt.Sprintf(`{"key":%q}`, agents.EncodePublic(pub2)))
	call(t, s.Server, adminToken, "DELETE", "/v1/agents/finance-agent/keys/"+agents.KeyID(pub2), "")
	if _, _, err := s.srv.principal(ctx, other, "laptop"); err != nil {
		t.Errorf("removing another key ended it: %v", err)
	}
	call(t, s.Server, adminToken, "DELETE", "/v1/agents/finance-agent/keys/"+s.kid, "")
	bad(other, "laptop", "key that logged in")

	// Time ends the rest.
	s.advance(token.DefaultTTL)
	bad(other, "laptop", "expired")
}

func TestATokenMustMatchTheKeyItLoggedInWith(t *testing.T) {
	s := startShield(t)
	call(t, s.Server, adminToken, "POST", "/v1/agents", `{"name":"ops-agent","owner":"bob"}`)
	now := s.clockNow()
	tok, _, err := s.srv.issuer.Sign(token.Claims{Sub: "ops-agent", Iat: now.Unix(), Exp: now.Add(time.Minute).Unix(), LoginKey: s.kid})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.srv.principal(context.Background(), tok, "laptop"); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("a token for one agent on another's key: %v", err)
	}
}

func TestRotatingTheIssuerKeyLeavesLiveTokensWorking(t *testing.T) {
	s := startShield(t)
	tok, _ := s.token(t, nil)
	if code, _ := call(t, s.Server, planeToken, "POST", "/v1/issuer/rotate", ""); code != http.StatusUnauthorized {
		t.Errorf("a plane rotated the issuer key: %d", code)
	}
	if code, out := call(t, s.Server, adminToken, "POST", "/v1/issuer/rotate", ""); code != 200 {
		t.Fatalf("%d %s", code, out)
	}
	if _, _, err := s.srv.principal(context.Background(), tok, "laptop"); err != nil {
		t.Errorf("a token from before the rotation: %v", err)
	}
	code, out := call(t, s.Server, "", "GET", "/v1/agent/keys", "")
	var keys []token.PublicKey
	if code != 200 || json.Unmarshal([]byte(out), &keys) != nil || len(keys) != 2 {
		t.Fatalf("%d %s", code, out)
	}
	if strings.Contains(out, "seed") {
		t.Errorf("the published keys carry a seed: %s", out)
	}
}

func TestTokensAreOffWithoutAnIssuer(t *testing.T) {
	ts := start(t)
	if code, _ := call(t, ts, "", "POST", "/v1/agent/token", `{}`); code != http.StatusNotImplemented {
		t.Errorf("login: %d", code)
	}
	if code, _ := call(t, ts, "", "GET", "/v1/agent/keys", ""); code != http.StatusNotImplemented {
		t.Errorf("keys: %d", code)
	}
	st, _ := store.Open(filepath.Join(t.TempDir(), "x.db"))
	defer st.Close()
	srv, _ := New(st, adminToken, nil)
	if _, _, err := srv.principal(context.Background(), "v1.a.b", "p"); err == nil {
		t.Error("a token was accepted with no issuer")
	}
}
