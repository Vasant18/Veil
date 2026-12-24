package token

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func claims(now time.Time, ttl time.Duration) Claims {
	return Claims{Sub: "finance-agent", Roles: []string{"finance-reader"}, Iat: now.Unix(), Exp: now.Add(ttl).Unix(), LoginKey: "0123456789abcdef"}
}

func newIssuer(t *testing.T) *Issuer {
	t.Helper()
	i, err := NewIssuer(t0)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func TestATokenChecksOutAndNamesWhoItIsFor(t *testing.T) {
	i := newIssuer(t)
	tok, _, err := i.Sign(claims(t0, 5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	c, err := i.Verify(tok, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if c.Sub != "finance-agent" || c.Iss != "veilcp" || c.JTI == "" || c.KID == "" || c.LoginKey == "" {
		t.Fatalf("%+v", c)
	}
	other, _, _ := i.Sign(claims(t0, 5*time.Minute))
	c2, _ := i.Verify(other, t0)
	if c2.JTI == c.JTI {
		t.Error("two tokens share an id")
	}
}

func TestExpiryAndLifetimeLimits(t *testing.T) {
	i := newIssuer(t)
	tok, _, _ := i.Sign(claims(t0, 5*time.Minute))
	if _, err := i.Verify(tok, t0.Add(5*time.Minute-time.Second)); err != nil {
		t.Errorf("a token before its expiry: %v", err)
	}
	if _, err := i.Verify(tok, t0.Add(5*time.Minute)); err != ErrExpired {
		t.Errorf("a token at its expiry: %v", err)
	}
	if _, _, err := i.Sign(claims(t0, MaxTTL+time.Second)); err == nil {
		t.Error("a token past the longest lifetime was signed")
	}
	if _, _, err := i.Sign(claims(t0, 0)); err == nil {
		t.Error("a token that never lived was signed")
	}
	// A token signed by a key holder who ignored the limit is refused too.
	long := claims(t0, 2*MaxTTL)
	long.Iss, long.JTI = "veilcp", "x"
	kid, priv := i.current()
	long.KID = kid
	payload, _ := json.Marshal(long)
	body := base64.RawURLEncoding.EncodeToString(payload)
	forged := "v1." + body + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(tokenDomain+body)))
	if _, err := i.Verify(forged, t0); err != ErrBadToken {
		t.Errorf("an over-long token signed with the real key: %v", err)
	}
	future := claims(t0.Add(time.Hour), 5*time.Minute)
	ft, _, _ := i.Sign(future)
	if _, err := i.Verify(ft, t0); err != ErrNotYet {
		t.Errorf("a token from the future: %v", err)
	}
}

func TestEveryAlterationOfATokenIsRefused(t *testing.T) {
	i := newIssuer(t)
	tok, _, _ := i.Sign(claims(t0, 5*time.Minute))
	parts := strings.Split(tok, ".")
	flip := func(s string, at int) string {
		b := []byte(s)
		if b[at] == 'A' {
			b[at] = 'B'
		} else {
			b[at] = 'A'
		}
		return string(b)
	}
	for _, c := range []struct{ name, tok string }{
		{"claims", parts[0] + "." + flip(parts[1], 10) + "." + parts[2]},
		{"signature", parts[0] + "." + parts[1] + "." + flip(parts[2], 3)},
		{"version", "v2." + parts[1] + "." + parts[2]},
		{"no signature", parts[0] + "." + parts[1]},
		{"extra part", tok + ".x"},
		{"empty", ""},
		{"padding", parts[0] + "." + parts[1] + "=." + parts[2]},
		{"huge", strings.Repeat("a", 5000)},
	} {
		if _, err := i.Verify(c.tok, t0); err == nil {
			t.Errorf("%s: an altered token was accepted", c.name)
		}
	}
	// Claims the issuer did not sign, with a signature from another issuer.
	other := newIssuer(t)
	foreign, _, _ := other.Sign(claims(t0, 5*time.Minute))
	if _, err := i.Verify(foreign, t0); err != ErrSignature {
		t.Errorf("another issuer's token: %v", err)
	}
	// Unknown fields are refused, so claims cannot carry extras.
	kid, priv := i.current()
	body := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"veilcp","sub":"a","jti":"j","lk":"k","iat":` + itoa(t0.Unix()) + `,"exp":` + itoa(t0.Unix()+60) + `,"kid":"` + kid + `","admin":true}`))
	extra := "v1." + body + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(tokenDomain+body)))
	if _, err := i.Verify(extra, t0); err != ErrBadToken {
		t.Errorf("a token with an unknown claim: %v", err)
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestATokenSignatureIsNotAnotherKindOfSignature(t *testing.T) {
	i := newIssuer(t)
	// The same bytes signed for another purpose are not a token's signature.
	kid, priv := i.current()
	c := claims(t0, 5*time.Minute)
	c.Iss, c.JTI, c.KID = "veilcp", "j", kid
	payload, _ := json.Marshal(c)
	body := base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(priv, []byte("veil decision checkpoint v1\x00"+body))
	if _, err := i.Verify("v1."+body+"."+base64.RawURLEncoding.EncodeToString(sig), t0); err != ErrSignature {
		t.Errorf("a checkpoint's signature passed as a token's: %v", err)
	}
	k2, sig2 := i.SignRaw("veil decision checkpoint v1\x00", []byte("m"))
	if !i.VerifyRaw(k2, "veil decision checkpoint v1\x00", []byte("m"), sig2) {
		t.Error("a raw signature does not check")
	}
	if i.VerifyRaw(k2, tokenDomain, []byte("m"), sig2) {
		t.Error("a raw signature checks under another domain")
	}
	if i.VerifyRaw("0000000000000000", "veil decision checkpoint v1\x00", []byte("m"), sig2) {
		t.Error("a raw signature checks under an unknown key")
	}
}

func TestRotationKeepsOldTokensForTheirLifetimeOnly(t *testing.T) {
	i := newIssuer(t)
	old, _, _ := i.Sign(claims(t0, 5*time.Minute))
	oldKey, oldPriv := i.current()
	t1 := t0.Add(time.Minute)
	newKey, err := i.Rotate(t1)
	if err != nil || newKey == oldKey {
		t.Fatalf("%v %s %s", err, newKey, oldKey)
	}
	if _, err := i.Verify(old, t1.Add(time.Second)); err != nil {
		t.Errorf("a token signed before the rotation: %v", err)
	}
	fresh, _, _ := i.Sign(claims(t1, 5*time.Minute))
	if c, _ := i.Verify(fresh, t1); c == nil || c.KID != newKey {
		t.Errorf("a new token is not signed by the new key: %+v", c)
	}
	// Past the longest a token can live, the retired key checks nothing.
	late := t1.Add(MaxTTL + LoginWindow + time.Second)
	forged := claims(late, 5*time.Minute)
	forged.Iss, forged.JTI, forged.KID = "veilcp", "j", oldKey
	if err := i.Tidy(late); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(forged)
	body := base64.RawURLEncoding.EncodeToString(payload)
	// Signed with the real retired key, as if its seed had leaked.
	sig := ed25519.Sign(oldPriv, []byte(tokenDomain+body))
	if _, err := i.Verify("v1."+body+"."+base64.RawURLEncoding.EncodeToString(sig), late); err != ErrSignature {
		t.Errorf("a retired key past its grace: %v", err)
	}
	pubs := i.Public()
	if len(pubs) != 2 {
		t.Fatalf("%d public keys listed, want both", len(pubs))
	}
	if pubs[0].RetiredMs == 0 || pubs[1].RetiredMs != 0 {
		t.Errorf("%+v", pubs)
	}
}

func TestTheKeyFileSurvivesARestartAndIsKeptPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "issuer.json")
	a, err := OpenIssuer(path, t0)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", err, info)
	}
	tok, _, _ := a.Sign(claims(t0, 5*time.Minute))
	if _, err := a.Rotate(t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	b, err := OpenIssuer(path, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Verify(tok, t0.Add(time.Minute)); err != nil {
		t.Errorf("a token from before the restart: %v", err)
	}
	if len(b.Public()) != 2 {
		t.Errorf("%d keys after a restart", len(b.Public()))
	}
	os.Chmod(path, 0o644)
	if _, err := OpenIssuer(path, t0); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("a world-readable key file: %v", err)
	}
	os.Chmod(path, 0o600)
	// A key file whose public half does not match its id is refused.
	raw, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(raw), `"kid": "`, `"kid": "0`, 1)), 0o600)
	if _, err := OpenIssuer(path, t0); err == nil {
		t.Error("a key file with a wrong id was opened")
	}
	// Erased seeds stay erased in the file.
	c, _ := OpenIssuer(filepath.Join(t.TempDir(), "i.json"), t0)
	c.Rotate(t0)
	if err := c.Tidy(t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(c.path)
	if strings.Count(string(raw), `"seed"`) != 1 {
		t.Errorf("a retired key's seed is still in the file:\n%s", raw)
	}
}

func TestLoginRequestsAreSignedAsBytes(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	nonce, _ := NewNonce()
	req := LoginRequest{Agent: "finance-agent", KeyID: "0123456789abcdef", TimeMs: t0.UnixMilli(), Nonce: nonce, Scopes: []string{"files:read_*"}}
	body, err := SignLogin(priv, req)
	if err != nil {
		t.Fatal(err)
	}
	var l Login
	if err := json.Unmarshal(body, &l); err != nil {
		t.Fatal(err)
	}
	got, signed, sig, err := l.Open()
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(priv.Public().(ed25519.PublicKey), signed, sig) {
		t.Error("the signature does not cover what Open returns")
	}
	if got.Agent != req.Agent || got.Nonce != nonce {
		t.Errorf("%+v", got)
	}
	if err := got.Check(); err != nil {
		t.Error(err)
	}
	// What is signed is not a token's signing input.
	if ed25519.Verify(priv.Public().(ed25519.PublicKey), []byte(strings.TrimPrefix(string(signed), loginDomain)), sig) {
		t.Error("the login signature has no domain")
	}
	l.Request = base64.StdEncoding.EncodeToString([]byte(`{"agent":"a","key_id":"x","extra":1}`))
	if _, _, _, err := l.Open(); err == nil {
		t.Error("a request with an unknown field opened")
	}
}

func TestLoginRequestChecks(t *testing.T) {
	ok := LoginRequest{Agent: "a", KeyID: "0123456789abcdef", Nonce: strings.Repeat("n", 16)}
	if err := ok.Check(); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*LoginRequest){
		"agent":     func(r *LoginRequest) { r.Agent = "a b" },
		"key":       func(r *LoginRequest) { r.KeyID = "short" },
		"nonce":     func(r *LoginRequest) { r.Nonce = "short" },
		"scope":     func(r *LoginRequest) { r.Scopes = []string{"nocolon"} },
		"many":      func(r *LoginRequest) { r.Scopes = make([]string, 40) },
		"aud":       func(r *LoginRequest) { r.Aud = []string{"a b"} },
		"ttl":       func(r *LoginRequest) { r.TTLSeconds = int(MaxTTL.Seconds()) + 1 },
		"negative":  func(r *LoginRequest) { r.TTLSeconds = -1 },
		"scopeAny":  func(r *LoginRequest) { r.Scopes = []string{"*:*", "bad scope:x"} },
		"scopeLong": func(r *LoginRequest) { r.Scopes = []string{strings.Repeat("a", 70) + ":x"} },
	} {
		r := ok
		mod(&r)
		if r.Check() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	r := ok
	r.Scopes = []string{"*:*", "github:read_*"}
	if r.Check() != nil {
		t.Error("wildcard scopes refused")
	}
	if r.TTL() != DefaultTTL {
		t.Errorf("%v", r.TTL())
	}
}

func FuzzVerify(f *testing.F) {
	i, _ := NewIssuer(t0)
	good, _, _ := i.Sign(claims(t0, 5*time.Minute))
	f.Add(good)
	f.Add("v1..")
	f.Add("v1.e30.AAAA")
	f.Fuzz(func(t *testing.T, s string) {
		c, err := i.Verify(s, t0)
		if err == nil && (c == nil || c.Sub == "") {
			t.Errorf("accepted %q without a subject", s)
		}
	})
}

// FuzzLogin reads a login body the way the control plane does: whatever it
// holds, opening and checking it never panics, and a request that opens has
// been read strictly (nothing was dropped) and is one an agent could have
// signed.
func FuzzLogin(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_ = pub
	good, _ := SignLogin(priv, LoginRequest{Agent: "finance-agent", KeyID: "0123456789abcdef", TimeMs: 1, Nonce: "aaaaaaaaaaaaaaaa", Scopes: []string{"files:read_*"}, Aud: []string{"laptop"}, TTLSeconds: 60})
	f.Add(good)
	f.Add([]byte(`{"request":"e30=","signature":""}`))
	f.Add([]byte(`{"request":"","signature":"AAAA"}`))
	f.Add([]byte(`[]`))
	extra := base64.StdEncoding.EncodeToString([]byte(`{"agent":"a","key_id":"0123456789abcdef","time_ms":1,"nonce":"aaaaaaaaaaaaaaaa","extra":1}`))
	f.Add([]byte(`{"request":"` + extra + `","signature":"` + base64.StdEncoding.EncodeToString(make([]byte, 64)) + `"}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		var l Login
		if json.Unmarshal(body, &l) != nil {
			return
		}
		req, signed, sig, err := l.Open()
		if err != nil {
			return
		}
		if len(sig) != ed25519.SignatureSize || !bytes.HasPrefix(signed, []byte(loginDomain)) {
			t.Fatalf("an opened login with a %d-byte signature, signed bytes %q", len(sig), signed)
		}
		// What the agent signed is what was read: no field was added by the reader.
		raw := signed[len(loginDomain):]
		var back LoginRequest
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(&back) != nil || !reflect.DeepEqual(back, req) {
			t.Fatalf("the request read is not the request signed: %q", raw)
		}
		if req.Check() == nil {
			if ttl := req.TTL(); ttl <= 0 || ttl > MaxTTL {
				t.Fatalf("a request that checks has a lifetime of %v", ttl)
			}
			if len(req.Scopes) > maxScopes || len(req.Aud) > maxAud {
				t.Fatalf("a request that checks asks for too much: %+v", req)
			}
		}
	})
}
