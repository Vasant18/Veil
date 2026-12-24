// Package token is how an agent proves who it is and what it was lent. The
// agent signs a login request with its own key; the control plane answers
// with a short-lived token signed with its issuer key. Anyone with the
// issuer's public keys can check a token without asking the control plane.
package token

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	// MaxTTL is the longest a token may live, whatever was asked.
	MaxTTL = 15 * time.Minute
	// DefaultTTL is how long a token lives when the login does not say.
	DefaultTTL = 5 * time.Minute
	// LoginWindow is how far a login's time may be from the control plane's.
	LoginWindow = 60 * time.Second

	maxScopes = 32
	maxAud    = 16

	tokenDomain = "veil agent token v1\x00"
	loginDomain = "veil agent login v1\x00"
	issuer      = "veilcp"
)

var (
	ErrBadToken  = errors.New("not a token")
	ErrSignature = errors.New("the token's signature does not check")
	ErrExpired   = errors.New("the token has expired")
	ErrNotYet    = errors.New("the token is not valid yet")

	nonceRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	nameRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	// A scope is server:tool, each part letters, digits and the usual
	// separators, or * for any run.
	scopeRe = regexp.MustCompile(`^[A-Za-z0-9._*-]{1,64}:[A-Za-z0-9._*-]{1,128}$`)
)

// Claims is what a token says. Times are Unix seconds.
type Claims struct {
	Iss string `json:"iss"`
	// Sub is the agent's name.
	Sub string `json:"sub"`
	// Roles are the agent's roles when the token was issued; a decision
	// reads the roles as they are now.
	Roles  []string `json:"roles"`
	Scopes []string `json:"scopes,omitempty"`
	// Aud names the data planes the token may be used on; none means any.
	Aud []string `json:"aud,omitempty"`
	Iat int64    `json:"iat"`
	Exp int64    `json:"exp"`
	JTI string   `json:"jti"`
	// KID is the issuer key that signed it.
	KID string `json:"kid"`
	// LoginKey is the agent key that logged in for it.
	LoginKey string `json:"lk"`
}

// Sign makes the token for c with the issuer's current key. It sets the
// issuer, the key and a fresh id.
func (i *Issuer) Sign(c Claims) (string, Claims, error) {
	if c.Exp <= c.Iat || time.Duration(c.Exp-c.Iat)*time.Second > MaxTTL {
		return "", c, fmt.Errorf("a token lives at most %s", MaxTTL)
	}
	jti, err := randomID(16)
	if err != nil {
		return "", c, err
	}
	c.Iss, c.JTI = issuer, jti
	kid, priv := i.current()
	c.KID = kid
	payload, err := json.Marshal(c)
	if err != nil {
		return "", c, err
	}
	body := base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(priv, []byte(tokenDomain+body))
	return "v1." + body + "." + base64.RawURLEncoding.EncodeToString(sig), c, nil
}

// Verify checks a token's signature, its lifetime and its shape. It does not
// know about revocation or whether the agent is still active; the caller does.
func (i *Issuer) Verify(tok string, now time.Time) (*Claims, error) {
	if len(tok) > 4096 {
		return nil, ErrBadToken
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || parts[0] != "v1" {
		return nil, ErrBadToken
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return nil, ErrBadToken
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrBadToken
	}
	var c Claims
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil || dec.More() {
		return nil, ErrBadToken
	}
	pub, ok := i.usable(c.KID, now)
	if !ok || !ed25519.Verify(pub, []byte(tokenDomain+parts[1]), sig) {
		return nil, ErrSignature
	}
	if c.Iss != issuer || c.Sub == "" || c.JTI == "" || c.LoginKey == "" {
		return nil, ErrBadToken
	}
	// A signed token cannot outlive the longest the issuer ever grants.
	if c.Exp <= c.Iat || time.Duration(c.Exp-c.Iat)*time.Second > MaxTTL {
		return nil, ErrBadToken
	}
	if now.Unix() >= c.Exp {
		return nil, ErrExpired
	}
	if c.Iat > now.Add(LoginWindow).Unix() {
		return nil, ErrNotYet
	}
	return &c, nil
}

// LoginRequest is what an agent signs to log in.
type LoginRequest struct {
	Agent string `json:"agent"`
	// KeyID is the agent key that signs this request.
	KeyID string `json:"key_id"`
	// TimeMs is the agent's clock, Unix milliseconds.
	TimeMs int64 `json:"time_ms"`
	// Nonce is used once per key.
	Nonce  string   `json:"nonce"`
	Scopes []string `json:"scopes,omitempty"`
	Aud    []string `json:"aud,omitempty"`
	// TTLSeconds asks for a lifetime; 0 means the default.
	TTLSeconds int `json:"ttl_s,omitempty"`
}

// Check reports what is wrong with a login request, all at once.
func (r *LoginRequest) Check() error {
	var errs []error
	if !nameRe.MatchString(r.Agent) {
		errs = append(errs, errors.New("agent: 1 to 64 letters, digits, dots, dashes or underscores"))
	}
	if len(r.KeyID) != 16 {
		errs = append(errs, errors.New("key_id: 16 hex digits"))
	}
	if !nonceRe.MatchString(r.Nonce) {
		errs = append(errs, errors.New("nonce: 16 to 64 letters, digits, dashes or underscores"))
	}
	if len(r.Scopes) > maxScopes {
		errs = append(errs, fmt.Errorf("at most %d scopes", maxScopes))
	}
	for _, s := range r.Scopes {
		if !ValidScope(s) {
			errs = append(errs, fmt.Errorf("scope %q: want server:tool, with * for any run", s))
		}
	}
	if len(r.Aud) > maxAud {
		errs = append(errs, fmt.Errorf("at most %d audiences", maxAud))
	}
	for _, a := range r.Aud {
		if !nameRe.MatchString(a) {
			errs = append(errs, fmt.Errorf("aud %q: a data plane's name", a))
		}
	}
	if r.TTLSeconds < 0 || time.Duration(r.TTLSeconds)*time.Second > MaxTTL {
		errs = append(errs, fmt.Errorf("ttl_s: 0 to %d", int(MaxTTL.Seconds())))
	}
	return errors.Join(errs...)
}

// ValidScope reports whether s is a server:tool permission.
func ValidScope(s string) bool { return scopeRe.MatchString(s) }

// TTL is the lifetime the request gets.
func (r *LoginRequest) TTL() time.Duration {
	if r.TTLSeconds == 0 {
		return DefaultTTL
	}
	return time.Duration(r.TTLSeconds) * time.Second
}

// Login is the body of a login call: the request as the agent signed it, and
// the signature. The bytes are signed, not the structure, so no two parsers
// can disagree about what was signed.
type Login struct {
	Request   string `json:"request"`
	Signature string `json:"signature"`
}

// SignLogin makes a login body for a request.
func SignLogin(priv ed25519.PrivateKey, req LoginRequest) ([]byte, error) {
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, append([]byte(loginDomain), raw...))
	return json.Marshal(Login{
		Request:   base64.StdEncoding.EncodeToString(raw),
		Signature: base64.StdEncoding.EncodeToString(sig),
	})
}

// Open splits a login body into the request and the signed bytes, without
// checking the signature.
func (l Login) Open() (req LoginRequest, signed, sig []byte, err error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(l.Request)
	if err != nil {
		return req, nil, nil, errors.New("request is not base64")
	}
	sig, err = base64.StdEncoding.Strict().DecodeString(l.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return req, nil, nil, errors.New("signature is not a 64-byte base64")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() {
		return req, nil, nil, errors.New("request is not a login request")
	}
	return req, append([]byte(loginDomain), raw...), sig, nil
}

// NewNonce makes a nonce for a login request.
func NewNonce() (string, error) { return randomID(16) }

func randomID(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
