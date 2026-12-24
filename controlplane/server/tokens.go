package server

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"time"

	"github.com/Vasant18/veil/controlplane/agents"
	"github.com/Vasant18/veil/controlplane/store"
	"github.com/Vasant18/veil/controlplane/token"
)

var jtiRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

// SetIssuer turns agent tokens on: the control plane signs them with i. Call
// it before Handler.
func (s *Server) SetIssuer(i *token.Issuer) { s.issuer = i }

func (s *Server) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

func (s *Server) needIssuer(w http.ResponseWriter) bool {
	if s.issuer == nil {
		fail(w, http.StatusNotImplemented, "agent tokens are off: start veilcp with -issuer-key")
		return false
	}
	return true
}

// login trades a signed login request for a token. The agent's signature is
// the only credential, so every way it can fail before that is checked reads
// the same to the caller.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !s.needIssuer(w) {
		return
	}
	var l token.Login
	if !decode(w, r, 16<<10, &l) {
		return
	}
	req, signed, sig, err := l.Open()
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := req.Check(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, now := r.Context(), s.now()
	refuse := func(why string) {
		log.Printf("veilcp: login refused for agent %q, key %s: %s", req.Agent, req.KeyID, why)
		fail(w, http.StatusUnauthorized, "login refused")
	}
	agent, pub, err := s.store.KeyOwner(ctx, req.KeyID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		refuse("no such key")
		return
	case err != nil:
		storeError(w, err)
		return
	case agent.Name != req.Agent:
		refuse("the key is another agent's")
		return
	case agent.Status != agents.Active:
		refuse("the agent is disabled")
		return
	case !ed25519.Verify(pub, signed, sig):
		refuse("the signature does not check")
		return
	}
	// From here the caller has proved the key; saying what is wrong helps.
	if skew := now.Sub(time.UnixMilli(req.TimeMs)); skew > token.LoginWindow || skew < -token.LoginWindow {
		fail(w, http.StatusUnauthorized, fmt.Sprintf("the agent's clock is more than %s from the control plane's", token.LoginWindow))
		return
	}
	// Kept for twice the window: a request is fresh for one window either side.
	if err := s.store.UseNonce(ctx, req.KeyID, req.Nonce, now, now.Add(2*token.LoginWindow)); err != nil {
		if errors.Is(err, store.ErrConflict) {
			log.Printf("veilcp: login refused for agent %q, key %s: %v", agent.Name, req.KeyID, err)
			fail(w, http.StatusUnauthorized, "this login was used before, or the key logs in too often")
			return
		}
		storeError(w, err)
		return
	}
	for _, scope := range req.Scopes {
		granted, err := s.grants(ctx, agent.Roles, scope)
		if errors.Is(err, errNoPolicy) {
			fail(w, http.StatusConflict, "scopes cannot be granted yet: no authorization policy is active")
			return
		}
		if err != nil {
			storeError(w, err)
			return
		}
		if !granted {
			fail(w, http.StatusForbidden, fmt.Sprintf("the agent's roles do not grant %s", scope))
			return
		}
	}
	tok, c, err := s.issuer.Sign(token.Claims{
		Sub: agent.Name, Roles: agent.Roles, Scopes: req.Scopes, Aud: req.Aud,
		Iat: now.Unix(), Exp: now.Add(req.TTL()).Unix(), LoginKey: req.KeyID,
	})
	if err != nil {
		storeError(w, err)
		return
	}
	if !s.recorded(w, r, "token.issue", map[string]any{"agent": agent.Name, "jti": c.JTI, "scopes": c.Scopes, "aud": c.Aud, "iat": c.Iat, "exp": c.Exp, "login_key": c.LoginKey}) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, map[string]any{"token": tok, "jti": c.JTI, "expires_ms": c.Exp * 1000})
}

// issuerKeys publishes the keys that sign tokens, so a token can be checked
// without calling the control plane.
func (s *Server) issuerKeys(w http.ResponseWriter, _ *http.Request) {
	if !s.needIssuer(w) {
		return
	}
	reply(w, http.StatusOK, s.issuer.Public())
}

func (s *Server) rotateIssuer(w http.ResponseWriter, r *http.Request) {
	if !s.needIssuer(w) {
		return
	}
	kid, err := s.issuer.Rotate(s.now())
	if err != nil {
		storeError(w, err)
		return
	}
	if !s.recorded(w, r, "issuer.rotate", map[string]string{"kid": kid}) {
		return
	}
	reply(w, http.StatusOK, map[string]string{"kid": kid})
}

// revokeToken ends one token at once. It need not be a token this control
// plane remembers: a revocation outlives any token it could be for.
func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	jti := r.PathValue("jti")
	if !jtiRe.MatchString(jti) {
		fail(w, http.StatusBadRequest, "a token id is 8 to 64 letters, digits, dashes or underscores")
		return
	}
	now := s.now()
	if err := s.store.RevokeToken(r.Context(), jti, now, now.Add(token.MaxTTL+token.LoginWindow)); err != nil {
		storeError(w, err)
		return
	}
	if !s.recorded(w, r, "token.revoke", map[string]string{"jti": jti}) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Tidy erases issuer seeds nothing can still depend on, and drops requests
// that ran out long ago.
func (s *Server) Tidy() error {
	if s.issuer == nil {
		return nil
	}
	s.tidyApprovals(context.Background())
	return s.issuer.Tidy(s.now())
}

// A refusal says why a token was not accepted.
type tokenRefusal string

func (e tokenRefusal) Error() string { return string(e) }

// principal is the agent a token stands for, checked against everything that
// can end a token: its signature and lifetime, a revocation, the agent being
// disabled or gone, its login key being removed, and the data plane it is
// used on.
func (s *Server) principal(ctx context.Context, tok, plane string) (*agents.Agent, *token.Claims, error) {
	if s.issuer == nil {
		return nil, nil, tokenRefusal("agent tokens are off")
	}
	c, err := s.issuer.Verify(tok, s.now())
	switch {
	case errors.Is(err, token.ErrExpired):
		return nil, nil, tokenRefusal("the token has expired")
	case errors.Is(err, token.ErrNotYet):
		return nil, nil, tokenRefusal("the token is not valid yet")
	case errors.Is(err, token.ErrSignature):
		return nil, nil, tokenRefusal("the token's signature does not check")
	case err != nil:
		return nil, nil, tokenRefusal("this is not a token")
	}
	if len(c.Aud) > 0 && !contains(c.Aud, plane) {
		return nil, nil, tokenRefusal("the token is not for this data plane")
	}
	revoked, err := s.store.TokenRevoked(ctx, c.JTI)
	if err != nil {
		return nil, nil, err
	}
	if revoked {
		return nil, nil, tokenRefusal("the token was revoked")
	}
	agent, _, err := s.store.KeyOwner(ctx, c.LoginKey)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, nil, tokenRefusal("the key that logged in for this token was removed")
	case err != nil:
		return nil, nil, err
	case agent.Name != c.Sub:
		return nil, nil, tokenRefusal("the token does not match its login key")
	case agent.Status != agents.Active:
		return nil, nil, tokenRefusal("the agent is disabled")
	}
	return agent, c, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
