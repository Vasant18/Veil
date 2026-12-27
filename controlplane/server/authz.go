package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync"

	"github.com/Vasant18/veil/controlplane/agents"
	"github.com/Vasant18/veil/controlplane/authz"
	"github.com/Vasant18/veil/controlplane/store"
	"github.com/Vasant18/veil/controlplane/token"
)

const maxCallArgs = 1 << 20

var errNoPolicy = errors.New("no authorization policy is active")

// policyCache holds the compiled active policy, so a decision does not parse
// and compile it again. An activation empties it. The generation keeps a load
// that started before an activation from filling it with the old policy.
type policyCache struct {
	mu      sync.Mutex
	gen     uint64
	version int64
	policy  *authz.Policy
}

func (c *policyCache) clear() {
	c.mu.Lock()
	c.gen++
	c.policy = nil
	c.mu.Unlock()
}

// activeAuthz is the authorization policy decisions use now.
func (s *Server) activeAuthz(ctx context.Context) (*authz.Policy, int64, error) {
	c := &s.authzCache
	c.mu.Lock()
	if c.policy != nil {
		p, v := c.policy, c.version
		c.mu.Unlock()
		return p, v, nil
	}
	gen := c.gen
	c.mu.Unlock()
	rec, err := s.store.ActiveAuthz(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return nil, 0, errNoPolicy
	}
	if err != nil {
		return nil, 0, err
	}
	p, err := authz.Parse([]byte(rec.Body))
	if err != nil {
		// Stored policies were checked on the way in; this is damage.
		log.Printf("veilcp: the active authorization policy (version %d) does not parse: %v", rec.Version, err)
		return nil, 0, errNoPolicy
	}
	c.mu.Lock()
	if c.gen == gen {
		c.policy, c.version = p, rec.Version
	}
	c.mu.Unlock()
	return p, rec.Version, nil
}

// grants says whether an agent's roles give a scope a login asks for.
func (s *Server) grants(ctx context.Context, roles []string, scope string) (bool, error) {
	p, _, err := s.activeAuthz(ctx)
	if err != nil {
		return false, err
	}
	return p.Grants(roles, scope), nil
}

func (s *Server) addAuthzPolicy(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPolicy))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	p, err := authz.Parse(body)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	normal, err := p.Normal()
	if err != nil {
		storeError(w, err)
		return
	}
	hash := authz.Hash(normal)
	version, err := s.store.AddAuthzPolicy(r.Context(), string(normal), hash, r.URL.Query().Get("note"))
	if err != nil {
		storeError(w, err)
		return
	}
	if !s.recorded(w, r, "authz.add", map[string]any{"version": version, "hash": hash, "note": r.URL.Query().Get("note")}) {
		return
	}
	activated := r.URL.Query().Get("activate") == "1"
	if activated {
		if err := s.store.ActivateAuthz(r.Context(), version); err != nil {
			storeError(w, err)
			return
		}
		s.authzCache.clear()
		if !s.recorded(w, r, "authz.activate", map[string]any{"version": version, "hash": hash}) {
			return
		}
	}
	reply(w, http.StatusCreated, map[string]any{"version": version, "hash": hash, "active": activated})
}

func (s *Server) listAuthzPolicies(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.AuthzPolicies(r.Context(), 100)
	if err != nil {
		storeError(w, err)
		return
	}
	if list == nil {
		list = []store.Policy{}
	}
	reply(w, http.StatusOK, list)
}

func (s *Server) authzVersion(ctx context.Context, w http.ResponseWriter, raw string) (*store.Policy, bool) {
	var p *store.Policy
	var err error
	if raw == "active" {
		p, err = s.store.ActiveAuthz(ctx)
	} else {
		v, perr := strconv.ParseInt(raw, 10, 64)
		if perr != nil {
			fail(w, http.StatusBadRequest, "a version is a number, or active")
			return nil, false
		}
		p, err = s.store.AuthzPolicy(ctx, v)
	}
	if err != nil {
		storeError(w, err)
		return nil, false
	}
	return p, true
}

func (s *Server) getAuthzPolicy(w http.ResponseWriter, r *http.Request) {
	if p, ok := s.authzVersion(r.Context(), w, r.PathValue("version")); ok {
		reply(w, http.StatusOK, p)
	}
}

func (s *Server) activateAuthz(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authzVersion(r.Context(), w, r.PathValue("version"))
	if !ok {
		return
	}
	if err := s.store.ActivateAuthz(r.Context(), p.Version); err != nil {
		storeError(w, err)
		return
	}
	s.authzCache.clear()
	if !s.recorded(w, r, "authz.activate", map[string]any{"version": p.Version, "hash": p.Hash}) {
		return
	}
	reply(w, http.StatusOK, map[string]any{"version": p.Version, "hash": p.Hash, "active": true})
}

type authorizeBody struct {
	Server string          `json:"server"`
	Tool   string          `json:"tool"`
	Args   json.RawMessage `json:"args"`
	Token  string          `json:"token"`
	// RequireApproval turns an allow into an ask for this call. It cannot
	// loosen a decision.
	RequireApproval bool `json:"require_approval"`
}

// Answer is what a data plane is told about one call.
type Answer struct {
	authz.Decision
	Agent string `json:"agent,omitempty"`
	// Approval names the request a person is asked to answer, when the
	// decision is to ask, and ExpiresMs is when it runs out.
	Approval  string `json:"approval,omitempty"`
	ExpiresMs int64  `json:"expires_ms,omitempty"`
}

// authorize decides one tool call. The data plane sends what the agent sent;
// the decision is the control plane's alone.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	var b authorizeBody
	if !decode(w, r, maxCallArgs+4<<10, &b) {
		return
	}
	if b.Server == "" || b.Tool == "" || len(b.Server) > 128 || len(b.Tool) > 128 || len(b.Args) > maxCallArgs {
		fail(w, http.StatusBadRequest, "a call names its server and its tool, 128 bytes at most each, with arguments up to 1 MiB")
		return
	}
	if len(b.Args) == 0 {
		b.Args = json.RawMessage("{}")
	}
	ans, err := s.decide(r.Context(), plane(r), b)
	if errors.Is(err, errNotRecorded) {
		log.Printf("veilcp: recording a decision: %v", err)
		fail(w, http.StatusInternalServerError, "the decision could not be recorded; see the control plane's log")
		return
	}
	if err != nil {
		storeError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, ans)
}

var errNotRecorded = errors.New("the decision could not be written to the log")

// agentLock is the lock that makes an agent's calls take turns. A decision
// reads the agent's recent history, decides, and adds itself to that history;
// run side by side, calls would all read the same history, so a burst or a
// first call to a tool could be made by many at once and each look like the
// first.
func (s *Server) agentLock(name string) *sync.Mutex {
	m, _ := s.agentLocks.LoadOrStore(name, new(sync.Mutex))
	return m.(*sync.Mutex)
}

// decide answers one call and writes the decision down before returning, so a
// decision nobody can see is not made. For an agent, scoring the call, deciding
// it, counting it and logging it happen under the agent's lock.
func (s *Server) decide(ctx context.Context, plane string, b authorizeBody) (Answer, error) {
	body := decisionBody{Plane: plane, Server: authz.Clean(b.Server), Tool: authz.Clean(b.Tool), ArgsSHA256: argsHash(b.Args), RequireApproval: b.RequireApproval}
	if s.recordArgs {
		body.Args = redactArgs(b.Args)
	}
	finish := func(a Answer) (Answer, error) {
		body.Decision, body.Step, body.Rule, body.Permission, body.Reason, body.Failed = a.Effect, a.Step, a.Rule, a.Permission, a.Reason, a.Failed
		if err := s.record(ctx, "decision", body); err != nil {
			return Answer{}, fmt.Errorf("%w: %v", errNotRecorded, err)
		}
		return a, nil
	}
	policy, _, err := s.activeAuthz(ctx)
	if errors.Is(err, errNoPolicy) {
		return finish(Answer{Decision: authz.Refuse(authz.StepNoPolicy, "no authorization policy is active, so every call is refused")})
	}
	if err != nil {
		return Answer{}, err
	}
	if b.Token == "" {
		if err := s.store.NoteUnknown(ctx, plane, b.Server, b.Tool, s.now()); err != nil {
			return Answer{}, err
		}
		d := policy.ForAnonymous()
		if b.RequireApproval {
			d = d.RequiringApproval(false)
		}
		return finish(Answer{Decision: d})
	}
	agent, claims, err := s.principal(ctx, b.Token, plane)
	var refusal tokenRefusal
	if errors.As(err, &refusal) {
		return finish(Answer{Decision: authz.Refuse(authz.StepBadToken, string(refusal))})
	}
	if err != nil {
		return Answer{}, err
	}
	mu := s.agentLock(agent.Name)
	mu.Lock()
	defer mu.Unlock()
	body.Agent, body.JTI, body.Scopes, body.Iat, body.Exp = agent.Name, claims.JTI, claims.Scopes, claims.Iat, claims.Exp
	now := s.now()
	score, err := s.riskFor(ctx, agent, b.Server, b.Tool, policy.RiskWeights(), now)
	if err != nil {
		return Answer{}, err
	}
	body.Risk, body.Factors = score.Total, score.Factors
	d := policy.Decide(authz.Input{
		Agent: agent, Claims: claims, Plane: plane, Server: b.Server, Tool: b.Tool, Args: b.Args,
		Risk: authzRisk(score), Now: now,
	})
	if b.RequireApproval {
		d = d.RequiringApproval(true)
	}
	ans := Answer{Decision: d, Agent: agent.Name}
	if d.Effect == authz.Ask {
		var id string
		if ans, id, err = s.settleAsk(ctx, policy, agent, plane, b, d, now); err != nil {
			return Answer{}, err
		}
		d, body.Approval = ans.Decision, id
	}
	// A call refused for the agent's risk does not add to its risk: that
	// would keep a quiet agent locked out for as long as it asked.
	if err := s.store.NoteCall(ctx, plane, agent.Name, b.Server, b.Tool, d.Effect == authz.Deny && d.Step != authz.StepRiskDeny, now); err != nil {
		return Answer{}, err
	}
	return finish(ans)
}

// explain says what the active policy, or a version of it, would decide for
// a call by a registered agent. It records nothing and needs no token.
func (s *Server) explain(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Agent   string          `json:"agent"`
		Server  string          `json:"server"`
		Tool    string          `json:"tool"`
		Args    json.RawMessage `json:"args"`
		Scopes  []string        `json:"scopes"`
		Policy  string          `json:"policy"`
		Risk    int             `json:"risk"`
		Factors map[string]int  `json:"factors"`
	}
	if !decode(w, r, maxCallArgs+4<<10, &b) {
		return
	}
	ctx := r.Context()
	agent, err := s.store.Agent(ctx, b.Agent)
	if err != nil {
		storeError(w, err)
		return
	}
	var policy *authz.Policy
	if b.Policy == "" || b.Policy == "active" {
		if policy, _, err = s.activeAuthz(ctx); errors.Is(err, errNoPolicy) {
			fail(w, http.StatusConflict, err.Error())
			return
		} else if err != nil {
			storeError(w, err)
			return
		}
	} else {
		rec, ok := s.authzVersion(ctx, w, b.Policy)
		if !ok {
			return
		}
		if policy, err = authz.Parse([]byte(rec.Body)); err != nil {
			storeError(w, err)
			return
		}
	}
	in := authz.Input{Agent: agent, Plane: "explain", Server: b.Server, Tool: b.Tool, Args: b.Args,
		Risk: authz.Risk{Score: b.Risk, Factors: b.Factors}, Now: s.now()}
	if len(b.Scopes) > 0 {
		in.Claims = claimsFor(agent, b.Scopes, s)
	}
	reply(w, http.StatusOK, Answer{Decision: policy.Decide(in), Agent: agent.Name})
}

// claimedAgents lists agent names that a data plane's audit lines used though
// the control plane never authorized that agent for the plane. Those lines are
// counted for no one.
func (s *Server) claimedAgents(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ClaimedAgents(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	reply(w, http.StatusOK, list)
}

func (s *Server) unknownCalls(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Unknown(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	reply(w, http.StatusOK, list)
}

func claimsFor(a *agents.Agent, scopes []string, s *Server) *token.Claims {
	now := s.now()
	return &token.Claims{Sub: a.Name, Roles: a.Roles, Scopes: scopes, Iat: now.Unix(), Exp: now.Add(token.DefaultTTL).Unix()}
}
