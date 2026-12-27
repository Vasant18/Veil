// Package server is the control plane's HTTP API.
//
// Two kinds of caller. veilctl holds the admin token: it stores and
// activates policies, and reads planes and audit. Each data plane holds its
// own token: with it, it waits for the active policy, says whether it applied
// it, and sends its audit lines. Which plane a request is from comes from its
// token, never from what the request says, and no plane token can change
// policy.
package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/Vasant18/veil/controlplane/agents"
	"github.com/Vasant18/veil/controlplane/dryrun"
	"github.com/Vasant18/veil/controlplane/policy"
	"github.com/Vasant18/veil/controlplane/seal"
	"github.com/Vasant18/veil/controlplane/store"
	"github.com/Vasant18/veil/controlplane/token"
)

const (
	maxPolicy = 1 << 20
	maxAudit  = 8 << 20
	maxLine   = 1 << 20
	maxReplay = 100000
	// The longest a data plane waits for a new policy before asking again.
	maxWait = 30 * time.Second
)

var planeName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

type Server struct {
	store      *store.Store
	adminToken []byte
	creds      []planeCred

	mu      sync.Mutex
	changed chan struct{} // closed when the active policy changes

	issuer     *token.Issuer
	clock      func() time.Time
	authzCache policyCache
	recordArgs bool
	agentLocks sync.Map

	approvers []planeCred
	sealer    *seal.Sealer
	apMu      sync.Mutex
	apChanged chan struct{}
}

type planeCred struct {
	name  string
	token []byte
}

type ctxKey struct{}

// New makes a server. planes maps each data plane's name to its token.
func New(s *store.Store, adminToken string, planes map[string]string) (*Server, error) {
	if len(adminToken) < 16 {
		return nil, errors.New("the admin token must be at least 16 characters")
	}
	srv := &Server{store: s, adminToken: []byte(adminToken), changed: make(chan struct{})}
	seen := map[string]string{adminToken: "the admin"}
	for name, token := range planes {
		if !planeName.MatchString(name) {
			return nil, fmt.Errorf("plane %q: a name is 1 to 64 letters, digits, dots, dashes or underscores", name)
		}
		if len(token) < 16 {
			return nil, fmt.Errorf("plane %s: its token must be at least 16 characters", name)
		}
		if other, dup := seen[token]; dup {
			return nil, fmt.Errorf("plane %s has the same token as %s: each must have its own", name, other)
		}
		seen[token] = "plane " + name
		srv.creds = append(srv.creds, planeCred{name, []byte(token)})
	}
	return srv, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	admin := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.auth(h)) }
	plane := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.planeAuth(h)) }
	admin("POST /v1/policies", s.addPolicy)
	admin("GET /v1/policies", s.listPolicies)
	admin("GET /v1/policies/{version}", s.getPolicy)
	admin("POST /v1/policies/{version}/activate", s.activate)
	admin("GET /v1/planes", s.planes)
	admin("GET /v1/audit", s.audit)
	admin("POST /v1/dryrun", s.dryrun)
	plane("GET /v1/plane/policy", s.planePolicy)
	plane("POST /v1/plane/status", s.planeStatus)
	plane("POST /v1/plane/audit", s.planeAudit)
	plane("POST /v1/plane/anchor", s.addAnchor)
	plane("GET /v1/plane/anchors", s.planeAnchors)
	admin("GET /v1/anchors", s.anchors)
	admin("POST /v1/agents", s.addAgent)
	admin("GET /v1/agents", s.listAgents)
	admin("GET /v1/agents/{name}", s.getAgent)
	admin("POST /v1/agents/{name}", s.updateAgent)
	admin("POST /v1/agents/{name}/disable", s.setAgentStatus(agents.Disabled))
	admin("POST /v1/agents/{name}/enable", s.setAgentStatus(agents.Active))
	admin("POST /v1/agents/{name}/keys", s.addAgentKey)
	admin("DELETE /v1/agents/{name}/keys/{kid}", s.removeAgentKey)
	mux.HandleFunc("POST /v1/agent/token", s.login)
	mux.HandleFunc("GET /v1/agent/keys", s.issuerKeys)
	admin("POST /v1/tokens/{jti}/revoke", s.revokeToken)
	admin("POST /v1/issuer/rotate", s.rotateIssuer)
	admin("POST /v1/authz/policies", s.addAuthzPolicy)
	admin("GET /v1/authz/policies", s.listAuthzPolicies)
	admin("GET /v1/authz/policies/{version}", s.getAuthzPolicy)
	admin("POST /v1/authz/policies/{version}/activate", s.activateAuthz)
	admin("POST /v1/authz/explain", s.explain)
	admin("GET /v1/agents/unknown", s.unknownCalls)
	admin("GET /v1/audit/claimed-agents", s.claimedAgents)
	plane("POST /v1/plane/authorize", s.authorize)
	admin("GET /v1/decisions", s.listDecisions)
	admin("GET /v1/decisions/checkpoints", s.listCheckpoints)
	admin("POST /v1/decisions/checkpoint", s.forceCheckpoint)
	admin("POST /v1/authz/dryrun", s.dryrunAuthz)
	admin("GET /v1/agents/{name}/risk", s.agentRisk)
	mux.Handle("GET /v1/approvals", s.adminOrApprover(http.HandlerFunc(s.listApprovals)))
	mux.Handle("GET /v1/approvals/{id}", s.adminOrApprover(http.HandlerFunc(s.getApproval)))
	mux.Handle("GET /v1/approvals/{id}/pages/{n}", s.adminOrApprover(http.HandlerFunc(s.getApprovalPage)))
	mux.Handle("POST /v1/approvals/{id}/approve", s.approverAuth(s.vote("approve")))
	mux.Handle("POST /v1/approvals/{id}/deny", s.approverAuth(s.vote("deny")))
	plane("GET /v1/plane/approvals/{id}", s.planeApproval)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	return mux
}

func bearer(r *http.Request) []byte {
	got, _ := bytes.CutPrefix([]byte(r.Header.Get("Authorization")), []byte("Bearer "))
	return got
}

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare(bearer(r), s.adminToken) != 1 {
			fail(w, http.StatusUnauthorized, "missing or wrong token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// planeAuth finds which plane the token is, comparing against every token
// so the time taken says nothing about which one nearly matched.
func (s *Server) planeAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, name := bearer(r), ""
		for _, p := range s.creds {
			if subtle.ConstantTimeCompare(got, p.token) == 1 {
				name = p.name
			}
		}
		if name == "" {
			fail(w, http.StatusUnauthorized, "missing or wrong token")
			return
		}
		// A request may say which plane it is; it must say the truth.
		if claimed := r.URL.Query().Get("name"); claimed != "" && claimed != name {
			fail(w, http.StatusForbidden, fmt.Sprintf("this token is plane %s, not %s", name, claimed))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, name)))
	})
}

func plane(r *http.Request) string {
	return r.Context().Value(ctxKey{}).(string)
}

func fail(w http.ResponseWriter, status int, msg string) {
	reply(w, status, map[string]string{"error": msg})
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func storeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, err.Error())
		return
	case errors.Is(err, store.ErrConflict):
		fail(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, store.ErrInvalid):
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("veilcp: %v", err)
	fail(w, http.StatusInternalServerError, "the control plane failed; see its log")
}

func (s *Server) notify() {
	s.mu.Lock()
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
}

func (s *Server) waitChan() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.changed
}

// addPolicy checks and stores a policy; ?activate=1 makes it active too.
func (s *Server) addPolicy(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPolicy))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	p, err := policy.Parse(body)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	normal, err := p.Normal()
	if err != nil {
		storeError(w, err)
		return
	}
	hash := policy.Hash(normal)
	version, err := s.store.AddPolicy(r.Context(), string(normal), hash, r.URL.Query().Get("note"))
	if err != nil {
		storeError(w, err)
		return
	}
	activated := r.URL.Query().Get("activate") == "1"
	if activated {
		if err := s.store.Activate(r.Context(), version); err != nil {
			storeError(w, err)
			return
		}
		s.notify()
	}
	reply(w, http.StatusCreated, map[string]any{"version": version, "hash": hash, "active": activated})
}

func (s *Server) listPolicies(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Policies(r.Context(), 100)
	if err != nil {
		storeError(w, err)
		return
	}
	reply(w, http.StatusOK, list)
}

func (s *Server) version(ctx context.Context, w http.ResponseWriter, raw string) (*store.Policy, bool) {
	var p *store.Policy
	var err error
	if raw == "active" {
		p, err = s.store.Active(ctx)
	} else {
		v, perr := strconv.ParseInt(raw, 10, 64)
		if perr != nil {
			fail(w, http.StatusBadRequest, "a version is a number, or active")
			return nil, false
		}
		p, err = s.store.Policy(ctx, v)
	}
	if err != nil {
		storeError(w, err)
		return nil, false
	}
	return p, true
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	if p, ok := s.version(r.Context(), w, r.PathValue("version")); ok {
		reply(w, http.StatusOK, p)
	}
}

func (s *Server) activate(w http.ResponseWriter, r *http.Request) {
	p, ok := s.version(r.Context(), w, r.PathValue("version"))
	if !ok {
		return
	}
	if err := s.store.Activate(r.Context(), p.Version); err != nil {
		storeError(w, err)
		return
	}
	s.notify()
	reply(w, http.StatusOK, map[string]any{"version": p.Version, "hash": p.Hash, "active": true})
}

func (s *Server) planes(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Planes(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	reply(w, http.StatusOK, list)
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	since, _ := strconv.ParseInt(q.Get("since_ms"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	lines, err := s.store.Audit(r.Context(), store.Query{Plane: q.Get("plane"), Kind: q.Get("kind"), Action: q.Get("action"), SinceMs: since, Limit: limit})
	if err != nil {
		storeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	for _, l := range lines {
		w.Write(l)
		w.Write([]byte("\n"))
	}
}

// planePolicy answers with the active policy once its version differs from
// ?after, waiting up to ?wait seconds for that. 304 means no change.
func (s *Server) planePolicy(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	name := plane(r)
	after, _ := strconv.ParseInt(q.Get("after"), 10, 64)
	wait := maxWait
	if secs, err := strconv.Atoi(q.Get("wait")); err == nil && secs >= 0 && time.Duration(secs)*time.Second < wait {
		wait = time.Duration(secs) * time.Second
	}
	if err := s.store.Seen(r.Context(), name); err != nil {
		storeError(w, err)
		return
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		// Taken before reading, so an activation between the read and the
		// wait still wakes this request.
		changed := s.waitChan()
		p, err := s.store.Active(r.Context())
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			storeError(w, err)
			return
		}
		if p != nil && p.Version != after {
			reply(w, http.StatusOK, p)
			return
		}
		select {
		case <-changed:
		case <-deadline.C:
			w.WriteHeader(http.StatusNotModified)
			return
		case <-r.Context().Done():
			return
		}
	}
}

func (s *Server) planeStatus(w http.ResponseWriter, r *http.Request) {
	var p store.Plane
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&p); err != nil {
		fail(w, http.StatusBadRequest, "not a status: "+err.Error())
		return
	}
	if p.Name != "" && p.Name != plane(r) {
		fail(w, http.StatusForbidden, fmt.Sprintf("this token is plane %s, not %s", plane(r), p.Name))
		return
	}
	p.Name = plane(r)
	if len(p.Error) > 4096 {
		p.Error = p.Error[:4096]
	}
	if err := s.store.Report(r.Context(), p); err != nil {
		storeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// planeAudit stores a batch of audit lines, one JSON object per line.
func (s *Server) planeAudit(w http.ResponseWriter, r *http.Request) {
	sc := bufio.NewScanner(http.MaxBytesReader(w, r.Body, maxAudit))
	sc.Buffer(make([]byte, 64<<10), maxLine)
	var lines [][]byte
	for sc.Scan() {
		if line := bytes.TrimSpace(sc.Bytes()); len(line) > 0 {
			lines = append(lines, bytes.Clone(line))
		}
	}
	if err := sc.Err(); err != nil {
		fail(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the batch could not be read (at most %d MiB, lines at most %d MiB): %v", maxAudit>>20, maxLine>>20, err))
		return
	}
	stored, skipped, err := s.store.AddAudit(r.Context(), plane(r), lines)
	if err != nil {
		storeError(w, err)
		return
	}
	reply(w, http.StatusAccepted, map[string]int{"stored": stored, "skipped": skipped})
}

// addAnchor keeps the hash of a record a Rewind store appended.
func (s *Server) addAnchor(w http.ResponseWriter, r *http.Request) {
	var a store.Anchor
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&a); err != nil {
		fail(w, http.StatusBadRequest, "not an anchor: "+err.Error())
		return
	}
	added, err := s.store.AddAnchor(r.Context(), plane(r), a)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			log.Printf("veilcp: plane %s: %v", plane(r), err)
		}
		storeError(w, err)
		return
	}
	status := http.StatusOK
	if added {
		status = http.StatusCreated
	}
	w.WriteHeader(status)
}

// planeAnchors lists the anchors the asking plane keeps of a record; with
// ?workspace= instead, every history the plane anchors under that
// name. (?name= says which plane is asking.)
func (s *Server) planeAnchors(w http.ResponseWriter, r *http.Request) {
	if name := r.URL.Query().Get("workspace"); name != "" {
		hs, err := s.store.Histories(r.Context(), plane(r), name)
		if err != nil {
			storeError(w, err)
			return
		}
		reply(w, http.StatusOK, hs)
		return
	}
	as, err := s.store.Anchors(r.Context(), plane(r), r.URL.Query().Get("record"))
	if err != nil {
		storeError(w, err)
		return
	}
	reply(w, http.StatusOK, as)
}

// anchors lists every plane's anchors of a record, for the admin.
func (s *Server) anchors(w http.ResponseWriter, r *http.Request) {
	as, err := s.store.Anchors(r.Context(), "", r.URL.Query().Get("record"))
	if err != nil {
		storeError(w, err)
		return
	}
	reply(w, http.StatusOK, as)
}

// dryrun replays the audit since ?since_ms (a day by default) against the
// policy in the body, without storing it.
func (s *Server) dryrun(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPolicy))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	p, err := policy.Parse(body)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	q := r.URL.Query()
	since, err := strconv.ParseInt(q.Get("since_ms"), 10, 64)
	if err != nil {
		since = time.Now().Add(-24 * time.Hour).UnixMilli()
	}
	lines, err := s.store.Audit(r.Context(), store.Query{Plane: q.Get("plane"), SinceMs: since, Limit: maxReplay})
	if err != nil {
		storeError(w, err)
		return
	}
	report := dryrun.Run(p, lines)
	if len(lines) == maxReplay {
		report.Unchecked = append(report.Unchecked, fmt.Sprintf("only the newest %d records were replayed", maxReplay))
	}
	reply(w, http.StatusOK, report)
}
