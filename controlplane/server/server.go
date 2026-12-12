// Package server is the control plane's HTTP API.
//
// Two tokens, two kinds of caller. veilctl holds the admin token: it stores
// and activates policies, and reads planes and audit. Data planes hold the
// plane token: they wait for the active policy, say whether they applied it,
// and send their audit lines. A data plane's token cannot change policy.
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

	"github.com/Vasant18/veil/controlplane/policy"
	"github.com/Vasant18/veil/controlplane/store"
)

const (
	maxPolicy = 1 << 20
	maxAudit  = 8 << 20
	maxLine   = 1 << 20
	// The longest a data plane waits for a new policy before asking again.
	maxWait = 30 * time.Second
)

var planeName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

type Server struct {
	store      *store.Store
	adminToken []byte
	planeToken []byte

	mu      sync.Mutex
	changed chan struct{} // closed when the active policy changes
}

func New(s *store.Store, adminToken, planeToken string) (*Server, error) {
	if len(adminToken) < 16 || len(planeToken) < 16 {
		return nil, errors.New("the admin and plane tokens must be at least 16 characters")
	}
	if adminToken == planeToken {
		return nil, errors.New("the admin and plane tokens must differ: a data plane must not be able to change policy")
	}
	return &Server{store: s, adminToken: []byte(adminToken), planeToken: []byte(planeToken), changed: make(chan struct{})}, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	admin := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.auth(s.adminToken, h)) }
	plane := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.auth(s.planeToken, h)) }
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
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	return mux
}

func (s *Server) auth(token []byte, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := bytes.CutPrefix([]byte(r.Header.Get("Authorization")), []byte("Bearer "))
		if !ok || subtle.ConstantTimeCompare(got, token) != 1 {
			fail(w, http.StatusUnauthorized, "missing or wrong token")
			return
		}
		next.ServeHTTP(w, r)
	})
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
	if errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusNotFound, err.Error())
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

func name(w http.ResponseWriter, raw string) (string, bool) {
	if !planeName.MatchString(raw) {
		fail(w, http.StatusBadRequest, "a plane name is 1 to 64 letters, digits, dots, dashes or underscores")
		return "", false
	}
	return raw, true
}

// planePolicy answers with the active policy once its version differs from
// ?after, waiting up to ?wait seconds for that. 304 means no change.
func (s *Server) planePolicy(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	plane, ok := name(w, q.Get("name"))
	if !ok {
		return
	}
	after, _ := strconv.ParseInt(q.Get("after"), 10, 64)
	wait := maxWait
	if secs, err := strconv.Atoi(q.Get("wait")); err == nil && secs >= 0 && time.Duration(secs)*time.Second < wait {
		wait = time.Duration(secs) * time.Second
	}
	if err := s.store.Seen(r.Context(), plane); err != nil {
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
	if _, ok := name(w, p.Name); !ok {
		return
	}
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
	plane, ok := name(w, r.URL.Query().Get("name"))
	if !ok {
		return
	}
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
	stored, skipped, err := s.store.AddAudit(r.Context(), plane, lines)
	if err != nil {
		storeError(w, err)
		return
	}
	reply(w, http.StatusAccepted, map[string]int{"stored": stored, "skipped": skipped})
}

func (s *Server) dryrun(w http.ResponseWriter, r *http.Request) {
	fail(w, http.StatusNotImplemented, "dry runs come in the next step")
}
