package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/veil/controlplane/agents"
	"github.com/Vasant18/veil/controlplane/authz"
	"github.com/Vasant18/veil/controlplane/decisions"
	"github.com/Vasant18/veil/controlplane/store"
)

const (
	// A checkpoint is signed this often, and when the chain has grown this much.
	checkpointEvery   = 100
	checkpointPeriod  = time.Minute
	maxRedactedString = 200
)

// SetRecordArgs has the decision log keep each call's arguments, redacted,
// beside their hash. Without it only the hash is kept.
func (s *Server) SetRecordArgs(on bool) { s.recordArgs = on }

// record adds one entry to the decision log. With tokens off there is no log.
// An entry that cannot be written is an error: a decision nobody can see is
// not made.
func (s *Server) record(ctx context.Context, kind string, body any) error {
	if s.issuer == nil {
		return nil
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	r, err := s.store.AppendDecision(ctx, kind, string(raw), s.now())
	if err != nil {
		return err
	}
	if r.Seq%checkpointEvery == 0 {
		if err := s.checkpointAt(ctx, r); err != nil {
			log.Printf("veilcp: signing a decision checkpoint: %v", err)
		}
	}
	return nil
}

func (s *Server) checkpointAt(ctx context.Context, r decisions.Record) error {
	at := s.now().UnixMilli()
	kid, sig := s.issuer.SignRaw(decisions.CheckpointDomain(), decisions.CheckpointMessage(r.Seq, r.Hash, at))
	return s.store.AddCheckpoint(ctx, decisions.Checkpoint{Seq: r.Seq, Head: r.Hash, TimeMs: at, KID: kid, Signature: base64.StdEncoding.EncodeToString(sig)})
}

// Checkpoint signs the head of the log if it has moved since the last
// checkpoint.
func (s *Server) Checkpoint(ctx context.Context) (*decisions.Checkpoint, error) {
	if s.issuer == nil {
		return nil, nil
	}
	head, err := s.store.LastDecision(ctx)
	if err != nil {
		if err == store.ErrNotFound {
			return nil, nil
		}
		return nil, err
	}
	last, err := s.store.LastCheckpointSeq(ctx)
	if err != nil || last >= head.Seq {
		return nil, err
	}
	if err := s.checkpointAt(ctx, head); err != nil {
		return nil, err
	}
	cps, err := s.store.Checkpoints(ctx, head.Seq)
	if err != nil || len(cps) == 0 {
		return nil, err
	}
	return &cps[0], nil
}

// Run does the control plane's periodic work until ctx ends: checkpoints, and
// tidying the issuer's keys.
func (s *Server) Run(ctx context.Context) {
	t := time.NewTicker(checkpointPeriod)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.Checkpoint(ctx); err != nil && ctx.Err() == nil {
				log.Printf("veilcp: decision checkpoint: %v", err)
			}
		}
	}
}

// recorded writes an admin change to the log, and says so to the caller when
// it cannot: the change is already made, so the answer must not read as a
// plain success.
func (s *Server) recorded(w http.ResponseWriter, r *http.Request, kind string, body any) bool {
	if err := s.record(r.Context(), kind, body); err != nil {
		log.Printf("veilcp: recording %s: %v", kind, err)
		fail(w, http.StatusInternalServerError, "the change was made but could not be written to the decision log; see the control plane's log")
		return false
	}
	return true
}

// What each kind of entry holds.
type decisionBody struct {
	Plane      string          `json:"plane"`
	Agent      string          `json:"agent,omitempty"`
	Server     string          `json:"server"`
	Tool       string          `json:"tool"`
	ArgsSHA256 string          `json:"args_sha256"`
	Args       json.RawMessage `json:"args,omitempty"`
	Decision   string          `json:"decision"`
	Step       string          `json:"step"`
	Rule       string          `json:"rule,omitempty"`
	Permission string          `json:"permission,omitempty"`
	Reason     string          `json:"reason"`
	Failed     []string        `json:"failed_rules,omitempty"`
	JTI        string          `json:"jti,omitempty"`
	Scopes     []string        `json:"scopes,omitempty"`
	Iat        int64           `json:"iat,omitempty"`
	Exp        int64           `json:"exp,omitempty"`
	Risk       int             `json:"risk,omitempty"`
	Factors    map[string]int  `json:"risk_factors,omitempty"`
	Approval   string          `json:"approval,omitempty"`
	// The data plane asked for a person, whatever the policy said.
	RequireApproval bool `json:"require_approval,omitempty"`
}

// canonicalArgs is the arguments with their keys in order and no spacing, so
// two calls that say the same thing have the same hash. Arguments that are not
// JSON are hashed as they came.
func canonicalArgs(raw []byte) []byte {
	var v any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return raw
	}
	out, err := json.Marshal(v)
	if err != nil {
		return raw
	}
	return out
}

func argsHash(raw []byte) string {
	sum := sha256.Sum256(canonicalArgs(raw))
	return hex.EncodeToString(sum[:])
}

var secretKey = regexp.MustCompile(`(?i)secret|token|passw|credential|authorization|api[_-]?key|private|cookie|session`)

// redactArgs is what the log keeps of a call's arguments when asked to keep
// any: values under names that look like secrets are replaced, and long
// strings are cut.
func redactArgs(raw []byte) json.RawMessage {
	var v any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil
	}
	out, err := json.Marshal(scrub(v))
	if err != nil {
		return nil
	}
	return out
}

func scrub(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if secretKey.MatchString(k) {
				t[k] = "[redacted]"
			} else {
				t[k] = scrub(x)
			}
		}
		return t
	case []any:
		for i, x := range t {
			t[i] = scrub(x)
		}
		return t
	case string:
		if len(t) > maxRedactedString {
			cut := maxRedactedString
			for cut > 0 && t[cut]&0xC0 == 0x80 {
				cut--
			}
			return t[:cut] + "…[" + strconv.Itoa(len(t)-cut) + " more bytes]"
		}
	}
	return v
}

// replayed reads logged decisions back into what a replay needs. An entry
// that does not read is left out: the chain, not this, vouches for the log.
func replayed(recs []decisions.Record) []authz.Call {
	out := make([]authz.Call, 0, len(recs))
	for _, rec := range recs {
		var b decisionBody
		if json.Unmarshal([]byte(rec.Body), &b) != nil {
			continue
		}
		c := authz.Call{
			Seq: rec.Seq, TimeMs: rec.TimeMs, Plane: b.Plane, Agent: b.Agent, Server: b.Server, Tool: b.Tool,
			Scopes: b.Scopes, Iat: b.Iat, Exp: b.Exp, Effect: b.Decision, Step: b.Step, RequireApproval: b.RequireApproval,
			Risk: authz.Risk{Score: b.Risk, Factors: b.Factors}, HasArgs: len(b.Args) > 0,
		}
		if c.HasArgs {
			c.Args = b.Args
		}
		out = append(out, c)
	}
	return out
}

// decisionsList is a page of the log, and where it ends.
type decisionsList struct {
	Records []decisions.Record `json:"records"`
	Head    *decisions.Record  `json:"head,omitempty"`
}

func (s *Server) listDecisions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, _ := strconv.ParseInt(q.Get("from"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if from < 1 {
		from = 1
	}
	recs, err := s.store.Decisions(r.Context(), from, limit)
	if err != nil {
		storeError(w, err)
		return
	}
	out := decisionsList{Records: recs}
	if head, err := s.store.LastDecision(r.Context()); err == nil {
		out.Head = &head
	}
	reply(w, http.StatusOK, out)
}

func (s *Server) listCheckpoints(w http.ResponseWriter, r *http.Request) {
	from, _ := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
	cps, err := s.store.Checkpoints(r.Context(), from)
	if err != nil {
		storeError(w, err)
		return
	}
	reply(w, http.StatusOK, cps)
}

func (s *Server) forceCheckpoint(w http.ResponseWriter, r *http.Request) {
	if !s.needIssuer(w) {
		return
	}
	c, err := s.Checkpoint(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	if c == nil {
		reply(w, http.StatusOK, map[string]string{"note": "the newest record already has a checkpoint, or the log is empty"})
		return
	}
	reply(w, http.StatusCreated, c)
}

// dryrunAuthz replays logged decisions against the policy in the body, and
// says which would have come out differently.
func (s *Server) dryrunAuthz(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPolicy))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	cand, err := authz.Parse(body)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	since, err := strconv.ParseInt(r.URL.Query().Get("since_ms"), 10, 64)
	if err != nil {
		since = s.now().Add(-24 * time.Hour).UnixMilli()
	}
	recs, err := s.store.DecisionsSince(r.Context(), "decision", since, maxReplay)
	if err != nil {
		storeError(w, err)
		return
	}
	rep := authz.Replay(cand, replayed(recs), func(name string) (*agents.Agent, bool) {
		a, err := s.store.Agent(r.Context(), name)
		return a, err == nil
	})
	if len(recs) == maxReplay {
		rep.Unchecked = append(rep.Unchecked, "only the newest "+strconv.Itoa(maxReplay)+" decisions were replayed")
	}
	reply(w, http.StatusOK, rep)
}
