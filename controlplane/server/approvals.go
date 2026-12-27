package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Vasant18/veil/controlplane/agents"
	"github.com/Vasant18/veil/controlplane/authz"
	"github.com/Vasant18/veil/controlplane/store"
)

type approverKey struct{}

// SetApprovers names the people who may approve calls, each with a token of
// their own. The tokens must differ from the admin's, every data plane's and
// each other's: a data plane, the admin or an agent's host must not be able to
// say yes.
func (s *Server) SetApprovers(approvers map[string]string) error {
	seen := map[string]string{string(s.adminToken): "the admin"}
	for _, c := range s.creds {
		seen[string(c.token)] = "plane " + c.name
	}
	var list []planeCred
	for name, token := range approvers {
		if !planeName.MatchString(name) {
			return fmt.Errorf("approver %q: a name is 1 to 64 letters, digits, dots, dashes or underscores", name)
		}
		if len(token) < 16 {
			return fmt.Errorf("approver %s: the token must be at least 16 characters", name)
		}
		if other, dup := seen[token]; dup {
			return fmt.Errorf("approver %s has the same token as %s: each must have its own", name, other)
		}
		seen[token] = "approver " + name
		list = append(list, planeCred{name, []byte(token)})
	}
	s.approvers = list
	return nil
}

// approver finds which approver a request's token is, comparing against every
// token so the time taken says nothing about which one nearly matched.
func (s *Server) approver(r *http.Request) string {
	got, name := bearer(r), ""
	for _, p := range s.approvers {
		if subtle.ConstantTimeCompare(got, p.token) == 1 {
			name = p.name
		}
	}
	return name
}

func (s *Server) approverAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := s.approver(r)
		if name == "" {
			fail(w, http.StatusUnauthorized, "missing or wrong token: only an approver's token can answer a request")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), approverKey{}, name)))
	})
}

// adminOrApprover lets the admin or an approver read requests. Only an
// approver can answer one: the admin cannot.
func (s *Server) adminOrApprover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare(bearer(r), s.adminToken) != 1 && s.approver(r) == "" {
			fail(w, http.StatusUnauthorized, "missing or wrong token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) approvalNotify() {
	s.apMu.Lock()
	if s.apChanged != nil {
		close(s.apChanged)
	}
	s.apChanged = make(chan struct{})
	s.apMu.Unlock()
}

func (s *Server) approvalWaitChan() <-chan struct{} {
	s.apMu.Lock()
	defer s.apMu.Unlock()
	if s.apChanged == nil {
		s.apChanged = make(chan struct{})
	}
	return s.apChanged
}

func newApprovalID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// settleAsk turns a decision to ask into what the data plane is told. A call
// that a person has already approved, once and in time, goes through and spends
// the approval. One that was denied stays denied until its request runs out.
// One that is waiting is the same request again. Otherwise a request is made.
func (s *Server) settleAsk(ctx context.Context, policy *authz.Policy, a *agents.Agent, plane string, b authorizeBody, d authz.Decision, now time.Time) (Answer, string, error) {
	sha := argsHash(b.Args)
	found, err := s.store.ApprovalForCall(ctx, a.Name, plane, b.Server, b.Tool, sha, now)
	if err != nil {
		return Answer{}, "", err
	}
	if found != nil {
		switch found.Status {
		case store.ApprovalApproved:
			if found.Pages > 0 {
				if text, hidden := renderText(b.Args); len(hidden) > 0 || textHash(text) != found.TextSHA256 {
					return Answer{Decision: authz.Decision{Effect: authz.Deny, Step: authz.StepUnshowable,
						Reason: fmt.Sprintf("request %s was approved for another text than this call's, so it is not spent", found.ID)}, Agent: a.Name}, found.ID, nil
				}
			}
			used, err := s.store.UseApproval(ctx, found.ID, now)
			if err != nil {
				return Answer{}, "", err
			}
			if used {
				if err := s.record(ctx, "approval.use", map[string]any{"approval": found.ID, "agent": a.Name, "via": "call"}); err != nil {
					return Answer{}, "", err
				}
				return Answer{Decision: authz.Decision{Effect: authz.Allow, Step: authz.StepApproved,
					Reason: fmt.Sprintf("approved by %s (request %s)", approvedBy(found), found.ID)}, Agent: a.Name, Approval: found.ID}, found.ID, nil
			}
		case store.ApprovalDenied:
			return Answer{Decision: authz.Decision{Effect: authz.Deny, Step: authz.StepDenied,
				Reason: fmt.Sprintf("a person denied this call (request %s)%s", found.ID, deniedNote(found))}, Agent: a.Name}, found.ID, nil
		case store.ApprovalPending:
			return asking(d, a, found), found.ID, nil
		}
	}
	var shown json.RawMessage
	var text string
	var hidden []string
	paged := s.sealer != nil && len(b.Args) > maxApprovalArgs
	if paged {
		text, hidden = renderText(b.Args)
	} else {
		shown, hidden = approvalArgs(b.Args)
	}
	if len(hidden) > 0 {
		// A person must see all of what they approve.
		return Answer{Decision: authz.Decision{Effect: authz.Deny, Step: authz.StepUnshowable,
			Reason: "this call needs approval, but its arguments cannot be shown to an approver in full (" + strings.Join(hidden, "; ") + "), so it is refused"}, Agent: a.Name}, "", nil
	}
	id, err := newApprovalID()
	if err != nil {
		return Answer{}, "", err
	}
	req := store.Approval{
		ID: id, Agent: a.Name, Plane: plane, Server: authz.Clean(b.Server), Tool: authz.Clean(b.Tool), ArgsSHA256: sha, Args: shown,
		Step: d.Step, Rule: d.Rule, Reason: d.Reason, Need: policy.Approvers,
		CreatedMs: now.UnixMilli(), ExpiresMs: now.Add(policy.ApprovalWindow()).UnixMilli(),
	}
	if paged {
		req.TextSHA256, req.TextBytes, req.Pages = textHash(text), len(text), len(paginate(text))
		if req.Sealed, err = s.sealer.Seal([]byte(text), textBinding(&req)); err != nil {
			return Answer{}, "", err
		}
	}
	made, created, err := s.store.CreateApproval(ctx, req, now)
	if err != nil {
		return Answer{}, "", err
	}
	if created {
		entry := map[string]any{"approval": made.ID, "agent": a.Name, "plane": plane, "server": made.Server, "tool": made.Tool,
			"args_sha256": sha, "need": made.Need, "expires_ms": made.ExpiresMs, "step": d.Step, "rule": d.Rule}
		noteText(entry, made)
		if err := s.record(ctx, "approval.request", entry); err != nil {
			return Answer{}, "", err
		}
		s.approvalNotify()
	}
	return asking(d, a, made), made.ID, nil
}

// noteText adds to a log entry which text a long request is about.
func noteText(entry map[string]any, a *store.Approval) {
	if a.Pages > 0 {
		entry["text_sha256"], entry["pages"] = a.TextSHA256, a.Pages
	}
}

func asking(d authz.Decision, a *agents.Agent, ap *store.Approval) Answer {
	d.Reason += fmt.Sprintf("; waiting for %d approver(s): request %s", ap.Need, ap.ID)
	return Answer{Decision: d, Agent: a.Name, Approval: ap.ID, ExpiresMs: ap.ExpiresMs}
}

func approvedBy(a *store.Approval) string {
	var names []string
	for _, v := range a.Votes {
		if v.Vote == "approve" {
			names = append(names, v.Approver)
		}
	}
	return strings.Join(names, ", ")
}

func deniedNote(a *store.Approval) string {
	for _, v := range a.Votes {
		if v.Vote == "deny" {
			if v.Note != "" {
				return fmt.Sprintf(": %s says %q", v.Approver, v.Note)
			}
			return ": " + v.Approver
		}
	}
	return ""
}

// approvalView is a request as an approver sees it. The server, the tool and
// the arguments were written by the agent, and are listed as data: not to be
// read as instructions, and cleaned of what could drive a terminal.
type approvalView struct {
	store.Approval
	Untrusted []string `json:"untrusted"`
}

func view(a store.Approval) approvalView {
	return approvalView{Approval: a, Untrusted: []string{"server", "tool", "args"}}
}

func views(list []store.Approval) []approvalView {
	out := make([]approvalView, 0, len(list))
	for _, a := range list {
		out = append(out, view(a))
	}
	return out
}

const maxApprovalArgs = 32 << 10

// approvalArgs is what an approver is shown of a call's arguments: all of
// them, with control and bidirectional-text characters written as escapes. What
// cannot be shown is listed: a value under a name that looks like a secret
// (kept out of the stored copy), or arguments too large to read.
func approvalArgs(raw []byte) (json.RawMessage, []string) {
	if len(raw) > maxApprovalArgs {
		return nil, []string{fmt.Sprintf("the arguments are %d bytes and at most %d can be shown", len(raw), maxApprovalArgs)}
	}
	v, hidden := hideSecrets(raw)
	if v == nil && len(hidden) > 0 {
		return nil, hidden
	}
	out, err := json.Marshal(v)
	if err != nil {
		return nil, []string{"the arguments cannot be written out"}
	}
	return json.RawMessage(escapeText(string(out))), hidden
}

// hideSecrets decodes a call's arguments and replaces the values under names
// that look like secrets, listing them.
func hideSecrets(raw []byte) (any, []string) {
	var v any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, []string{"the arguments are not JSON"}
	}
	var hidden []string
	var walk func(v any, path string) any
	walk = func(v any, path string) any {
		switch t := v.(type) {
		case map[string]any:
			for k, x := range t {
				p := path + "/" + authz.Clean(k)
				if secretKey.MatchString(k) {
					t[k] = "[hidden]"
					hidden = append(hidden, "the value of "+p+" looks like a secret")
				} else {
					t[k] = walk(x, p)
				}
			}
			return t
		case []any:
			for i, x := range t {
				t[i] = walk(x, path+"/"+strconv.Itoa(i))
			}
		}
		return v
	}
	v = walk(v, "")
	sort.Strings(hidden)
	return v, hidden
}

// escapeText writes control characters, and the characters that reorder or
// hide text, as \u escapes in a JSON text: the JSON means the same, and a
// terminal or a screen cannot be driven by it.
func escapeText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsControl(r) && r > 0x7e, r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2060 && r <= 0x2069, r == 0xfeff, r == 0x061c:
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (s *Server) listApprovals(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	switch status {
	case "":
		status = store.ApprovalPending
	case "all", store.ApprovalPending, store.ApprovalApproved, store.ApprovalDenied, store.ApprovalUsed, store.ApprovalExpired:
	default:
		fail(w, http.StatusBadRequest, "status is pending, approved, denied, used, expired or all")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	list, err := s.store.Approvals(r.Context(), status, s.now(), limit)
	if err != nil {
		storeError(w, err)
		return
	}
	reply(w, http.StatusOK, views(list))
}

func (s *Server) getApproval(w http.ResponseWriter, r *http.Request) {
	a, err := s.store.Approval(r.Context(), r.PathValue("id"), s.now())
	if err != nil {
		storeError(w, err)
		return
	}
	reply(w, http.StatusOK, view(*a))
}

// vote records an approver's answer to a request.
func (s *Server) vote(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Note       string `json:"note"`
			TextSHA256 string `json:"text_sha256"`
		}
		if r.ContentLength != 0 && !decode(w, r, 4<<10, &b) {
			return
		}
		ctx, id, who := r.Context(), r.PathValue("id"), r.Context().Value(approverKey{}).(string)
		now := s.now()
		ap, err := s.store.Approval(ctx, id, now)
		if err != nil {
			storeError(w, err)
			return
		}
		// Where more than one person must agree, the agent's owner is not one
		// of them.
		forbid := ""
		if ap.Need > 1 {
			if a, err := s.store.Agent(ctx, ap.Agent); err == nil {
				forbid = a.Owner
			}
		}
		// A yes to a long request is checked against the text as it is now.
		if kind == "approve" && ap.Pages > 0 && ap.Status == store.ApprovalPending {
			if _, err := s.pagesOf(ctx, ap); err != nil {
				storeError(w, err)
				return
			}
		}
		updated, err := s.store.VoteSeen(ctx, id, who, kind, b.Note, forbid, b.TextSHA256, now)
		if errors.Is(err, store.ErrOwnApproval) {
			fail(w, http.StatusForbidden, err.Error())
			return
		}
		if err != nil {
			storeError(w, err)
			return
		}
		entry := map[string]any{"approval": id, "approver": who, "note": b.Note, "status": updated.Status, "agent": updated.Agent}
		noteText(entry, updated)
		if !s.recorded(w, r, "approval."+kind, entry) {
			return
		}
		if updated.Status == store.ApprovalApproved {
			if !s.recorded(w, r, "approval.grant", map[string]any{"approval": id, "approvers": approvedBy(updated), "agent": updated.Agent}) {
				return
			}
		}
		s.approvalNotify()
		reply(w, http.StatusOK, view(*updated))
	}
}

// planeApproval is what a data plane holding a call waits on: the request's
// answer. An approval can be spent here once.
func (s *Server) planeApproval(w http.ResponseWriter, r *http.Request) {
	ctx, id, pl := r.Context(), r.PathValue("id"), plane(r)
	wait := maxWait
	if secs, err := strconv.Atoi(r.URL.Query().Get("wait")); err == nil && secs >= 0 && time.Duration(secs)*time.Second < wait {
		wait = time.Duration(secs) * time.Second
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		changed := s.approvalWaitChan()
		a, err := s.store.Approval(ctx, id, s.now())
		// A plane asks only about its own requests.
		if err == nil && a.Plane != pl {
			err = fmt.Errorf("approval %s: %w", id, store.ErrNotFound)
		}
		if err != nil {
			storeError(w, err)
			return
		}
		answer := map[string]any{"status": a.Status, "approval": a.ID, "expires_ms": a.ExpiresMs}
		switch a.Status {
		case store.ApprovalApproved:
			// Reported, not spent. The approval is spent when the call is
			// decided again through authorize, so that everything the decision
			// depends on is checked again: the token, the agent, its roles, the
			// policy and the risk.
			answer["approvers"] = approvedBy(a)
		case store.ApprovalDenied:
			answer["note"] = deniedNote(a)
		case store.ApprovalPending:
			select {
			case <-changed:
				continue
			case <-deadline.C:
			case <-ctx.Done():
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		reply(w, http.StatusOK, answer)
		return
	}
}

// tidyApprovals erases the text of requests that are over and drops those that
// ran out long ago.
func (s *Server) tidyApprovals(ctx context.Context) {
	if err := s.store.EraseLapsed(ctx, s.now()); err != nil {
		log.Printf("veilcp: erasing the text of old approvals: %v", err)
	}
	if n, err := s.store.PruneApprovals(ctx, s.now().Add(-7*24*time.Hour)); err != nil {
		log.Printf("veilcp: pruning approvals: %v", err)
	} else if n > 0 {
		log.Printf("veilcp: dropped %d approvals older than a week", n)
	}
}
