package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func req(id string, need int, at time.Time) Approval {
	return Approval{ID: id, Agent: "a", Plane: "laptop", Server: "mail", Tool: "send_email", ArgsSHA256: "h1", Step: "ask-rule", Reason: "asks",
		Need: need, CreatedMs: at.UnixMilli(), ExpiresMs: at.Add(10 * time.Minute).UnixMilli()}
}

func TestAnAskForTheSameCallIsTheSameRequest(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	first, created, err := s.CreateApproval(ctx, req("one", 1, noon), noon)
	if err != nil || !created || first.Status != ApprovalPending {
		t.Fatalf("%+v %v %v", first, created, err)
	}
	again, created, err := s.CreateApproval(ctx, req("two", 1, noon), noon)
	if err != nil || created || again.ID != "one" {
		t.Errorf("a second ask for one call made a second request: %+v %v %v", again, created, err)
	}
	// A different argument, a different agent or plane, is a different call.
	for name, mod := range map[string]func(*Approval){
		"arguments": func(a *Approval) { a.ArgsSHA256 = "h2" },
		"agent":     func(a *Approval) { a.Agent = "b" },
		"plane":     func(a *Approval) { a.Plane = "ci" },
		"tool":      func(a *Approval) { a.Tool = "send_sms" },
		"server":    func(a *Approval) { a.Server = "chat" },
	} {
		r := req("x-"+name, 1, noon)
		mod(&r)
		if _, created, err := s.CreateApproval(ctx, r, noon); err != nil || !created {
			t.Errorf("%s: %v %v", name, created, err)
		}
	}
	// Once the first has run out, the same call can be asked about again.
	later := noon.Add(11 * time.Minute)
	n, created, err := s.CreateApproval(ctx, req("three", 1, later), later)
	if err != nil || !created || n.ID != "three" {
		t.Errorf("after the first expired: %+v %v %v", n, created, err)
	}
}

func TestEnoughDifferentPeopleApprove(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	s.CreateApproval(ctx, req("r", 2, noon), noon)
	a, err := s.Vote(ctx, "r", "carol", "approve", "fine", "", noon)
	if err != nil || a.Status != ApprovalPending {
		t.Fatalf("one of two: %+v %v", a, err)
	}
	if _, err := s.Vote(ctx, "r", "carol", "approve", "", "", noon); !errors.Is(err, ErrConflict) {
		t.Errorf("the same person twice: %v", err)
	}
	if _, err := s.Vote(ctx, "r", "carol", "deny", "", "", noon); !errors.Is(err, ErrConflict) {
		t.Errorf("a person changing their vote: %v", err)
	}
	a, err = s.Vote(ctx, "r", "dave", "approve", "", "", noon)
	if err != nil || a.Status != ApprovalApproved || len(a.Votes) != 2 {
		t.Errorf("two of two: %+v %v", a, err)
	}
	if _, err := s.Vote(ctx, "r", "erin", "approve", "", "", noon); !errors.Is(err, ErrConflict) {
		t.Errorf("a vote after it was approved: %v", err)
	}
}

func TestOneNoEndsARequest(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	s.CreateApproval(ctx, req("r", 3, noon), noon)
	s.Vote(ctx, "r", "carol", "approve", "", "", noon)
	a, err := s.Vote(ctx, "r", "dave", "deny", "not today", "", noon)
	if err != nil || a.Status != ApprovalDenied {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := s.Vote(ctx, "r", "erin", "approve", "", "", noon); !errors.Is(err, ErrConflict) {
		t.Errorf("a vote after a denial: %v", err)
	}
	if used, _ := s.UseApproval(ctx, "r", noon); used {
		t.Error("a denied request was spent")
	}
}

func TestAnOwnerWhoIsForbiddenCannotVoteAndANonVoteChangesNothing(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	s.CreateApproval(ctx, req("r", 2, noon), noon)
	for _, spelling := range []string{"alice", "Alice", "ALICE"} {
		if _, err := s.Vote(ctx, "r", spelling, "approve", "", "alice", noon); !errors.Is(err, ErrOwnApproval) {
			t.Errorf("%s: %v", spelling, err)
		}
	}
	if _, err := s.Vote(ctx, "r", "carol", "maybe", "", "", noon); !errors.Is(err, ErrInvalid) {
		t.Errorf("a vote that is neither: %v", err)
	}
	if _, err := s.Vote(ctx, "nope", "carol", "approve", "", "", noon); !errors.Is(err, ErrNotFound) {
		t.Errorf("%v", err)
	}
	a, _ := s.Approval(ctx, "r", noon)
	if len(a.Votes) != 0 || a.Status != ApprovalPending {
		t.Errorf("a refused vote was kept: %+v", a)
	}
}

func TestAnApprovalIsSpentOnceAndOnlyBeforeItExpires(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	s.CreateApproval(ctx, req("r", 1, noon), noon)
	if used, _ := s.UseApproval(ctx, "r", noon); used {
		t.Error("spent before it was approved")
	}
	s.Vote(ctx, "r", "carol", "approve", "", "", noon)
	if used, err := s.UseApproval(ctx, "r", noon.Add(time.Minute)); err != nil || !used {
		t.Fatalf("%v %v", used, err)
	}
	if used, _ := s.UseApproval(ctx, "r", noon.Add(time.Minute)); used {
		t.Error("spent twice")
	}
	if a, _ := s.Approval(ctx, "r", noon); a.Status != ApprovalUsed {
		t.Errorf("%+v", a)
	}
	// Approved but not used in time.
	s.CreateApproval(ctx, req("late", 1, noon), noon)
	s.db.Exec(`UPDATE approvals SET args_sha = 'other' WHERE id = 'r'`)
	s.CreateApproval(ctx, func() Approval { r := req("late2", 1, noon); r.ArgsSHA256 = "h9"; return r }(), noon)
	s.Vote(ctx, "late2", "carol", "approve", "", "", noon)
	if used, _ := s.UseApproval(ctx, "late2", noon.Add(10*time.Minute)); used {
		t.Error("spent at its expiry")
	}
	if a, _ := s.Approval(ctx, "late2", noon.Add(10*time.Minute)); a.Status != ApprovalExpired {
		t.Errorf("%+v", a)
	}
	if _, err := s.Vote(ctx, "late", "dave", "approve", "", "", noon.Add(11*time.Minute)); !errors.Is(err, ErrConflict) {
		t.Errorf("a vote on an expired request: %v", err)
	}
}

func TestOnlyOneOfManySpendersWins(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	s.CreateApproval(ctx, req("r", 1, noon), noon)
	s.Vote(ctx, "r", "carol", "approve", "", "", noon)
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if used, err := s.UseApproval(ctx, "r", noon); err == nil && used {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Errorf("%d spenders won", wins)
	}
}

func TestACallFindsItsApprovalByAgentPlaneToolAndArguments(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if got, err := s.ApprovalForCall(ctx, "a", "laptop", "mail", "send_email", "h1", noon); err != nil || got != nil {
		t.Fatalf("%+v %v", got, err)
	}
	s.CreateApproval(ctx, req("r", 1, noon), noon)
	for name, c := range map[string][5]string{
		"the call":      {"a", "laptop", "mail", "send_email", "h1"},
		"another agent": {"b", "laptop", "mail", "send_email", "h1"},
		"another plane": {"a", "ci", "mail", "send_email", "h1"},
		"another tool":  {"a", "laptop", "mail", "send_sms", "h1"},
		"other args":    {"a", "laptop", "mail", "send_email", "h2"},
	} {
		got, err := s.ApprovalForCall(ctx, c[0], c[1], c[2], c[3], c[4], noon)
		if err != nil || (name == "the call") != (got != nil) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
	// A denial is found until it runs out; a used or expired one is not.
	s.Vote(ctx, "r", "carol", "deny", "no", "", noon)
	if got, _ := s.ApprovalForCall(ctx, "a", "laptop", "mail", "send_email", "h1", noon.Add(time.Minute)); got == nil || got.Status != ApprovalDenied || len(got.Votes) != 1 {
		t.Errorf("%+v", got)
	}
	if got, _ := s.ApprovalForCall(ctx, "a", "laptop", "mail", "send_email", "h1", noon.Add(11*time.Minute)); got != nil {
		t.Errorf("a denial past its expiry: %+v", got)
	}
}

func TestAFloodOfAsksCannotFillTheTable(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	defer func(n int) { maxLiveApprovals = n }(maxLiveApprovals)
	maxLiveApprovals = 20
	for i := 0; i < 20; i++ {
		r := req(fmt.Sprintf("id-%d", i), 1, noon)
		r.ArgsSHA256 = fmt.Sprintf("h%d", i)
		if _, _, err := s.CreateApproval(ctx, r, noon); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
	}
	r := req("one-too-many", 1, noon)
	r.ArgsSHA256 = "hx"
	if _, _, err := s.CreateApproval(ctx, r, noon); !errors.Is(err, ErrConflict) {
		t.Errorf("%v", err)
	}
	// An ask for a call that already has a request is not a new one.
	dup := req("dup", 1, noon)
	dup.ArgsSHA256 = "h0"
	if got, created, err := s.CreateApproval(ctx, dup, noon); err != nil || created || got.ID != "id-0" {
		t.Errorf("%+v %v %v", got, created, err)
	}
}

func TestListingFiltersByStatusIncludingExpired(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	for i, status := range []string{"pending", "approved", "denied", "stale"} {
		r := req(fmt.Sprintf("r%d", i), 1, noon)
		r.ArgsSHA256 = status
		s.CreateApproval(ctx, r, noon)
		switch status {
		case "approved":
			s.Vote(ctx, r.ID, "carol", "approve", "", "", noon)
		case "denied":
			s.Vote(ctx, r.ID, "carol", "deny", "", "", noon)
		case "stale":
			s.db.Exec(`UPDATE approvals SET expires_ms = ? WHERE id = ?`, noon.Add(-time.Hour).UnixMilli(), r.ID)
		}
	}
	for status, want := range map[string]int{"pending": 1, "approved": 1, "denied": 1, "expired": 1, "used": 0, "all": 4} {
		got, err := s.Approvals(ctx, status, noon, 100)
		if err != nil || len(got) != want {
			t.Errorf("%s: %d %v", status, len(got), err)
		}
	}
}

func TestOldRequestsArePrunedButLiveOnesStay(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	old := noon.Add(-10 * 24 * time.Hour)
	s.CreateApproval(ctx, req("old-used", 1, old), old)
	s.Vote(ctx, "old-used", "carol", "approve", "", "", old)
	s.UseApproval(ctx, "old-used", old)
	live := req("live", 1, noon)
	live.ArgsSHA256 = "other"
	s.CreateApproval(ctx, live, noon)
	n, err := s.PruneApprovals(ctx, noon.Add(-7*24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if _, err := s.Approval(ctx, "old-used", noon); !errors.Is(err, ErrNotFound) {
		t.Errorf("%v", err)
	}
	if _, err := s.Approval(ctx, "live", noon); err != nil {
		t.Errorf("%v", err)
	}
	var votes int
	s.db.QueryRow(`SELECT count(*) FROM approval_votes`).Scan(&votes)
	if votes != 0 {
		t.Errorf("%d orphan votes", votes)
	}
}
