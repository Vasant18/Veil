package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func paged(id, sha string, size int) Approval {
	a := req(id, 1, noon)
	a.ArgsSHA256, a.TextSHA256, a.Pages, a.TextBytes = sha, "hash-"+id, 2, size
	a.Sealed = bytes.Repeat([]byte{1}, size)
	return a
}

func TestAYesNeedsTheHashAndEveryPage(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	s.CreateApproval(ctx, paged("r", "h1", 10), noon)
	yes := func(who, hash string) error {
		_, err := s.VoteSeen(ctx, "r", who, "approve", "", "", hash, noon)
		return err
	}
	if err := yes("carol", ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("no hash: %v", err)
	}
	if _, err := s.Vote(ctx, "r", "carol", "approve", "", "", noon); !errors.Is(err, ErrInvalid) {
		t.Errorf("Vote: %v", err)
	}
	// A page that does not exist does not make up for one that was not shown.
	for _, n := range []int{1, 1, 3, 0, -1} {
		if err := s.ShowPage(ctx, "r", "carol", n, noon); err != nil {
			t.Fatal(err)
		}
	}
	if err := yes("carol", "hash-r"); !errors.Is(err, ErrConflict) {
		t.Errorf("one page of two: %v", err)
	}
	s.ShowPage(ctx, "r", "carol", 2, noon)
	if err := yes("carol", "hash-x"); !errors.Is(err, ErrConflict) {
		t.Errorf("another hash: %v", err)
	}
	if err := yes("dave", "hash-r"); !errors.Is(err, ErrConflict) {
		t.Errorf("someone who was shown nothing: %v", err)
	}
	if err := yes("carol", "hash-r"); err != nil {
		t.Fatal(err)
	}
}

func TestSealedTextsHaveARoomLimit(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	old := maxSealedBytes
	maxSealedBytes = 100
	t.Cleanup(func() { maxSealedBytes = old })

	if _, _, err := s.CreateApproval(ctx, paged("one", "h1", 60), noon); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateApproval(ctx, paged("two", "h2", 60), noon); !errors.Is(err, ErrConflict) {
		t.Fatalf("over the limit: %v", err)
	}
	// A short request holds nothing sealed and is not refused for it.
	short := req("short", 1, noon)
	short.ArgsSHA256 = "h3"
	if _, _, err := s.CreateApproval(ctx, short, noon); err != nil {
		t.Fatal(err)
	}
	// What has run out gives its room back.
	later := noon.Add(11 * time.Minute)
	next := paged("three", "h4", 60)
	next.ExpiresMs = later.Add(time.Minute).UnixMilli()
	if _, _, err := s.CreateApproval(ctx, next, later); err != nil {
		t.Fatal(err)
	}
	if sealed, err := s.Sealed(ctx, "one"); err != nil || sealed != nil {
		t.Errorf("an expired request keeps %d bytes: %v", len(sealed), err)
	}
}

func TestPruningARequestWithPagesShown(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	s.CreateApproval(ctx, paged("r", "h1", 10), noon)
	s.ShowPage(ctx, "r", "carol", 1, noon)
	if n, err := s.PruneApprovals(ctx, noon.Add(time.Hour)); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
}

func TestAnOlderDatabaseGetsTheColumns(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE approvals (id TEXT PRIMARY KEY, agent TEXT NOT NULL, plane TEXT NOT NULL, server TEXT NOT NULL, tool TEXT NOT NULL,
		args_sha TEXT NOT NULL, args TEXT NOT NULL DEFAULT '', step TEXT NOT NULL, rule TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL, status TEXT NOT NULL,
		need INTEGER NOT NULL, created_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL, used_ms INTEGER NOT NULL DEFAULT 0);
		INSERT INTO approvals (id, agent, plane, server, tool, args_sha, step, reason, status, need, created_ms, expires_ms)
		VALUES ('old', 'a', 'laptop', 'mail', 'send_email', 'h0', 'ask-rule', 'asks', 'pending', 1, 1, 9999999999999)`)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	// Twice: the second opening finds the columns there.
	for range 2 {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		a, err := s.Approval(ctx, "old", noon)
		if err != nil || a.Pages != 0 || a.TextSHA256 != "" {
			t.Errorf("%+v %v", a, err)
		}
		if _, _, err := s.CreateApproval(ctx, paged("new", "h1", 10), noon); err != nil {
			t.Error(err)
		}
		s.Close()
	}
}
