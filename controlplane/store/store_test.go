package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "cp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestVersionsActivateAndRollBack(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if _, err := s.Active(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("active before any: %v", err)
	}
	v1, _ := s.AddPolicy(ctx, "mode = 'monitor'\n", "h1", "first")
	v2, _ := s.AddPolicy(ctx, "mode = 'enforce'\n", "h2", "second")
	// The same as the newest: not stored twice.
	if again, _ := s.AddPolicy(ctx, "mode = 'enforce'\n", "h2", "again"); again != v2 {
		t.Fatalf("stored twice: %d", again)
	}
	if err := s.Activate(ctx, v2); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.Active(ctx); a.Version != v2 || !a.Active {
		t.Fatalf("active: %+v", a)
	}
	if err := s.Activate(ctx, v1); err != nil {
		t.Fatal(err)
	}
	list, _ := s.Policies(ctx, 10)
	if len(list) != 2 || list[0].Version != v2 || list[0].Active || !list[1].Active {
		t.Fatalf("list after rollback: %+v", list)
	}
	if err := s.Activate(ctx, 99); !errors.Is(err, ErrNotFound) {
		t.Fatalf("activate a version that does not exist: %v", err)
	}
}

func TestAuditIsStoredQueriedAndPruned(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	old := time.Now().Add(-48 * time.Hour).UnixMilli()
	stored, skipped, err := s.AddAudit(ctx, "laptop", [][]byte{
		[]byte(`{"ts_ms":1,"action":"forwarded"}`),
		[]byte(`{"kind":"mcp","action":"blocked","tool":"delete_repo","ts_ms":` + strconv.FormatInt(time.Now().UnixMilli(), 10) + `}`),
		[]byte(`{"action":"redacted","ts_ms":` + strconv.FormatInt(old, 10) + `}`),
		[]byte(`not json`),
		[]byte("{\"action\":\"forwarded\",\"bad\":\"\xff\"}"),
		[]byte(`{"no":"action"}`),
	})
	if err != nil || stored != 3 || skipped != 3 {
		t.Fatalf("stored %d skipped %d: %v", stored, skipped, err)
	}
	got, _ := s.Audit(ctx, Query{Kind: "mcp"})
	if len(got) != 1 || string(got[0]) == "" {
		t.Fatalf("mcp lines: %s", got)
	}
	// Lines live by when they arrived, whatever time they claim.
	if n, _ := s.Prune(ctx, 24*time.Hour); n != 0 {
		t.Fatalf("pruned %d lines that just arrived", n)
	}
	got, _ = s.Audit(ctx, Query{Plane: "laptop", SinceMs: time.Now().Add(-time.Minute).UnixMilli()})
	if len(got) != 3 {
		t.Fatalf("since: %d lines", len(got))
	}
	_ = old
}

func TestControlCharactersInALineAreEscaped(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	s.AddAudit(ctx, "laptop", [][]byte{[]byte("{\"action\":\"forwarded\",\"note\":\"a\u009b2Jb\"}")})
	got, _ := s.Audit(ctx, Query{})
	if len(got) != 1 || strings.ContainsRune(string(got[0]), 0x9b) || !strings.Contains(string(got[0]), `a\u009b2Jb`) {
		t.Fatalf("%q", got)
	}
	var v map[string]string
	if json.Unmarshal(got[0], &v) != nil || v["note"] != "a\u009b2Jb" {
		t.Fatalf("the line no longer means the same: %q", got[0])
	}
}

func TestPlanesReport(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	s.Seen(ctx, "a")
	s.Report(ctx, Plane{Name: "b", Version: 3, OK: false, Error: "bad\x1b[2J rule"})
	s.Report(ctx, Plane{Name: "a", Version: 3, OK: true})
	planes, _ := s.Planes(ctx)
	if len(planes) != 2 || !planes[0].OK || planes[1].Error != "bad [2J rule" {
		t.Fatalf("%+v", planes)
	}
}
