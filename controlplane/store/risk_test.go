package store

import (
	"context"
	"testing"
	"time"
)

var noon = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func TestActivityCountsDenialsRateAndTheUsualRate(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	// An agent that made 1440 calls spread over the day before, one a minute.
	for m := 25; m <= 1440; m++ {
		if err := s.NoteCall(ctx, "a", "s", "t", false, noon.Add(-time.Duration(m)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	// Three refusals 10 minutes ago, one 90 minutes ago, and a burst now.
	for i := 0; i < 3; i++ {
		s.NoteCall(ctx, "a", "s", "t", true, noon.Add(-10*time.Minute))
	}
	s.NoteCall(ctx, "a", "s", "t", true, noon.Add(-90*time.Minute))
	for i := 0; i < 30; i++ {
		s.NoteCall(ctx, "a", "s", "t", false, noon)
	}
	s.NoteCall(ctx, "other", "s", "t", true, noon)

	act, err := s.AgentActivity(ctx, "a", noon)
	if err != nil {
		t.Fatal(err)
	}
	if act.DeniedLastHour != 3 {
		t.Errorf("denied in the last hour: %d", act.DeniedLastHour)
	}
	if act.CallsLastMinute != 30 {
		t.Errorf("calls in the last minute: %v", act.CallsLastMinute)
	}
	if act.PerMinute < 0.9 || act.PerMinute > 1.2 {
		t.Errorf("the usual rate: %v", act.PerMinute)
	}
	// Half a minute later the calls of the minute before count for half.
	act, _ = s.AgentActivity(ctx, "a", noon.Add(90*time.Second))
	if act.CallsLastMinute != 15 {
		t.Errorf("the sliding count: %v", act.CallsLastMinute)
	}
	// An agent nobody has seen has done nothing.
	if act, _ := s.AgentActivity(ctx, "nobody", noon); act != (Activity{}) {
		t.Errorf("%+v", act)
	}
}

func TestOldMinutesAreForgotten(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	s.NoteCall(ctx, "a", "s", "t", true, noon.Add(-30*time.Hour))
	s.NoteCall(ctx, "a", "s", "t", false, noon)
	var n int
	s.db.QueryRow(`SELECT count(*) FROM agent_minutes`).Scan(&n)
	if n != 1 {
		t.Errorf("%d minutes kept", n)
	}
}

func TestAToolIsNewOnlyTheFirstTime(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if seen, _ := s.ToolSeen(ctx, "a", "files", "read"); seen {
		t.Fatal("seen before it was used")
	}
	s.NoteCall(ctx, "a", "files", "read", false, noon)
	s.NoteCall(ctx, "a", "files", "read", true, noon)
	for tool, want := range map[string]bool{"read": true, "write": false} {
		if seen, _ := s.ToolSeen(ctx, "a", "files", tool); seen != want {
			t.Errorf("%s: %v", tool, seen)
		}
	}
	if seen, _ := s.ToolSeen(ctx, "b", "files", "read"); seen {
		t.Error("another agent's tool")
	}
	if seen, _ := s.ToolSeen(ctx, "a", "db", "read"); seen {
		t.Error("another server's tool")
	}
}

func TestOneAgentCannotFillTheToolTable(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	defer func(n int) { maxToolsPerAgent = n }(maxToolsPerAgent)
	maxToolsPerAgent = 10
	for i := 0; i < 30; i++ {
		s.NoteCall(ctx, "a", "s", string(rune('a'+i)), false, noon)
	}
	var n int
	s.db.QueryRow(`SELECT count(*) FROM tool_use WHERE agent = 'a'`).Scan(&n)
	if n != 10 {
		t.Errorf("%d tools kept", n)
	}
}

func TestFindingsAreCountedFromTheAuditOfOneAgent(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	lines := [][]byte{
		[]byte(`{"kind":"mcp","action":"redacted","agent":"a","findings":[{"category":"secret","count":2},{"category":"pii","count":9}]}`),
		[]byte(`{"kind":"mcp","action":"forwarded","agent":"a","findings":[{"category":"injection","count":1},{"category":"classifier","count":1}]}`),
		[]byte(`{"kind":"mcp","action":"forwarded","agent":"b","findings":[{"category":"secret","count":7}]}`),
		[]byte(`{"kind":"mcp","action":"forwarded","findings":[{"category":"secret","count":7}]}`),
		[]byte(`{"kind":"mcp","action":"forwarded","agent":"a"}`),
		[]byte(`{"kind":"http","action":"redacted","agent":"a","findings":[{"category":"entropy","count":3}]}`),
	}
	if _, _, err := s.AddAudit(ctx, "laptop", lines); err != nil {
		t.Fatal(err)
	}
	n, err := s.RecentFindings(ctx, "a", time.Now().Add(-time.Hour).UnixMilli())
	if err != nil || n != 4 {
		t.Errorf("%d %v: want secrets, injection and classifier of agent a only", n, err)
	}
	if n, _ := s.RecentFindings(ctx, "b", 0); n != 7 {
		t.Errorf("%d", n)
	}
	if n, _ := s.RecentFindings(ctx, "a", time.Now().Add(time.Hour).UnixMilli()); n != 0 {
		t.Errorf("findings from before the window: %d", n)
	}
	if n, _ := s.RecentFindings(ctx, "nobody", 0); n != 0 {
		t.Errorf("%d", n)
	}
}

func TestAnAgentsUsualRateLeavesOutItsLastMinutes(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	for i := 0; i < 30; i++ {
		s.NoteCall(ctx, "burst", "s", "t", false, noon)
	}
	s.NoteCall(ctx, "burst", "s", "t", false, noon.Add(-time.Minute))
	act, err := s.AgentActivity(ctx, "burst", noon)
	if err != nil {
		t.Fatal(err)
	}
	if act.PerMinute != 0 {
		t.Errorf("a burst that is still going counts toward the usual rate: %v", act.PerMinute)
	}
	// Two minutes on, the burst is behind it and does count.
	act, _ = s.AgentActivity(ctx, "burst", noon.Add(2*time.Minute))
	if act.PerMinute == 0 {
		t.Errorf("%v", act.PerMinute)
	}
}
