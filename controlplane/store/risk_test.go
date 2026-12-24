package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

var noon = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func TestActivityCountsDenialsRateAndTheUsualRate(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	// An agent that made 1440 calls spread over the day before, one a minute.
	for m := 25; m <= 1440; m++ {
		if err := s.NoteCall(ctx, "laptop", "a", "s", "t", false, noon.Add(-time.Duration(m)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	// Three refusals 10 minutes ago, one 90 minutes ago, and a burst now.
	for i := 0; i < 3; i++ {
		s.NoteCall(ctx, "laptop", "a", "s", "t", true, noon.Add(-10*time.Minute))
	}
	s.NoteCall(ctx, "laptop", "a", "s", "t", true, noon.Add(-90*time.Minute))
	for i := 0; i < 30; i++ {
		s.NoteCall(ctx, "laptop", "a", "s", "t", false, noon)
	}
	s.NoteCall(ctx, "laptop", "other", "s", "t", true, noon)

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
	s.NoteCall(ctx, "laptop", "a", "s", "t", true, noon.Add(-30*time.Hour))
	s.NoteCall(ctx, "laptop", "a", "s", "t", false, noon)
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
	s.NoteCall(ctx, "laptop", "a", "files", "read", false, noon)
	s.NoteCall(ctx, "laptop", "a", "files", "read", true, noon)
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
		s.NoteCall(ctx, "laptop", "a", "s", string(rune('a'+i)), false, noon)
	}
	var n int
	s.db.QueryRow(`SELECT count(*) FROM tool_use WHERE agent = 'a'`).Scan(&n)
	if n != 10 {
		t.Errorf("%d tools kept", n)
	}
}

func TestFindingsAreCountedFromTheAuditOfOneAuthorizedAgent(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	now := time.Now()
	s.NoteCall(ctx, "laptop", "a", "s", "t", false, now)
	s.NoteCall(ctx, "laptop", "b", "s", "t", false, now)
	lines := [][]byte{
		[]byte(`{"kind":"mcp","action":"redacted","agent":"a","findings":[{"category":"secret","count":2},{"category":"pii","count":9}]}`),
		[]byte(`{"kind":"mcp","action":"forwarded","agent":"a","findings":[{"category":"injection","count":1},{"category":"classifier","count":1}]}`),
		[]byte(`{"kind":"mcp","action":"forwarded","agent":"b","findings":[{"category":"secret","count":7}]}`),
		[]byte(`{"kind":"mcp","action":"forwarded","findings":[{"category":"secret","count":7}]}`),
		[]byte(`{"kind":"mcp","action":"forwarded","agent":"a"}`),
		[]byte(`{"kind":"http","action":"redacted","agent":"a","findings":[{"category":"entropy","count":3}]}`),
		[]byte(`{"kind":"mcp","action":"redacted","agent":"a","findings":[{"category":"secret"}]}`),
	}
	if _, _, err := s.AddAudit(ctx, "laptop", lines); err != nil {
		t.Fatal(err)
	}
	n, err := s.RecentFindings(ctx, "a", now.Add(-time.Hour).UnixMilli())
	if err != nil || n != 5 {
		t.Errorf("%d %v: want secrets, injection and classifier of agent a only, a finding with no count once", n, err)
	}
	if n, _ := s.RecentFindings(ctx, "b", 0); n != 7 {
		t.Errorf("%d", n)
	}
	if n, _ := s.RecentFindings(ctx, "a", now.Add(time.Hour).UnixMilli()); n != 0 {
		t.Errorf("findings from before the window: %d", n)
	}
	if n, _ := s.RecentFindings(ctx, "nobody", 0); n != 0 {
		t.Errorf("%d", n)
	}
}

func TestACountThatIsNotAPlainSmallWholeNumberCountsForNothing(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	s.NoteCall(ctx, "laptop", "a", "s", "t", false, time.Now())
	for _, count := range []string{"-5", "-1000000", "1001", "99999999999", "1.5", "2.0e0", `"7"`, "null", "true", "[3]", "{}", "1e400"} {
		line := fmt.Sprintf(`{"kind":"mcp","action":"redacted","agent":"a","findings":[{"category":"secret","count":%s}]}`, count)
		if _, _, err := s.AddAudit(ctx, "laptop", [][]byte{[]byte(line)}); err != nil {
			t.Fatalf("%s: %v", count, err)
		}
	}
	// Entries that are not findings at all.
	s.AddAudit(ctx, "laptop", [][]byte{[]byte(`{"kind":"mcp","action":"x","agent":"a","findings":[5,"secret",null,[{"category":"secret","count":9}],{"category":"secret","count":1000},{"category":"secret","count":0}]}`)})
	n, err := s.RecentFindings(ctx, "a", 0)
	if err != nil || n != 1000 {
		t.Errorf("%d %v: only the plain count of 1000 should count", n, err)
	}
	// A negative count cannot cancel a real one.
	s.AddAudit(ctx, "laptop", [][]byte{[]byte(`{"kind":"mcp","action":"x","agent":"a","findings":[{"category":"secret","count":-1000}]}`)})
	if n, _ := s.RecentFindings(ctx, "a", 0); n != 1000 {
		t.Errorf("a negative count moved the total to %d", n)
	}
}

func TestALineIsCountedForAnAgentOnlyIfThePlaneWasToldItsName(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	now := time.Now()
	// laptop has served agent a; ci has served nobody.
	s.NoteCall(ctx, "laptop", "a", "s", "t", false, now)
	s.NoteCall(ctx, "ci", "c", "s", "t", false, now)
	line := []byte(`{"kind":"mcp","action":"redacted","agent":"a","findings":[{"category":"secret","count":4}]}`)
	for _, plane := range []string{"ci", "ci", "elsewhere"} {
		if _, _, err := s.AddAudit(ctx, plane, [][]byte{line}); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := s.RecentFindings(ctx, "a", 0); n != 0 {
		t.Errorf("another plane's lines moved agent a's risk: %d", n)
	}
	// The lines are kept, and the names are listed for an admin.
	claims, err := s.ClaimedAgents(ctx)
	if err != nil || len(claims) != 2 {
		t.Fatalf("%v %+v", err, claims)
	}
	for _, c := range claims {
		if c.Agent != "a" || (c.Plane == "ci" && c.Lines != 2) || (c.Plane == "elsewhere" && c.Lines != 1) {
			t.Errorf("%+v", c)
		}
	}
	var stored int
	s.db.QueryRow(`SELECT count(*) FROM audit`).Scan(&stored)
	if stored != 3 {
		t.Errorf("%d lines stored", stored)
	}
	// The plane that served agent a may name it.
	s.AddAudit(ctx, "laptop", [][]byte{line})
	if n, _ := s.RecentFindings(ctx, "a", 0); n != 4 {
		t.Errorf("%d", n)
	}
	// A vouch that is more than a day old is not one.
	s.db.Exec(`UPDATE plane_agents SET last_ms = ? WHERE plane = 'laptop'`, now.Add(-25*time.Hour).UnixMilli())
	s.AddAudit(ctx, "laptop", [][]byte{line})
	if n, _ := s.RecentFindings(ctx, "a", 0); n != 4 {
		t.Errorf("a stale vouch counted: %d", n)
	}
}

func TestOneLineOfNamesCannotFillTheClaimsList(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	var lines [][]byte
	for i := 0; i < maxClaimed+200; i++ {
		lines = append(lines, []byte(fmt.Sprintf(`{"kind":"mcp","action":"x","agent":"agent-%d"}`, i)))
	}
	if _, _, err := s.AddAudit(ctx, "laptop", lines); err != nil {
		t.Fatal(err)
	}
	claims, _ := s.ClaimedAgents(ctx)
	if len(claims) != maxClaimed {
		t.Errorf("%d names kept", len(claims))
	}
}

func TestAnAuditTableFromBeforeAgentsGainsTheColumn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, plane TEXT NOT NULL, ts_ms INTEGER NOT NULL, kind TEXT NOT NULL, action TEXT NOT NULL, line TEXT NOT NULL);
		INSERT INTO audit (plane, ts_ms, kind, action, line) VALUES ('laptop', 1, 'http', 'forwarded', '{"action":"forwarded"}')`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var agent string
	if err := s.db.QueryRow(`SELECT agent FROM audit`).Scan(&agent); err != nil || agent != "" {
		t.Fatalf("%q %v", agent, err)
	}
	// And opening it again is fine.
	s.Close()
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
}

func TestAnAgentsUsualRateLeavesOutItsLastMinutes(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	for i := 0; i < 30; i++ {
		s.NoteCall(ctx, "laptop", "burst", "s", "t", false, noon)
	}
	s.NoteCall(ctx, "laptop", "burst", "s", "t", false, noon.Add(-time.Minute))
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
