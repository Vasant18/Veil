package store

import (
	"context"
	"time"
)

const riskSchema = `
CREATE TABLE IF NOT EXISTS agent_minutes (
	agent  TEXT NOT NULL,
	minute INTEGER NOT NULL,
	calls  INTEGER NOT NULL,
	denied INTEGER NOT NULL,
	PRIMARY KEY (agent, minute)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS agent_minutes_minute ON agent_minutes (minute);
CREATE TABLE IF NOT EXISTS tool_use (
	agent    TEXT NOT NULL,
	server   TEXT NOT NULL,
	tool     TEXT NOT NULL,
	first_ms INTEGER NOT NULL,
	PRIMARY KEY (agent, server, tool)
) WITHOUT ROWID;
`

// How long call counts are kept: the baseline reads a day.
const minuteKeep = 25 * time.Hour

// maxToolsPerAgent bounds what one agent can make the tool table hold.
var maxToolsPerAgent = 5000

// Activity is what an agent has done lately.
type Activity struct {
	// DeniedLastHour is calls refused in the last 60 minutes.
	DeniedLastHour int
	// CallsLastMinute is a sliding count over the last 60 seconds, from
	// minute buckets: the current bucket and the rest of the one before.
	CallsLastMinute float64
	// PerMinute is the agent's usual rate: the last day's calls, except the
	// last two minutes, over the minutes in it.
	PerMinute float64
}

// AgentActivity reads an agent's recent call counts.
func (s *Store) AgentActivity(ctx context.Context, agent string, at time.Time) (Activity, error) {
	minute := at.Unix() / 60
	var a Activity
	var denied, cur, prev, past int64
	err := s.db.QueryRowContext(ctx, `SELECT
		coalesce(sum(CASE WHEN minute > ?2 - 60 THEN denied END), 0),
		coalesce(sum(CASE WHEN minute = ?2 THEN calls END), 0),
		coalesce(sum(CASE WHEN minute = ?2 - 1 THEN calls END), 0),
		coalesce(sum(CASE WHEN minute < ?2 - 1 AND minute >= ?2 - 1440 THEN calls END), 0)
		FROM agent_minutes WHERE agent = ?1 AND minute >= ?2 - 1440`, agent, minute).Scan(&denied, &cur, &prev, &past)
	if err != nil {
		return a, err
	}
	elapsed := float64(at.Unix()%60) / 60
	a.DeniedLastHour = int(denied)
	a.CallsLastMinute = float64(cur) + float64(prev)*(1-elapsed)
	a.PerMinute = float64(past) / 1438
	return a, nil
}

// ToolSeen reports whether an agent has called a tool before.
func (s *Store) ToolSeen(ctx context.Context, agent, server, tool string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM tool_use WHERE agent = ? AND server = ? AND tool = ?`, agent, tidy(server), tidy(tool)).Scan(&n)
	return n > 0, err
}

// NoteCall counts one call by an agent: in its minute, and in the tools it
// has used. denied says it was refused. plane is the data plane that asked:
// from now on its audit lines may name this agent.
func (s *Store) NoteCall(ctx context.Context, plane, agent, server, tool string, denied bool, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	d := 0
	if denied {
		d = 1
	}
	minute := at.Unix() / 60
	if _, err := tx.ExecContext(ctx, `INSERT INTO plane_agents (plane, agent, last_ms) VALUES (?, ?, ?)
		ON CONFLICT (plane, agent) DO UPDATE SET last_ms = excluded.last_ms`, plane, agent, at.UnixMilli()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO agent_minutes (agent, minute, calls, denied) VALUES (?, ?, 1, ?)
		ON CONFLICT (agent, minute) DO UPDATE SET calls = calls + 1, denied = denied + ?`, agent, minute, d, d); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM agent_minutes WHERE minute < ?`, minute-int64(minuteKeep/time.Minute)); err != nil {
		return err
	}
	var tools int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM tool_use WHERE agent = ?`, agent).Scan(&tools); err != nil {
		return err
	}
	if tools < maxToolsPerAgent {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO tool_use (agent, server, tool, first_ms) VALUES (?, ?, ?, ?)`,
			agent, tidy(server), tidy(tool), at.UnixMilli()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RecentFindings counts the secret and injection findings in the audit lines
// counted for an agent, since a time. The prompt-injection classifier counts as
// injection. A finding's count is believed only if it is a whole number from 0
// to 1000 (a finding with none counts once); anything else counts for nothing,
// so a crafted line can neither lower the total nor inflate it.
func (s *Store) RecentFindings(ctx context.Context, agent string, sinceMs int64) (int, error) {
	var n int
	row := s.db.QueryRowContext(ctx, `SELECT coalesce(sum(CASE
			WHEN j.type != 'object' THEN 0
			WHEN coalesce(json_extract(j.value, '$.category'), '') NOT IN ('secret', 'injection', 'classifier') THEN 0
			WHEN json_type(j.value, '$.count') = 'integer' AND json_extract(j.value, '$.count') BETWEEN 0 AND 1000 THEN json_extract(j.value, '$.count')
			WHEN json_type(j.value, '$.count') IS NULL THEN 1
			ELSE 0 END), 0)
		FROM audit, json_each(audit.line, '$.findings') AS j
		WHERE audit.agent = ?1 AND audit.ts_ms >= ?2`, agent, sinceMs)
	return n, row.Scan(&n)
}
