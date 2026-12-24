package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const claimSchema = `
CREATE TABLE IF NOT EXISTS plane_agents (
	plane   TEXT NOT NULL,
	agent   TEXT NOT NULL,
	last_ms INTEGER NOT NULL,
	PRIMARY KEY (plane, agent)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS claimed_agents (
	plane    TEXT NOT NULL,
	agent    TEXT NOT NULL,
	first_ms INTEGER NOT NULL,
	last_ms  INTEGER NOT NULL,
	lines    INTEGER NOT NULL,
	PRIMARY KEY (plane, agent)
) WITHOUT ROWID;
`

const (
	// A data plane's audit lines may name an agent that this plane has
	// authorized within this long.
	vouchFor = 24 * time.Hour
	// The most distinct unverified names kept for admins.
	maxClaimed = 1000
)

// migrateAudit gives an audit table made before agents were attributed the
// column for it. The column holds the agent a line is counted for: set only
// when the control plane has itself authorized that agent for the plane that
// sent the line, so a plane cannot move another agent's risk.
func migrateAudit(db *sql.DB) error {
	rows, err := db.Query(`SELECT name FROM pragma_table_info('audit')`)
	if err != nil {
		return err
	}
	has := false
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		has = has || name == "agent"
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if !has {
		if _, err := db.Exec(`ALTER TABLE audit ADD COLUMN agent TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("adding the agent column to the audit: %w", err)
		}
	}
	_, err = db.Exec(`CREATE INDEX IF NOT EXISTS audit_agent_ts ON audit (agent, ts_ms) WHERE agent != ''`)
	return err
}

// vouched reports whether a plane has had a decision for an agent lately.
func vouched(ctx context.Context, tx *sql.Tx, plane, agent string, at time.Time) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM plane_agents WHERE plane = ? AND agent = ? AND last_ms >= ?`,
		plane, agent, at.Add(-vouchFor).UnixMilli()).Scan(&n)
	return n > 0, err
}

// noteClaim counts audit lines that named an agent the plane has not served.
func noteClaim(ctx context.Context, tx *sql.Tx, plane, agent string, lines int, at time.Time) error {
	agent = tidy(agent)
	t := at.UnixMilli()
	_, err := tx.ExecContext(ctx, `INSERT INTO claimed_agents (plane, agent, first_ms, last_ms, lines) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (plane, agent) DO UPDATE SET last_ms = excluded.last_ms, lines = lines + excluded.lines`, plane, agent, t, t, lines)
	return err
}

// pruneClaims keeps the newest names, so a plane cannot fill the list.
func pruneClaims(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM claimed_agents WHERE (plane, agent) NOT IN (
		SELECT plane, agent FROM claimed_agents ORDER BY last_ms DESC, plane, agent LIMIT ?)`, maxClaimed)
	return err
}

// ClaimedAgent is an agent name that a data plane's audit lines used, though
// the control plane never authorized that agent for the plane.
type ClaimedAgent struct {
	Plane   string `json:"plane"`
	Agent   string `json:"agent"`
	FirstMs int64  `json:"first_ms"`
	LastMs  int64  `json:"last_ms"`
	Lines   int64  `json:"lines"`
}

// ClaimedAgents lists them, newest first, for an admin to look at: a plane
// that sends them is misconfigured, or is trying to move another agent's risk.
func (s *Store) ClaimedAgents(ctx context.Context) ([]ClaimedAgent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT plane, agent, first_ms, last_ms, lines FROM claimed_agents ORDER BY last_ms DESC, plane, agent`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ClaimedAgent{}
	for rows.Next() {
		var c ClaimedAgent
		if err := rows.Scan(&c.Plane, &c.Agent, &c.FirstMs, &c.LastMs, &c.Lines); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
