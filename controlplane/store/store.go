// Package store keeps the control plane's state in one SQLite file:
// policies by version, which one is active, what each data plane last
// reported, and the audit lines data planes send.
package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS policies (
	version    INTEGER PRIMARY KEY AUTOINCREMENT,
	hash       TEXT NOT NULL,
	body       TEXT NOT NULL,
	note       TEXT NOT NULL DEFAULT '',
	created_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS active (
	id      INTEGER PRIMARY KEY CHECK (id = 1),
	version INTEGER NOT NULL REFERENCES policies(version),
	set_ms  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS planes (
	name    TEXT PRIMARY KEY,
	version INTEGER NOT NULL DEFAULT 0,
	ok      INTEGER NOT NULL DEFAULT 0,
	error   TEXT NOT NULL DEFAULT '',
	seen_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
	id     INTEGER PRIMARY KEY AUTOINCREMENT,
	plane  TEXT NOT NULL,
	ts_ms  INTEGER NOT NULL,
	kind   TEXT NOT NULL,
	action TEXT NOT NULL,
	line   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_ts ON audit (ts_ms);
CREATE INDEX IF NOT EXISTS audit_plane_ts ON audit (plane, ts_ms);
`

var ErrNotFound = errors.New("not found")

type Store struct {
	db    *sql.DB
	clock func() time.Time
}

// SetClock makes audit lines and the vouching of agents use a clock other
// than the wall clock, for the control plane's tests.
func (s *Store) SetClock(f func() time.Time) { s.clock = f }

func (s *Store) timeNow() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// Open opens or creates the database at path.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	// One connection: SQLite takes one writer at a time anyway, and this
	// keeps every write in order without lock errors.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema + anchorSchema + agentSchema + tokenSchema + authzSchema + decisionSchema + riskSchema + claimSchema + approvalSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := migrateAudit(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := migrateApprovals(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func now() int64 { return time.Now().UnixMilli() }

// Policy is one stored version.
type Policy struct {
	Version   int64  `json:"version"`
	Hash      string `json:"hash"`
	Body      string `json:"body,omitempty"`
	Note      string `json:"note"`
	CreatedMs int64  `json:"created_ms"`
	Active    bool   `json:"active"`
}

// AddPolicy stores a new version. A policy the same as the newest one is
// not stored twice: its version is returned.
func (s *Store) AddPolicy(ctx context.Context, body, hash, note string) (int64, error) {
	var v int64
	var h string
	err := s.db.QueryRowContext(ctx, `SELECT version, hash FROM policies ORDER BY version DESC LIMIT 1`).Scan(&v, &h)
	if err == nil && h == hash {
		return v, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO policies (hash, body, note, created_ms) VALUES (?, ?, ?, ?)`, hash, body, note, now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// Activate makes a stored version the one data planes get.
func (s *Store) Activate(ctx context.Context, version int64) error {
	if _, err := s.Policy(ctx, version); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO active (id, version, set_ms) VALUES (1, ?, ?)
		ON CONFLICT (id) DO UPDATE SET version = excluded.version, set_ms = excluded.set_ms`, version, now())
	return err
}

// Active is the version data planes get, or ErrNotFound before any.
func (s *Store) Active(ctx context.Context) (*Policy, error) {
	var v int64
	err := s.db.QueryRowContext(ctx, `SELECT version FROM active WHERE id = 1`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return s.Policy(ctx, v)
}

func (s *Store) Policy(ctx context.Context, version int64) (*Policy, error) {
	p := Policy{Version: version}
	err := s.db.QueryRowContext(ctx, `SELECT p.hash, p.body, p.note, p.created_ms, coalesce(a.version = p.version, 0)
		FROM policies p LEFT JOIN active a ON a.id = 1 WHERE p.version = ?`, version).
		Scan(&p.Hash, &p.Body, &p.Note, &p.CreatedMs, &p.Active)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("policy version %d: %w", version, ErrNotFound)
	}
	return &p, err
}

// Policies lists versions, newest first, without their bodies.
func (s *Store) Policies(ctx context.Context, limit int) ([]Policy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT p.version, p.hash, p.note, p.created_ms, coalesce(a.version = p.version, 0)
		FROM policies p LEFT JOIN active a ON a.id = 1 ORDER BY p.version DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Policy
	for rows.Next() {
		var p Policy
		if err := rows.Scan(&p.Version, &p.Hash, &p.Note, &p.CreatedMs, &p.Active); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Plane is what a data plane last said about itself.
type Plane struct {
	Name    string `json:"name"`
	Version int64  `json:"version"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	SeenMs  int64  `json:"seen_ms"`
}

// Seen notes that a data plane asked for a policy.
func (s *Store) Seen(ctx context.Context, name string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO planes (name, seen_ms) VALUES (?, ?)
		ON CONFLICT (name) DO UPDATE SET seen_ms = excluded.seen_ms`, name, now())
	return err
}

// Report records which version a data plane runs, and whether it took it.
// The error is a plane's own text, shown to admins later: control characters
// are taken out so it cannot drive their terminal.
func (s *Store) Report(ctx context.Context, p Plane) error {
	p.Error = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, p.Error)
	_, err := s.db.ExecContext(ctx, `INSERT INTO planes (name, version, ok, error, seen_ms) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (name) DO UPDATE SET version = excluded.version, ok = excluded.ok, error = excluded.error, seen_ms = excluded.seen_ms`,
		p.Name, p.Version, p.OK, p.Error, now())
	return err
}

func (s *Store) Planes(ctx context.Context) ([]Plane, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, version, ok, error, seen_ms FROM planes ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Plane
	for rows.Next() {
		var p Plane
		if err := rows.Scan(&p.Name, &p.Version, &p.OK, &p.Error, &p.SeenMs); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// AddAudit stores audit lines from one data plane. A line that is not a JSON
// object is skipped and counted, not stored.
//
// A line may name an agent. It is counted for that agent (in risk) only when
// the control plane has itself authorized that agent for this plane within the
// last day; otherwise it is stored like any other line, counted for no one, and
// the name is kept in a list for an admin to see.
func (s *Store) AddAudit(ctx context.Context, plane string, lines [][]byte) (stored, skipped int, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO audit (plane, ts_ms, kind, action, line, agent) VALUES (?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return 0, 0, err
	}
	defer stmt.Close()
	at := s.timeNow()
	known := map[string]bool{}
	claimed := map[string]int{}
	for _, line := range lines {
		var rec struct {
			Kind   string `json:"kind"`
			Action string `json:"action"`
			Agent  string `json:"agent"`
		}
		if json.Unmarshal(line, &rec) != nil || rec.Action == "" {
			skipped++
			continue
		}
		if rec.Kind == "" {
			rec.Kind = "http"
		}
		// Re-encoded compact: what is stored is what was parsed, with no
		// stray bytes between its tokens.
		var compact bytes.Buffer
		if !utf8.Valid(line) || json.Compact(&compact, line) != nil {
			skipped++
			continue
		}
		who := ""
		if rec.Agent != "" {
			ok, seen := known[rec.Agent]
			if !seen {
				if ok, err = vouched(ctx, tx, plane, rec.Agent, at); err != nil {
					return 0, 0, err
				}
				known[rec.Agent] = ok
			}
			if ok {
				who = rec.Agent
			} else {
				claimed[rec.Agent]++
			}
		}
		// Kept and searched by when it arrived, not by when the plane says
		// it happened: a plane's clock must not decide how long a line lives.
		if _, err := stmt.ExecContext(ctx, plane, at.UnixMilli(), rec.Kind, rec.Action, escapeControls(compact.String()), who); err != nil {
			return 0, 0, err
		}
		stored++
	}
	for agent, n := range claimed {
		if err := noteClaim(ctx, tx, plane, agent, n, at); err != nil {
			return 0, 0, err
		}
	}
	if len(claimed) > 0 {
		if err := pruneClaims(ctx, tx); err != nil {
			return 0, 0, err
		}
	}
	return stored, skipped, tx.Commit()
}

// escapeControls writes control characters left raw in a JSON text as \u
// escapes: JSON lets C1 controls through unescaped, and some terminals act
// on them when an admin reads the audit. The JSON means the same.
func escapeControls(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) {
			fmt.Fprintf(&b, "\\u%04x", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Query selects audit lines. Empty fields match everything.
type Query struct {
	Plane   string
	Kind    string
	Action  string
	SinceMs int64
	Limit   int
}

// Audit returns matching lines, oldest first.
func (s *Store) Audit(ctx context.Context, q Query) ([]json.RawMessage, error) {
	if q.Limit <= 0 || q.Limit > 100000 {
		q.Limit = 1000
	}
	rows, err := s.db.QueryContext(ctx, `SELECT line FROM (
		SELECT id, line FROM audit
		WHERE (?1 = '' OR plane = ?1) AND (?2 = '' OR kind = ?2) AND (?3 = '' OR action = ?3) AND ts_ms >= ?4
		ORDER BY ts_ms DESC, id DESC LIMIT ?5) ORDER BY id`,
		q.Plane, q.Kind, q.Action, q.SinceMs, q.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []json.RawMessage
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return nil, err
		}
		out = append(out, json.RawMessage(line))
	}
	return out, rows.Err()
}

// Prune drops audit lines older than keep.
func (s *Store) Prune(ctx context.Context, keep time.Duration) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM audit WHERE ts_ms < ?`, now()-keep.Milliseconds())
	if err != nil {
		return 0, err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM plane_agents WHERE last_ms < ?`, now()-(2*vouchFor).Milliseconds()); err != nil {
		return 0, err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM claimed_agents WHERE last_ms < ?`, now()-keep.Milliseconds()); err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
