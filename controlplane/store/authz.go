package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const authzSchema = `
CREATE TABLE IF NOT EXISTS authz_policies (
	version    INTEGER PRIMARY KEY AUTOINCREMENT,
	hash       TEXT NOT NULL,
	body       TEXT NOT NULL,
	note       TEXT NOT NULL DEFAULT '',
	created_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS authz_active (
	id      INTEGER PRIMARY KEY CHECK (id = 1),
	version INTEGER NOT NULL REFERENCES authz_policies(version),
	set_ms  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS unknown_calls (
	plane    TEXT NOT NULL,
	server   TEXT NOT NULL,
	tool     TEXT NOT NULL,
	first_ms INTEGER NOT NULL,
	last_ms  INTEGER NOT NULL,
	calls    INTEGER NOT NULL,
	PRIMARY KEY (plane, server, tool)
);
`

// maxUnknown bounds the list of calls that came with no agent token.
const maxUnknown = 5000

// AddAuthzPolicy stores a new authorization policy version. One the same as
// the newest is not stored twice: its version is returned.
func (s *Store) AddAuthzPolicy(ctx context.Context, body, hash, note string) (int64, error) {
	var v int64
	var h string
	err := s.db.QueryRowContext(ctx, `SELECT version, hash FROM authz_policies ORDER BY version DESC LIMIT 1`).Scan(&v, &h)
	if err == nil && h == hash {
		return v, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO authz_policies (hash, body, note, created_ms) VALUES (?, ?, ?, ?)`, hash, body, note, now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ActivateAuthz makes a stored version the one decisions use.
func (s *Store) ActivateAuthz(ctx context.Context, version int64) error {
	if _, err := s.AuthzPolicy(ctx, version); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO authz_active (id, version, set_ms) VALUES (1, ?, ?)
		ON CONFLICT (id) DO UPDATE SET version = excluded.version, set_ms = excluded.set_ms`, version, now())
	return err
}

// ActiveAuthz is the version decisions use, or ErrNotFound before any.
func (s *Store) ActiveAuthz(ctx context.Context) (*Policy, error) {
	var v int64
	err := s.db.QueryRowContext(ctx, `SELECT version FROM authz_active WHERE id = 1`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("no authorization policy is active: %w", ErrNotFound)
	}
	if err != nil {
		return nil, err
	}
	return s.AuthzPolicy(ctx, v)
}

func (s *Store) AuthzPolicy(ctx context.Context, version int64) (*Policy, error) {
	p := Policy{Version: version}
	err := s.db.QueryRowContext(ctx, `SELECT p.hash, p.body, p.note, p.created_ms, coalesce(a.version = p.version, 0)
		FROM authz_policies p LEFT JOIN authz_active a ON a.id = 1 WHERE p.version = ?`, version).
		Scan(&p.Hash, &p.Body, &p.Note, &p.CreatedMs, &p.Active)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("authorization policy version %d: %w", version, ErrNotFound)
	}
	return &p, err
}

// AuthzPolicies lists versions, newest first, without their bodies.
func (s *Store) AuthzPolicies(ctx context.Context, limit int) ([]Policy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT p.version, p.hash, p.note, p.created_ms, coalesce(a.version = p.version, 0)
		FROM authz_policies p LEFT JOIN authz_active a ON a.id = 1 ORDER BY p.version DESC LIMIT ?`, limit)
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

// UnknownCall is a tool call that came with no agent token.
type UnknownCall struct {
	Plane   string `json:"plane"`
	Server  string `json:"server"`
	Tool    string `json:"tool"`
	FirstMs int64  `json:"first_ms"`
	LastMs  int64  `json:"last_ms"`
	Calls   int64  `json:"calls"`
}

// NoteUnknown counts a call from a caller with no token, so an admin can see
// what runs before it is registered. The server and tool names come from the
// caller: control characters are dropped and long ones cut.
func (s *Store) NoteUnknown(ctx context.Context, plane, server, tool string, at time.Time) error {
	server, tool = tidy(server), tidy(tool)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	t := at.UnixMilli()
	if _, err := tx.ExecContext(ctx, `INSERT INTO unknown_calls (plane, server, tool, first_ms, last_ms, calls) VALUES (?, ?, ?, ?, ?, 1)
		ON CONFLICT (plane, server, tool) DO UPDATE SET last_ms = excluded.last_ms, calls = calls + 1`, plane, server, tool, t, t); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM unknown_calls WHERE rowid IN (
		SELECT rowid FROM unknown_calls ORDER BY last_ms DESC LIMIT -1 OFFSET ?)`, maxUnknown); err != nil {
		return err
	}
	return tx.Commit()
}

func tidy(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > 128 {
		cut := 128
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return s
}

// Unknown lists calls that came with no token, newest first.
func (s *Store) Unknown(ctx context.Context) ([]UnknownCall, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT plane, server, tool, first_ms, last_ms, calls FROM unknown_calls ORDER BY last_ms DESC, plane, server, tool`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UnknownCall{}
	for rows.Next() {
		var u UnknownCall
		if err := rows.Scan(&u.Plane, &u.Server, &u.Tool, &u.FirstMs, &u.LastMs, &u.Calls); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
