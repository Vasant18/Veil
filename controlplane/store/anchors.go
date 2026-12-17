package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
)

// Anchors keep a copy of other stores' hash chains: Rewind sends the hash
// of each record it appends. A timeline's chain shows an edit, but not a
// rewrite of the whole history from the edit on; the copy here does. Each
// plane keeps its own: a store's first hash is no secret, and a plane that
// could claim a store by anchoring it first could lock its own plane out.
const anchorSchema = `
CREATE TABLE IF NOT EXISTS anchors (
	plane  TEXT NOT NULL,
	record TEXT NOT NULL,
	seq    INTEGER NOT NULL,
	head   TEXT NOT NULL,
	name   TEXT NOT NULL,
	ts_ms  INTEGER NOT NULL,
	PRIMARY KEY (plane, record, seq)
);
CREATE INDEX IF NOT EXISTS anchors_name ON anchors (plane, name);
`

var (
	// ErrConflict means a record was anchored before with another hash:
	// the history it belongs to was rewritten.
	ErrConflict = errors.New("anchored before with another hash")
	// ErrInvalid means an anchor is not one.
	ErrInvalid = errors.New("not an anchor")
)

var (
	hexHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hexName = regexp.MustCompile(`^[0-9a-f]{1,64}$`)
)

// Anchor is one record's hash, as its store sent it.
type Anchor struct {
	Record string `json:"record"` // the store: the hash of its first record
	Seq    int64  `json:"seq"`
	Head   string `json:"head"` // the hash of record seq
	// Name is what the store records, say a hash of the workspace's path:
	// a store swapped for another, first record and all, still shows up
	// as a second history under the same name.
	Name  string `json:"name"`
	Plane string `json:"plane,omitempty"`
	TsMs  int64  `json:"ts_ms,omitempty"`
}

func (a Anchor) check() error {
	switch {
	case !hexHash.MatchString(a.Record) || !hexHash.MatchString(a.Head):
		return fmt.Errorf("%w: record and head must be 64 lowercase hex characters", ErrInvalid)
	case a.Seq < 1:
		return fmt.Errorf("%w: seq starts at 1", ErrInvalid)
	case a.Seq == 1 && a.Head != a.Record:
		return fmt.Errorf("%w: record 1's hash is the record's own name", ErrInvalid)
	case !hexName.MatchString(a.Name):
		return fmt.Errorf("%w: name must be 1 to 64 lowercase hex characters", ErrInvalid)
	}
	return nil
}

// AddAnchor keeps a record's hash for a plane. Sending the same one again
// is fine; a different hash for a record the plane already anchored is
// ErrConflict. It reports whether this was new.
func (s *Store) AddAnchor(ctx context.Context, plane string, a Anchor) (bool, error) {
	if err := a.check(); err != nil {
		return false, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var name string
	switch err := tx.QueryRowContext(ctx, `SELECT name FROM anchors WHERE plane = ? AND record = ? LIMIT 1`, plane, a.Record).Scan(&name); {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return false, err
	case name != a.Name:
		return false, fmt.Errorf("record %s is anchored under name %s, not %s: %w", a.Record[:12], name, a.Name, ErrConflict)
	}
	var head string
	switch err := tx.QueryRowContext(ctx, `SELECT head FROM anchors WHERE plane = ? AND record = ? AND seq = ?`, plane, a.Record, a.Seq).Scan(&head); {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return false, err
	case head == a.Head:
		return false, nil
	default:
		return false, fmt.Errorf("record %d of %s was %w: %s, not %s", a.Seq, a.Record[:12], ErrConflict, head[:12], a.Head[:12])
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO anchors (plane, record, seq, head, name, ts_ms) VALUES (?, ?, ?, ?, ?, ?)`,
		plane, a.Record, a.Seq, a.Head, a.Name, now()); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// Anchors lists the anchors a plane keeps of a record, oldest first; with
// no plane, every plane's.
func (s *Store) Anchors(ctx context.Context, plane, record string) ([]Anchor, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT seq, head, name, plane, ts_ms FROM anchors
		WHERE record = ? AND (? = '' OR plane = ?) ORDER BY plane, seq`, record, plane, plane)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Anchor
	for rows.Next() {
		a := Anchor{Record: record}
		if err := rows.Scan(&a.Seq, &a.Head, &a.Name, &a.Plane, &a.TsMs); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Histories are the records a plane anchors under a name, each by its
// newest anchor.
func (s *Store) Histories(ctx context.Context, plane, name string) ([]Anchor, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.record, a.seq, a.head, a.ts_ms FROM anchors a
		JOIN (SELECT record, max(seq) AS seq FROM anchors WHERE plane = ? AND name = ? GROUP BY record) m
		ON a.plane = ? AND a.record = m.record AND a.seq = m.seq ORDER BY a.ts_ms`, plane, name, plane)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Anchor
	for rows.Next() {
		a := Anchor{Name: name, Plane: plane}
		if err := rows.Scan(&a.Record, &a.Seq, &a.Head, &a.TsMs); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
