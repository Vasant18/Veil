package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Vasant18/veil/controlplane/decisions"
)

const decisionSchema = `
CREATE TABLE IF NOT EXISTS decisions (
	seq     INTEGER PRIMARY KEY,
	prev    TEXT NOT NULL,
	time_ms INTEGER NOT NULL,
	kind    TEXT NOT NULL,
	body    TEXT NOT NULL,
	hash    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS decisions_time ON decisions (time_ms);
CREATE TABLE IF NOT EXISTS decision_checkpoints (
	seq     INTEGER PRIMARY KEY,
	head    TEXT NOT NULL,
	time_ms INTEGER NOT NULL,
	kid     TEXT NOT NULL,
	sig     TEXT NOT NULL
);
`

// AppendDecision adds a record to the chain, after the newest one. The record
// is returned so a caller can sign a checkpoint when one is due.
func (s *Store) AppendDecision(ctx context.Context, kind, body string, at time.Time) (decisions.Record, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return decisions.Record{}, err
	}
	defer tx.Rollback()
	var prev *decisions.Record
	var p decisions.Record
	err = tx.QueryRowContext(ctx, `SELECT seq, prev, time_ms, kind, body, hash FROM decisions ORDER BY seq DESC LIMIT 1`).
		Scan(&p.Seq, &p.Prev, &p.TimeMs, &p.Kind, &p.Body, &p.Hash)
	switch {
	case err == nil:
		prev = &p
	case !errors.Is(err, sql.ErrNoRows):
		return decisions.Record{}, err
	}
	r := decisions.Next(prev, at.UnixMilli(), kind, body)
	if _, err := tx.ExecContext(ctx, `INSERT INTO decisions (seq, prev, time_ms, kind, body, hash) VALUES (?, ?, ?, ?, ?, ?)`,
		r.Seq, r.Prev, r.TimeMs, r.Kind, r.Body, r.Hash); err != nil {
		return decisions.Record{}, err
	}
	return r, tx.Commit()
}

// Decisions lists records from seq on, oldest first.
func (s *Store) Decisions(ctx context.Context, from int64, limit int) ([]decisions.Record, error) {
	if limit <= 0 || limit > 10000 {
		limit = 1000
	}
	rows, err := s.db.QueryContext(ctx, `SELECT seq, prev, time_ms, kind, body, hash FROM decisions WHERE seq >= ? ORDER BY seq LIMIT ?`, from, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []decisions.Record{}
	for rows.Next() {
		var r decisions.Record
		if err := rows.Scan(&r.Seq, &r.Prev, &r.TimeMs, &r.Kind, &r.Body, &r.Hash); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DecisionsSince lists records of one kind from a time on, oldest first, for
// replaying them.
func (s *Store) DecisionsSince(ctx context.Context, kind string, sinceMs int64, limit int) ([]decisions.Record, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT seq, prev, time_ms, kind, body, hash FROM (
		SELECT * FROM decisions WHERE kind = ? AND time_ms >= ? ORDER BY seq DESC LIMIT ?) ORDER BY seq`, kind, sinceMs, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []decisions.Record{}
	for rows.Next() {
		var r decisions.Record
		if err := rows.Scan(&r.Seq, &r.Prev, &r.TimeMs, &r.Kind, &r.Body, &r.Hash); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LastDecision is the newest record, or ErrNotFound on an empty chain.
func (s *Store) LastDecision(ctx context.Context) (decisions.Record, error) {
	var r decisions.Record
	err := s.db.QueryRowContext(ctx, `SELECT seq, prev, time_ms, kind, body, hash FROM decisions ORDER BY seq DESC LIMIT 1`).
		Scan(&r.Seq, &r.Prev, &r.TimeMs, &r.Kind, &r.Body, &r.Hash)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

// AddCheckpoint keeps a signed checkpoint. A second one for the same record
// is ignored.
func (s *Store) AddCheckpoint(ctx context.Context, c decisions.Checkpoint) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO decision_checkpoints (seq, head, time_ms, kid, sig) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (seq) DO NOTHING`, c.Seq, c.Head, c.TimeMs, c.KID, c.Signature)
	return err
}

// Checkpoints lists checkpoints from seq on, oldest first.
func (s *Store) Checkpoints(ctx context.Context, from int64) ([]decisions.Checkpoint, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT seq, head, time_ms, kid, sig FROM decision_checkpoints WHERE seq >= ? ORDER BY seq`, from)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []decisions.Checkpoint{}
	for rows.Next() {
		var c decisions.Checkpoint
		if err := rows.Scan(&c.Seq, &c.Head, &c.TimeMs, &c.KID, &c.Signature); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// LastCheckpointSeq is the record the newest checkpoint covers, or 0.
func (s *Store) LastCheckpointSeq(ctx context.Context) (int64, error) {
	var seq sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT max(seq) FROM decision_checkpoints`).Scan(&seq)
	return seq.Int64, err
}
