package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const approvalSchema = `
CREATE TABLE IF NOT EXISTS approvals (
	id         TEXT PRIMARY KEY,
	agent      TEXT NOT NULL,
	plane      TEXT NOT NULL,
	server     TEXT NOT NULL,
	tool       TEXT NOT NULL,
	args_sha   TEXT NOT NULL,
	args       TEXT NOT NULL DEFAULT '',
	step       TEXT NOT NULL,
	rule       TEXT NOT NULL DEFAULT '',
	reason     TEXT NOT NULL,
	status     TEXT NOT NULL,
	need       INTEGER NOT NULL,
	created_ms INTEGER NOT NULL,
	expires_ms INTEGER NOT NULL,
	used_ms    INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS approvals_live ON approvals (agent, plane, server, tool, args_sha) WHERE status IN ('pending', 'approved');
CREATE INDEX IF NOT EXISTS approvals_status ON approvals (status, created_ms);
CREATE TABLE IF NOT EXISTS approval_votes (
	id       TEXT NOT NULL REFERENCES approvals(id),
	approver TEXT NOT NULL,
	vote     TEXT NOT NULL,
	note     TEXT NOT NULL DEFAULT '',
	at_ms    INTEGER NOT NULL,
	PRIMARY KEY (id, approver)
) WITHOUT ROWID;
`

// Statuses of an approval. A pending or approved one past its expiry reads as
// expired.
const (
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalDenied   = "denied"
	ApprovalUsed     = "used"
	ApprovalExpired  = "expired"
)

// Approval is a request for a person to say yes to one call: this agent, on
// this data plane, to this tool, with arguments that hash to this.
type Approval struct {
	ID         string          `json:"id"`
	Agent      string          `json:"agent"`
	Plane      string          `json:"plane"`
	Server     string          `json:"server"`
	Tool       string          `json:"tool"`
	ArgsSHA256 string          `json:"args_sha256"`
	Args       json.RawMessage `json:"args,omitempty"`
	Step       string          `json:"step"`
	Rule       string          `json:"rule,omitempty"`
	Reason     string          `json:"reason"`
	Status     string          `json:"status"`
	// Need is how many different people must approve.
	Need      int    `json:"need"`
	CreatedMs int64  `json:"created_ms"`
	ExpiresMs int64  `json:"expires_ms"`
	Votes     []Vote `json:"votes"`
}

// Vote is one person's answer.
type Vote struct {
	Approver string `json:"approver"`
	Vote     string `json:"vote"`
	Note     string `json:"note,omitempty"`
	AtMs     int64  `json:"at_ms"`
}

// maxLiveApprovals bounds what a flood of asks can make the table hold.
var maxLiveApprovals = 5000

const approvalCols = `id, agent, plane, server, tool, args_sha, args, step, rule, reason, status, need, created_ms, expires_ms`

func scanApproval(row interface{ Scan(...any) error }, at time.Time) (*Approval, error) {
	var a Approval
	var args string
	if err := row.Scan(&a.ID, &a.Agent, &a.Plane, &a.Server, &a.Tool, &a.ArgsSHA256, &args, &a.Step, &a.Rule, &a.Reason, &a.Status, &a.Need, &a.CreatedMs, &a.ExpiresMs); err != nil {
		return nil, err
	}
	if args != "" {
		a.Args = json.RawMessage(args)
	}
	if (a.Status == ApprovalPending || a.Status == ApprovalApproved) && at.UnixMilli() >= a.ExpiresMs {
		a.Status = ApprovalExpired
	}
	a.Votes = []Vote{}
	return &a, nil
}

func (s *Store) loadVotes(ctx context.Context, a *Approval) error {
	rows, err := s.db.QueryContext(ctx, `SELECT approver, vote, note, at_ms FROM approval_votes WHERE id = ? ORDER BY at_ms, approver`, a.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v Vote
		if err := rows.Scan(&v.Approver, &v.Vote, &v.Note, &v.AtMs); err != nil {
			return err
		}
		a.Votes = append(a.Votes, v)
	}
	return rows.Err()
}

// CreateApproval stores a new request for a call. If a live one for the same
// call exists (a pending or approved one that has not expired), nothing is
// stored and that one is returned with created false: two asks for one call
// are one request.
func (s *Store) CreateApproval(ctx context.Context, a Approval, at time.Time) (*Approval, bool, error) {
	a.Status, a.Votes = ApprovalPending, nil
	a.Server, a.Tool = tidy(a.Server), tidy(a.Tool)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	// What has run out is no longer live, so it no longer blocks a new request.
	if _, err := tx.ExecContext(ctx, `UPDATE approvals SET status = 'expired' WHERE status IN ('pending', 'approved') AND expires_ms <= ?`, at.UnixMilli()); err != nil {
		return nil, false, err
	}
	row := tx.QueryRowContext(ctx, `SELECT `+approvalCols+` FROM approvals WHERE agent = ? AND plane = ? AND server = ? AND tool = ? AND args_sha = ? AND status IN ('pending', 'approved')`,
		a.Agent, a.Plane, a.Server, a.Tool, a.ArgsSHA256)
	if live, err := scanApproval(row, at); err == nil {
		return live, false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, false, err
	}
	var live int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM approvals WHERE status IN ('pending', 'approved')`).Scan(&live); err != nil {
		return nil, false, err
	}
	if live >= maxLiveApprovals {
		return nil, false, fmt.Errorf("%d approvals are waiting: %w", live, ErrConflict)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO approvals (`+approvalCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.Agent, a.Plane, a.Server, a.Tool, a.ArgsSHA256, string(a.Args), a.Step, a.Rule, a.Reason, a.Status, a.Need, a.CreatedMs, a.ExpiresMs); err != nil {
		return nil, false, err
	}
	a.Votes = []Vote{}
	return &a, true, tx.Commit()
}

// ApprovalForCall is the newest request for a call that has not run out:
// pending, approved, or denied. A used or expired one is not returned.
func (s *Store) ApprovalForCall(ctx context.Context, agent, plane, server, tool, argsSHA string, at time.Time) (*Approval, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+approvalCols+` FROM approvals
		WHERE agent = ? AND plane = ? AND server = ? AND tool = ? AND args_sha = ? AND status IN ('pending', 'approved', 'denied') AND expires_ms > ?
		ORDER BY created_ms DESC LIMIT 1`, agent, plane, tidy(server), tidy(tool), argsSHA, at.UnixMilli())
	a, err := scanApproval(row, at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return a, s.loadVotes(ctx, a)
}

// Approval is one request, with its votes.
func (s *Store) Approval(ctx context.Context, id string, at time.Time) (*Approval, error) {
	a, err := scanApproval(s.db.QueryRowContext(ctx, `SELECT `+approvalCols+` FROM approvals WHERE id = ?`, id), at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("approval %s: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, err
	}
	return a, s.loadVotes(ctx, a)
}

// Approvals lists requests, newest first. status is one of the statuses, or
// "all".
func (s *Store) Approvals(ctx context.Context, status string, at time.Time, limit int) ([]Approval, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+approvalCols+` FROM approvals ORDER BY created_ms DESC, id LIMIT ?`, 5*limit)
	if err != nil {
		return nil, err
	}
	var all []*Approval
	for rows.Next() {
		a, err := scanApproval(rows, at)
		if err != nil {
			rows.Close()
			return nil, err
		}
		all = append(all, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := []Approval{}
	for _, a := range all {
		if status != "all" && a.Status != status {
			continue
		}
		if err := s.loadVotes(ctx, a); err != nil {
			return nil, err
		}
		out = append(out, *a)
		if len(out) == limit {
			break
		}
	}
	return out, nil
}

// ErrOwnApproval is returned when an approver may not vote on a request.
var ErrOwnApproval = errors.New("not allowed to vote on this request")

// Vote records one person's answer. A request that is not pending, a person
// who has voted already, and an owner who may not vote (forbid) are refused.
// One no ends it; enough yeses from different people approve it. The request
// is returned as it stands after the vote.
func (s *Store) Vote(ctx context.Context, id, approver, vote, note, forbid string, at time.Time) (*Approval, error) {
	if vote != "approve" && vote != "deny" {
		return nil, fmt.Errorf("%w: a vote is approve or deny", ErrInvalid)
	}
	if len(note) > 500 {
		note = note[:500]
	}
	note = tidy(note)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	a, err := scanApproval(tx.QueryRowContext(ctx, `SELECT `+approvalCols+` FROM approvals WHERE id = ?`, id), at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("approval %s: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, err
	}
	if a.Status != ApprovalPending {
		return nil, fmt.Errorf("approval %s is already %s: %w", id, a.Status, ErrConflict)
	}
	if forbid != "" && strings.EqualFold(approver, forbid) {
		return nil, fmt.Errorf("%s owns the agent, and this request needs %d approvers: %w", approver, a.Need, ErrOwnApproval)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO approval_votes (id, approver, vote, note, at_ms) VALUES (?, ?, ?, ?, ?)`, id, approver, vote, note, at.UnixMilli()); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, fmt.Errorf("%s has voted on %s already: %w", approver, id, ErrConflict)
		}
		return nil, err
	}
	var yes int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM approval_votes WHERE id = ? AND vote = 'approve'`, id).Scan(&yes); err != nil {
		return nil, err
	}
	switch {
	case vote == "deny":
		a.Status = ApprovalDenied
	case yes >= a.Need:
		a.Status = ApprovalApproved
	}
	if a.Status != ApprovalPending {
		if _, err := tx.ExecContext(ctx, `UPDATE approvals SET status = ? WHERE id = ?`, a.Status, id); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return a, s.loadVotes(ctx, a)
}

// UseApproval spends an approval: it works once, and only before it expires.
// The answer says whether this call was the one that spent it.
func (s *Store) UseApproval(ctx context.Context, id string, at time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE approvals SET status = 'used', used_ms = ? WHERE id = ? AND status = 'approved' AND expires_ms > ?`, at.UnixMilli(), id, at.UnixMilli())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// PruneApprovals drops requests created before a time that are no longer live.
func (s *Store) PruneApprovals(ctx context.Context, before time.Time) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	where := `created_ms < ? AND (status NOT IN ('pending', 'approved') OR expires_ms <= ?)`
	if _, err := tx.ExecContext(ctx, `DELETE FROM approval_votes WHERE id IN (SELECT id FROM approvals WHERE `+where+`)`, before.UnixMilli(), before.UnixMilli()); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM approvals WHERE `+where, before.UnixMilli(), before.UnixMilli())
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, tx.Commit()
}
