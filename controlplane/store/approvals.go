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
CREATE TABLE IF NOT EXISTS approval_pages (
	id       TEXT NOT NULL REFERENCES approvals(id),
	approver TEXT NOT NULL,
	page     INTEGER NOT NULL,
	at_ms    INTEGER NOT NULL,
	PRIMARY KEY (id, approver, page)
) WITHOUT ROWID;
`

// migrateApprovals gives an approvals table made before long calls were kept
// in pages the columns for them.
func migrateApprovals(db *sql.DB) error {
	for _, col := range []struct{ name, def string }{
		{"text_sha", "TEXT NOT NULL DEFAULT ''"},
		{"pages", "INTEGER NOT NULL DEFAULT 0"},
		{"text_bytes", "INTEGER NOT NULL DEFAULT 0"},
		{"sealed", "BLOB"},
	} {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('approvals') WHERE name = ?`, col.name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		if _, err := db.Exec(`ALTER TABLE approvals ADD COLUMN ` + col.name + ` ` + col.def); err != nil {
			return fmt.Errorf("adding the %s column to the approvals: %w", col.name, err)
		}
	}
	return nil
}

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
	// A call too long for Args is read as text, in Pages pages, and approved
	// by the text's hash.
	TextSHA256 string `json:"text_sha256,omitempty"`
	Pages      int    `json:"pages,omitempty"`
	TextBytes  int    `json:"text_bytes,omitempty"`
	// Sealed is the text, encrypted. It is written by CreateApproval, read by
	// Store.Sealed, and erased when the request is over.
	Sealed []byte `json:"-"`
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

// maxSealedBytes bounds what the sealed texts of those requests can hold
// together.
var maxSealedBytes = 160 << 20

const approvalCols = `id, agent, plane, server, tool, args_sha, args, step, rule, reason, status, need, created_ms, expires_ms, text_sha, pages, text_bytes`

func scanApproval(row interface{ Scan(...any) error }, at time.Time) (*Approval, error) {
	var a Approval
	var args string
	if err := row.Scan(&a.ID, &a.Agent, &a.Plane, &a.Server, &a.Tool, &a.ArgsSHA256, &args, &a.Step, &a.Rule, &a.Reason, &a.Status, &a.Need, &a.CreatedMs, &a.ExpiresMs, &a.TextSHA256, &a.Pages, &a.TextBytes); err != nil {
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
	if _, err := tx.ExecContext(ctx, `UPDATE approvals SET status = 'expired', sealed = NULL WHERE status IN ('pending', 'approved') AND expires_ms <= ?`, at.UnixMilli()); err != nil {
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
		return nil, false, conflictf("%d approvals are waiting", live)
	}
	if len(a.Sealed) > 0 {
		var held int
		if err := tx.QueryRowContext(ctx, `SELECT ifnull(sum(length(sealed)), 0) FROM approvals`).Scan(&held); err != nil {
			return nil, false, err
		}
		if held+len(a.Sealed) > maxSealedBytes {
			return nil, false, conflictf("the long requests waiting hold %d bytes and there is no room for %d more", held, len(a.Sealed))
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO approvals (`+approvalCols+`, sealed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.Agent, a.Plane, a.Server, a.Tool, a.ArgsSHA256, string(a.Args), a.Step, a.Rule, a.Reason, a.Status, a.Need, a.CreatedMs, a.ExpiresMs,
		a.TextSHA256, a.Pages, a.TextBytes, a.Sealed); err != nil {
		return nil, false, err
	}
	a.Votes, a.Sealed = []Vote{}, nil
	return &a, true, tx.Commit()
}

// Sealed is the sealed text of a request, or nil once it has been erased.
func (s *Store) Sealed(ctx context.Context, id string) ([]byte, error) {
	var sealed []byte
	err := s.db.QueryRowContext(ctx, `SELECT sealed FROM approvals WHERE id = ?`, id).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("approval %s: %w", id, ErrNotFound)
	}
	return sealed, err
}

// ShowPage records that a page of a request's text was given to an approver.
func (s *Store) ShowPage(ctx context.Context, id, approver string, page int, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO approval_pages (id, approver, page, at_ms) VALUES (?, ?, ?, ?)`, id, approver, page, at.UnixMilli())
	return err
}

// EraseLapsed erases the sealed text of requests that are over, those that ran
// out unanswered among them.
func (s *Store) EraseLapsed(ctx context.Context, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE approvals SET sealed = NULL WHERE sealed IS NOT NULL AND (status NOT IN ('pending', 'approved') OR expires_ms <= ?)`, at.UnixMilli())
	return err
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

// conflict is an ErrConflict that says only its own reason.
type conflict string

func (c conflict) Error() string        { return string(c) }
func (c conflict) Is(target error) bool { return target == ErrConflict }

func conflictf(format string, args ...any) error { return conflict(fmt.Sprintf(format, args...)) }

// ErrOwnApproval is returned when an approver may not vote on a request.
var ErrOwnApproval = errors.New("not allowed to vote on this request")

// Vote records one person's answer. A request that is not pending, a person
// who has voted already, and an owner who may not vote (forbid) are refused.
// One no ends it; enough yeses from different people approve it. The request
// is returned as it stands after the vote. A request read in pages is approved
// with VoteSeen.
func (s *Store) Vote(ctx context.Context, id, approver, vote, note, forbid string, at time.Time) (*Approval, error) {
	return s.VoteSeen(ctx, id, approver, vote, note, forbid, "", at)
}

// VoteSeen is Vote with the hash of the text the approver read. A yes to a
// request read in pages needs that hash, and every page shown to this
// approver. A no needs neither.
func (s *Store) VoteSeen(ctx context.Context, id, approver, vote, note, forbid, textSHA string, at time.Time) (*Approval, error) {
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
		return nil, conflictf("approval %s is already %s", id, a.Status)
	}
	if forbid != "" && strings.EqualFold(approver, forbid) {
		return nil, fmt.Errorf("%s owns the agent, and this request needs %d approvers: %w", approver, a.Need, ErrOwnApproval)
	}
	if vote == "approve" {
		if err := sawAll(ctx, tx, a, approver, textSHA); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO approval_votes (id, approver, vote, note, at_ms) VALUES (?, ?, ?, ?, ?)`, id, approver, vote, note, at.UnixMilli()); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, conflictf("%s has voted on %s already", approver, id)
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
		if _, err := tx.ExecContext(ctx, `UPDATE approvals SET status = ?, sealed = CASE WHEN ? = 'approved' THEN sealed END WHERE id = ?`, a.Status, a.Status, id); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return a, s.loadVotes(ctx, a)
}

func sawAll(ctx context.Context, tx *sql.Tx, a *Approval, approver, textSHA string) error {
	if a.Pages == 0 {
		if textSHA != "" {
			return fmt.Errorf("%w: approval %s is not read in pages and takes no text hash", ErrInvalid, a.ID)
		}
		return nil
	}
	if textSHA == "" {
		return fmt.Errorf("%w: approval %s is read in pages: read all %d and give the text's hash", ErrInvalid, a.ID, a.Pages)
	}
	if textSHA != a.TextSHA256 {
		return conflictf("that is not the hash of the text of approval %s", a.ID)
	}
	var seen int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM approval_pages WHERE id = ? AND approver = ? AND page BETWEEN 1 AND ?`, a.ID, approver, a.Pages).Scan(&seen); err != nil {
		return err
	}
	if seen != a.Pages {
		return conflictf("%d of %d pages of approval %s have been shown to %s", seen, a.Pages, a.ID, approver)
	}
	return nil
}

// UseApproval spends an approval: it works once, and only before it expires.
// The answer says whether this call was the one that spent it.
func (s *Store) UseApproval(ctx context.Context, id string, at time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE approvals SET status = 'used', used_ms = ?, sealed = NULL WHERE id = ? AND status = 'approved' AND expires_ms > ?`, at.UnixMilli(), id, at.UnixMilli())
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
	if _, err := tx.ExecContext(ctx, `DELETE FROM approval_pages WHERE id IN (SELECT id FROM approvals WHERE `+where+`)`, before.UnixMilli(), before.UnixMilli()); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM approvals WHERE `+where, before.UnixMilli(), before.UnixMilli())
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, tx.Commit()
}
