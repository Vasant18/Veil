package store

import (
	"context"
	"fmt"
	"strings"
	"time"
)

const tokenSchema = `
CREATE TABLE IF NOT EXISTS login_nonces (
	kid        TEXT NOT NULL,
	nonce      TEXT NOT NULL,
	expires_ms INTEGER NOT NULL,
	PRIMARY KEY (kid, nonce)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS login_nonces_expires ON login_nonces (expires_ms);
CREATE TABLE IF NOT EXISTS revoked_tokens (
	jti        TEXT PRIMARY KEY,
	revoked_ms INTEGER NOT NULL,
	expires_ms INTEGER NOT NULL
) WITHOUT ROWID;
`

// maxLiveNonces bounds what one key can make the table hold.
var maxLiveNonces = 2000

// UseNonce remembers that a key used a nonce for a login, until expires. The
// same nonce again before then is ErrConflict: that is a replay. Expired
// nonces are dropped as they are met.
func (s *Store) UseNonce(ctx context.Context, kid, nonce string, at, expires time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM login_nonces WHERE expires_ms <= ?`, at.UnixMilli()); err != nil {
		return err
	}
	var live int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM login_nonces WHERE kid = ?`, kid).Scan(&live); err != nil {
		return err
	}
	if live >= maxLiveNonces {
		return fmt.Errorf("key %s has logged in %d times in two minutes: %w", kid, live, ErrConflict)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO login_nonces (kid, nonce, expires_ms) VALUES (?, ?, ?)`, kid, nonce, expires.UnixMilli())
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return fmt.Errorf("nonce used before: %w", ErrConflict)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// RevokeToken ends a token. A revocation is kept until the token could no
// longer be valid anyway, then dropped.
func (s *Store) RevokeToken(ctx context.Context, jti string, at, expires time.Time) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM revoked_tokens WHERE expires_ms <= ?`, at.UnixMilli()); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO revoked_tokens (jti, revoked_ms, expires_ms) VALUES (?, ?, ?)
		ON CONFLICT (jti) DO NOTHING`, jti, at.UnixMilli(), expires.UnixMilli())
	return err
}

// TokenRevoked reports whether a token was ended.
func (s *Store) TokenRevoked(ctx context.Context, jti string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM revoked_tokens WHERE jti = ?`, jti).Scan(&n)
	return n > 0, err
}
