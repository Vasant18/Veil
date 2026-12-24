package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestANonceWorksOncePerKeyUntilItExpires(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "cp.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	if err := s.UseNonce(ctx, "key1", "nonce-0123456789ab", at, at.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.UseNonce(ctx, "key1", "nonce-0123456789ab", at, at.Add(2*time.Minute)); !errors.Is(err, ErrConflict) {
		t.Errorf("a repeat: %v", err)
	}
	if err := s.UseNonce(ctx, "key2", "nonce-0123456789ab", at, at.Add(2*time.Minute)); err != nil {
		t.Errorf("the same nonce from another key: %v", err)
	}
	// It outlives a restart.
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.UseNonce(ctx, "key1", "nonce-0123456789ab", at.Add(time.Minute), at.Add(3*time.Minute)); !errors.Is(err, ErrConflict) {
		t.Errorf("a repeat after a restart: %v", err)
	}
	// Once it has expired it is forgotten, so the table does not grow without end.
	if err := s.UseNonce(ctx, "key1", "nonce-0123456789ab", at.Add(2*time.Minute), at.Add(4*time.Minute)); err != nil {
		t.Errorf("after the expiry: %v", err)
	}
	var n int
	s.db.QueryRow(`SELECT count(*) FROM login_nonces`).Scan(&n)
	if n != 1 {
		t.Errorf("%d nonces kept, want only the live one", n)
	}
}

func TestARevocationLastsAsLongAsTheTokenCould(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "cp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	if ok, _ := s.TokenRevoked(ctx, "jti-0123456789"); ok {
		t.Fatal("revoked before it was")
	}
	if err := s.RevokeToken(ctx, "jti-0123456789", at, at.Add(16*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeToken(ctx, "jti-0123456789", at, at.Add(16*time.Minute)); err != nil {
		t.Errorf("revoking twice: %v", err)
	}
	if ok, _ := s.TokenRevoked(ctx, "jti-0123456789"); !ok {
		t.Error("not revoked")
	}
	if ok, _ := s.TokenRevoked(ctx, "jti-other"); ok {
		t.Error("another token revoked")
	}
	if err := s.RevokeToken(ctx, "jti-later-000000", at.Add(time.Hour), at.Add(time.Hour+16*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.TokenRevoked(ctx, "jti-0123456789"); ok {
		t.Error("a revocation outlived its token")
	}
}

func TestOneKeyCannotFillTheNonceTable(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "cp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	defer func(n int) { maxLiveNonces = n }(maxLiveNonces)
	maxLiveNonces = 25
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < maxLiveNonces; i++ {
		if err := s.UseNonce(ctx, "key1", fmt.Sprintf("nonce-%016d", i), at, at.Add(2*time.Minute)); err != nil {
			t.Fatalf("login %d: %v", i, err)
		}
	}
	if err := s.UseNonce(ctx, "key1", "nonce-one-too-many", at, at.Add(2*time.Minute)); !errors.Is(err, ErrConflict) {
		t.Errorf("past the cap: %v", err)
	}
	if err := s.UseNonce(ctx, "key2", "nonce-0000000000000000", at, at.Add(2*time.Minute)); err != nil {
		t.Errorf("another key is held up by the first: %v", err)
	}
	if err := s.UseNonce(ctx, "key1", "nonce-after-expiry-ok", at.Add(2*time.Minute), at.Add(4*time.Minute)); err != nil {
		t.Errorf("after the nonces expire: %v", err)
	}
}
