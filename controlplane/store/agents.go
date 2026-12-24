package store

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Vasant18/veil/controlplane/agents"
)

const agentSchema = `
CREATE TABLE IF NOT EXISTS agents (
	name       TEXT PRIMARY KEY,
	owner      TEXT NOT NULL,
	roles      TEXT NOT NULL,
	attrs      TEXT NOT NULL,
	status     TEXT NOT NULL,
	created_ms INTEGER NOT NULL,
	changed_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_keys (
	kid      TEXT PRIMARY KEY,
	agent    TEXT NOT NULL REFERENCES agents(name),
	pub      BLOB NOT NULL,
	added_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS agent_keys_agent ON agent_keys (agent);
`

const maxKeys = 8

// AddAgent registers an agent with its first keys, all or nothing. A name
// already taken is ErrConflict.
func (s *Store) AddAgent(ctx context.Context, a agents.Agent, keys ...ed25519.PublicKey) error {
	if a.Status == "" {
		a.Status = agents.Active
	}
	if err := a.Check(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	roles, attrs := encodeAgent(a)
	t := now()
	_, err = tx.ExecContext(ctx, `INSERT INTO agents (name, owner, roles, attrs, status, created_ms, changed_ms) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		a.Name, a.Owner, roles, attrs, a.Status, t, t)
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return fmt.Errorf("agent %s: %w", a.Name, ErrConflict)
	}
	if err != nil {
		return err
	}
	for _, pub := range keys {
		if _, err := addKey(ctx, tx, a.Name, pub); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func encodeAgent(a agents.Agent) (string, string) {
	if a.Roles == nil {
		a.Roles = []string{}
	}
	if a.Attrs == nil {
		a.Attrs = map[string]string{}
	}
	r, _ := json.Marshal(a.Roles)
	m, _ := json.Marshal(a.Attrs)
	return string(r), string(m)
}

// UpdateAgent replaces an agent's owner, roles, attributes and status.
func (s *Store) UpdateAgent(ctx context.Context, a agents.Agent) error {
	if err := a.Check(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if a.Status == "" {
		a.Status = agents.Active
	}
	roles, attrs := encodeAgent(a)
	res, err := s.db.ExecContext(ctx, `UPDATE agents SET owner = ?, roles = ?, attrs = ?, status = ?, changed_ms = ? WHERE name = ?`,
		a.Owner, roles, attrs, a.Status, now(), a.Name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("agent %s: %w", a.Name, ErrNotFound)
	}
	return nil
}

// SetAgentStatus enables or disables an agent.
func (s *Store) SetAgentStatus(ctx context.Context, name, status string) error {
	if status != agents.Active && status != agents.Disabled {
		return fmt.Errorf("%w: status %q", ErrInvalid, status)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE agents SET status = ?, changed_ms = ? WHERE name = ?`, status, now(), name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("agent %s: %w", name, ErrNotFound)
	}
	return nil
}

// Agent is one agent with its keys.
func (s *Store) Agent(ctx context.Context, name string) (*agents.Agent, error) {
	a, err := s.scanAgent(s.db.QueryRowContext(ctx, `SELECT name, owner, roles, attrs, status, created_ms FROM agents WHERE name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("agent %s: %w", name, ErrNotFound)
	}
	if err != nil {
		return nil, err
	}
	if a.Keys, err = s.agentKeys(ctx, name); err != nil {
		return nil, err
	}
	return a, nil
}

func (s *Store) scanAgent(row interface{ Scan(...any) error }) (*agents.Agent, error) {
	var a agents.Agent
	var roles, attrs string
	if err := row.Scan(&a.Name, &a.Owner, &roles, &attrs, &a.Status, &a.CreatedMs); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(roles), &a.Roles); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(attrs), &a.Attrs); err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) agentKeys(ctx context.Context, name string) ([]agents.Key, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kid, pub, added_ms FROM agent_keys WHERE agent = ? ORDER BY added_ms, kid`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []agents.Key
	for rows.Next() {
		var k agents.Key
		var pub []byte
		if err := rows.Scan(&k.ID, &pub, &k.AddedMs); err != nil {
			return nil, err
		}
		k.Public = agents.EncodePublic(pub)
		out = append(out, k)
	}
	return out, rows.Err()
}

// Agents lists every agent, without keys.
func (s *Store) Agents(ctx context.Context) ([]agents.Agent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, owner, roles, attrs, status, created_ms FROM agents ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []agents.Agent
	for rows.Next() {
		a, err := s.scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// AddAgentKey gives an agent another public key. A key is one agent's only:
// the same key on a second agent is ErrConflict.
func (s *Store) AddAgentKey(ctx context.Context, name string, pub ed25519.PublicKey) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM agents WHERE name = ?`, name).Scan(&n); err != nil {
		return "", err
	}
	if n == 0 {
		return "", fmt.Errorf("agent %s: %w", name, ErrNotFound)
	}
	kid, err := addKey(ctx, tx, name, pub)
	if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE agents SET changed_ms = ? WHERE name = ?`, now(), name); err != nil {
		return "", err
	}
	return kid, tx.Commit()
}

func addKey(ctx context.Context, tx *sql.Tx, name string, pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("%w: a public key is 32 bytes", ErrInvalid)
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM agent_keys WHERE agent = ?`, name).Scan(&n); err != nil {
		return "", err
	}
	if n >= maxKeys {
		return "", fmt.Errorf("%w: agent %s has %d keys already; remove one first", ErrInvalid, name, n)
	}
	kid := agents.KeyID(pub)
	var owner string
	err := tx.QueryRowContext(ctx, `SELECT agent FROM agent_keys WHERE kid = ?`, kid).Scan(&owner)
	if err == nil {
		if owner == name {
			return kid, nil
		}
		return "", fmt.Errorf("key %s belongs to another agent: %w", kid, ErrConflict)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO agent_keys (kid, agent, pub, added_ms) VALUES (?, ?, ?, ?)`, kid, name, []byte(pub), now())
	return kid, err
}

// RemoveAgentKey takes a key away; tokens it logged in for stop working.
func (s *Store) RemoveAgentKey(ctx context.Context, name, kid string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM agent_keys WHERE agent = ? AND kid = ?`, name, kid)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("agent %s has no key %s: %w", name, kid, ErrNotFound)
	}
	return nil
}

// KeyOwner finds the agent a key belongs to, and the key.
func (s *Store) KeyOwner(ctx context.Context, kid string) (*agents.Agent, ed25519.PublicKey, error) {
	var name string
	var pub []byte
	err := s.db.QueryRowContext(ctx, `SELECT agent, pub FROM agent_keys WHERE kid = ?`, kid).Scan(&name, &pub)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, fmt.Errorf("key %s: %w", kid, ErrNotFound)
	}
	if err != nil {
		return nil, nil, err
	}
	a, err := s.Agent(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	return a, ed25519.PublicKey(pub), nil
}
