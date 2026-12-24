package store

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/Vasant18/veil/controlplane/agents"
)

func newAgent(t *testing.T, s *Store, name string) ed25519.PublicKey {
	t.Helper()
	if err := s.AddAgent(context.Background(), agents.Agent{Name: name, Owner: "alice", Roles: []string{"reader"}}); err != nil {
		t.Fatal(err)
	}
	_, pub, _ := agents.GenerateKey()
	if _, err := s.AddAgentKey(context.Background(), name, pub); err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestAgentsAndKeys(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	pub := newAgent(t, s, "finance-agent")
	if err := s.AddAgent(ctx, agents.Agent{Name: "finance-agent", Owner: "bob"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second agent with the same name: %v", err)
	}
	if err := s.AddAgent(ctx, agents.Agent{Name: "x y", Owner: "bob"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a bad name: %v", err)
	}
	a, err := s.Agent(ctx, "finance-agent")
	if err != nil || a.Status != agents.Active || len(a.Keys) != 1 || a.Roles[0] != "reader" {
		t.Fatalf("got %+v, %v", a, err)
	}
	kid := agents.KeyID(pub)
	owner, got, err := s.KeyOwner(ctx, kid)
	if err != nil || owner.Name != "finance-agent" || !got.Equal(pub) {
		t.Fatalf("key owner: %+v %v", owner, err)
	}

	newAgent(t, s, "mail-agent")
	if _, err := s.AddAgentKey(ctx, "mail-agent", pub); !errors.Is(err, ErrConflict) {
		t.Fatalf("one key on two agents: %v", err)
	}
	if _, err := s.AddAgentKey(ctx, "finance-agent", pub); err != nil {
		t.Fatalf("adding a key again should be a no-op: %v", err)
	}
	if _, err := s.AddAgentKey(ctx, "nobody", pub); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a key for no agent: %v", err)
	}
	for i := 1; i < maxKeys; i++ {
		_, p, _ := agents.GenerateKey()
		if _, err := s.AddAgentKey(ctx, "finance-agent", p); err != nil {
			t.Fatal(err)
		}
	}
	_, p, _ := agents.GenerateKey()
	if _, err := s.AddAgentKey(ctx, "finance-agent", p); !errors.Is(err, ErrInvalid) {
		t.Fatalf("more than %d keys: %v", maxKeys, err)
	}

	if err := s.RemoveAgentKey(ctx, "mail-agent", kid); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removing another agent's key: %v", err)
	}
	if err := s.RemoveAgentKey(ctx, "finance-agent", kid); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.KeyOwner(ctx, kid); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a removed key still has an owner: %v", err)
	}

	if err := s.SetAgentStatus(ctx, "finance-agent", agents.Disabled); err != nil {
		t.Fatal(err)
	}
	a, _ = s.Agent(ctx, "finance-agent")
	if a.Status != agents.Disabled {
		t.Fatalf("status %s", a.Status)
	}
	a.Roles = []string{"writer"}
	a.Attrs = map[string]string{"env": "prod"}
	if err := s.UpdateAgent(ctx, *a); err != nil {
		t.Fatal(err)
	}
	a, _ = s.Agent(ctx, "finance-agent")
	if a.Roles[0] != "writer" || a.Attrs["env"] != "prod" || a.Status != agents.Disabled {
		t.Fatalf("after update: %+v", a)
	}
	list, err := s.Agents(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("list: %v %v", list, err)
	}
}

func TestAnAgentAndItsKeysAreAddedTogether(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	pub := newAgent(t, s, "finance-agent")
	_, fresh, _ := agents.GenerateKey()
	err := s.AddAgent(ctx, agents.Agent{Name: "mail-agent", Owner: "bob"}, fresh, pub)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("an agent with another agent's key: %v", err)
	}
	if _, err := s.Agent(ctx, "mail-agent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the agent was added without its keys: %v", err)
	}
	if _, _, err := s.KeyOwner(ctx, agents.KeyID(fresh)); !errors.Is(err, ErrNotFound) {
		t.Fatal("a key of the refused agent was kept")
	}
}
