package agents

import (
	"strings"
	"testing"
)

func TestCheckRefusesBadFields(t *testing.T) {
	good := Agent{Name: "finance-agent", Owner: "alice", Roles: []string{"finance-reader"}, Attrs: map[string]string{"env": "prod"}}
	if err := good.Check(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]Agent{
		"name":       {Name: "finance agent", Owner: "alice"},
		"owner":      {Name: "a", Owner: ""},
		"role":       {Name: "a", Owner: "alice", Roles: []string{"x y"}},
		"duplicate":  {Name: "a", Owner: "alice", Roles: []string{"r", "r"}},
		"attr key":   {Name: "a", Owner: "alice", Attrs: map[string]string{"Env": "x"}},
		"attr value": {Name: "a", Owner: "alice", Attrs: map[string]string{"env": "a\x1b[2J"}},
		"status":     {Name: "a", Owner: "alice", Status: "paused"},
	}
	for name, a := range cases {
		if a.Check() == nil {
			t.Errorf("%s: accepted %+v", name, a)
		}
	}
}

func TestKeysRoundTrip(t *testing.T) {
	file, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParsePrivate(file)
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Equal(priv.Public()) {
		t.Fatal("the private key file does not give back its public key")
	}
	back, err := ParsePublic(EncodePublic(pub))
	if err != nil || !back.Equal(pub) {
		t.Fatalf("public key round trip: %v", err)
	}
	if id := KeyID(pub); len(id) != 16 || strings.Trim(id, "0123456789abcdef") != "" {
		t.Fatalf("key id %q", id)
	}
	if _, err := ParsePublic("AAAA"); err == nil {
		t.Fatal("a short public key was accepted")
	}
	if _, err := ParsePrivate("AAAA"); err == nil {
		t.Fatal("a short private key was accepted")
	}
}
