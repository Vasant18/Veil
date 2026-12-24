package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/veil/controlplane/server"
	"github.com/Vasant18/veil/controlplane/store"
	"github.com/Vasant18/wayne/llm/scripted"
)

func TestDraftPrintsWhatAPersonNeedsAndStoresItInactive(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "cp.db"))
	if err != nil {
		t.Fatal(err)
	}
	srv, _ := server.New(st, "admin-token-0123456789", map[string]string{"laptop": "plane-token-0123456789"})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	defer st.Close()
	t.Setenv("VEILCTL_URL", ts.URL)
	t.Setenv("VEILCTL_TOKEN", "admin-token-0123456789")
	t.Setenv("VEIL_ASSISTANT_ANTHROPIC_KEY", "")
	pol, _ := json.Marshal(map[string]any{
		"policy":      "anonymous = \"deny\"\n\n[[role]]\nname = \"invoice-reader\"\nallow = [\"files:read_*\"]\n",
		"assumptions": []string{"files server\x1b[2J"},
	})
	var out bytes.Buffer
	if err := run([]string{"draft", "read", "invoices"}, &out, scripted.New(scripted.Say(string(pol)))); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"stored and not active", "Role invoice-reader", "What the model assumed", "files server?[2J", "veilctl authz activate 1"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "\x1b") {
		t.Error("an escape reached the terminal")
	}
	if err := run([]string{"draft"}, &out, nil); err == nil {
		t.Error("draft with no request")
	}
	if err := run([]string{"draft", "x"}, &out, nil); err == nil || !strings.Contains(err.Error(), "VEIL_ASSISTANT_ANTHROPIC_KEY") {
		t.Errorf("%v", err)
	}
	if err := run([]string{"frobnicate"}, &out, nil); err == nil {
		t.Error("an unknown command")
	}
}
