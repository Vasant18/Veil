package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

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
	if err := run([]string{"draft", "read", "invoices"}, &out, io.Discard, scripted.New(scripted.Say(string(pol)))); err != nil {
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
	if err := run([]string{"draft"}, &out, io.Discard, nil); err == nil {
		t.Error("draft with no request")
	}
	if err := run([]string{"draft", "x"}, &out, io.Discard, nil); err == nil || !strings.Contains(err.Error(), "VEIL_ASSISTANT_ANTHROPIC_KEY") {
		t.Errorf("%v", err)
	}
	if err := run([]string{"frobnicate"}, &out, io.Discard, nil); err == nil {
		t.Error("an unknown command")
	}
}

func TestNothingAModelOrAnErrorSaysReachesEitherStream(t *testing.T) {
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
	evil := "\x1b[2J\x1b]0;x\x07\u202e\u2066\u200b\u0085\u2028\r"
	toml := "\\u001b[2J\\u202e\\u2066\\u0085"
	reply := func(policy string, assumptions ...string) scripted.Turn {
		b, _ := json.Marshal(map[string]any{"policy": policy, "assumptions": assumptions})
		return scripted.Say(string(b))
	}
	bad := "[[rule]]\nname = \"ok\"\nwhen = \"true &&" + toml + "\"\neffect = \"deny\"\n"
	good := "anonymous = \"deny\"\n\n[[role]]\nname = \"r\"\nallow = [\"files:read_*\"]\n\n[[rule]]\nname = \"look\"\nwhen = \"call.tool == '" + toml + "'\"\neffect = \"ask\"\n"
	for name, turns := range map[string][]scripted.Turn{
		"a draft with escapes in it, then a good one": {reply(bad, evil), scripted.Say("not json " + evil), reply(good, "an assumption"+evil)},
		"a draft that is only escapes":                {reply(evil), reply(evil), reply(evil)},
		"a model that fails":                          {scripted.Fail(errors.New("boom " + evil))},
		"reply with unknown field":                    {scripted.Say(`{"policy":"x","` + evil + `":1}`), scripted.Say(evil), scripted.Say(evil)},
	} {
		var stdout, stderr bytes.Buffer
		err := run([]string{"draft", "read", "invoices", evil}, &stdout, &stderr, scripted.New(turns...))
		all := stdout.String() + stderr.String()
		if err != nil {
			all += err.Error()
		}
		for _, r := range all {
			if r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)) {
				t.Errorf("%s: U+%04X reached a stream:\n%q", name, r, all)
				break
			}
		}
		if stderr.Len() == 0 && err == nil {
			t.Errorf("%s: nothing was said about the failed drafts", name)
		}
	}
}
