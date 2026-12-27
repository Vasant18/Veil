package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func shown(t *testing.T, a approvalView) string {
	t.Helper()
	var out bytes.Buffer
	showApproval(&out, a)
	return out.String()
}

func TestAnInvisibleCharacterInARequestIsShownAsAnEscapeNotAQuestionMark(t *testing.T) {
	// The tag character is outside the basic plane, so it takes two escapes.
	args := json.RawMessage("{\"q\":\"a?b\u200bc\u202ede\U000E0041fg\"}")
	out := shown(t, approvalView{ID: "r1", Status: "pending", Server: "mail\u200b", Tool: "send\u202e", Args: args})
	for _, want := range []string{
		`"q": "a?b\u200bc\u202ede\udb40\udc41fg"`,
		`"mail\u200b"`,
		`"send\u202e"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %s in\n%s", want, out)
		}
	}
	for _, r := range out {
		if r != '\n' && unsafe(r) {
			t.Fatalf("U+%04X reached the terminal", r)
		}
	}
}

func TestAnArgumentIsShownInMarkedRowsThatFitTheTerminal(t *testing.T) {
	forged := strings.Repeat("a", 150) + "  hash    forged"
	args, _ := json.Marshal(map[string]string{"note": forged, "to": "x"})
	out := shown(t, approvalView{ID: "r1", Status: "pending", Server: "mail", Tool: "send", Args: args, ArgsSHA256: "real"})

	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	inArgs, marked, forgedSeen := false, 0, false
	for _, line := range lines {
		if len(line) > 80 {
			t.Errorf("a row of %d columns: %q", len(line), line)
		}
		switch {
		case strings.HasPrefix(line, "    args"):
			inArgs = true
		case strings.HasPrefix(line, "    hash"):
			inArgs = false
		case inArgs:
			if !strings.HasPrefix(line, "  | ") && !strings.HasPrefix(line, "  > ") {
				t.Errorf("an unmarked row inside the arguments: %q", line)
			}
			marked++
		}
		if strings.Contains(line, "forged") {
			forgedSeen = true
			if !strings.HasPrefix(line, "  | ") && !strings.HasPrefix(line, "  > ") {
				t.Errorf("the agent's text starts a row of its own: %q", line)
			}
		}
	}
	if !forgedSeen || marked < 3 {
		t.Errorf("the arguments are missing:\n%s", out)
	}
	if n := strings.Count(out, "    hash    real"); n != 1 {
		t.Errorf("the real hash line appears %d times", n)
	}
}

// onATerminal runs the rest of the test as if the output were a screen.
func onATerminal(t *testing.T) {
	old := isTerminal
	isTerminal = func(io.Writer) bool { return true }
	t.Cleanup(func() { isTerminal = old })
}

func answering(t *testing.T, body string) {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, body)
	}))
	t.Cleanup(ts.Close)
	start(t)
	t.Setenv("VEILCTL_URL", ts.URL)
}

func allMarked(t *testing.T, out string) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if len(line) > 80 || !strings.HasPrefix(line, "  | ") && !strings.HasPrefix(line, "  > ") {
			t.Errorf("not a marked row of at most 80 columns: %q", line)
		}
	}
}

func TestTheAuditIsMarkedOnATerminalAndKeptWholeInAPipe(t *testing.T) {
	tool := strings.Repeat("a", 150) + "  plane  forged\u202e\u200b\U000E0041"
	line, _ := json.Marshal(map[string]string{"tool": tool})
	answering(t, string(line)+"\n"+string(line)+"\n")

	piped := mustCtl(t, "audit")
	lines := strings.Split(strings.TrimSuffix(piped, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines in a pipe:\n%s", len(lines), piped)
	}
	for _, l := range lines {
		var got map[string]string
		if err := json.Unmarshal([]byte(l), &got); err != nil || got["tool"] != tool {
			t.Errorf("not the record that was sent: %v %q", err, l)
		}
		if strings.IndexFunc(l, unsafe) >= 0 {
			t.Errorf("an unseen character in %q", l)
		}
	}

	onATerminal(t)
	shown := mustCtl(t, "audit")
	allMarked(t, shown)
	if n := strings.Count(shown, "  | "); n != 2 {
		t.Errorf("%d records marked:\n%s", n, shown)
	}
}

func TestAPolicyFromTheControlPlaneIsMarkedOnATerminal(t *testing.T) {
	body, _ := json.Marshal(map[string]any{"version": 1, "hash": "abc", "note": "one\ntwo = 2",
		"body": "a = \"" + strings.Repeat("b", 150) + "\u2066\"\r\n"})
	answering(t, string(body))
	for _, cmd := range []string{"policy", "authz"} {
		saved := mustCtl(t, cmd, "show")
		if n := strings.Count(saved, "\n"); n != 2 || !strings.Contains(saved, `one\u000atwo = 2`) || !strings.Contains(saved, `b\u2066"`+"\n") {
			t.Errorf("veilctl %s show in a file:\n%q", cmd, saved)
		}
	}
	onATerminal(t)
	for _, cmd := range []string{"policy", "authz"} {
		allMarked(t, mustCtl(t, cmd, "show"))
	}
}
