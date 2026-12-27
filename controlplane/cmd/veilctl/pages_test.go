package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestALongRequestIsReadPageByPageAndApprovedByItsHash(t *testing.T) {
	e := start(t)
	key := e.registered(t)
	tok := strings.TrimSpace(mustCtl(t, "agent", "token", "-agent", "finance-agent", "-key", key))
	args, _ := json.Marshal(map[string]string{"to": "x@other.com", "body": strings.Repeat("a line of a long letter\n", 2500) + "the last words"})
	a := e.authorize(t, tok, "mail", "send_email", string(args))
	if a["decision"] != "ask" {
		t.Fatalf("%v", a)
	}
	id := a["approval"].(string)

	list := mustCtl(t, "approvals")
	m := regexp.MustCompile(`in (\d+) pages`).FindStringSubmatch(list)
	hash := regexp.MustCompile(`sha256\s+([0-9a-f]{64})`).FindStringSubmatch(list)
	if m == nil || hash == nil || !strings.Contains(list, "veilctl approvals "+id+" -page 1") {
		t.Fatalf("%s", list)
	}
	pages, _ := strconv.Atoi(m[1])
	if pages < 2 || strings.Contains(list, "a line of a long letter") {
		t.Fatalf("%d pages:\n%.2000s", pages, list)
	}

	// The admin may read, and is told it counts for nothing.
	if out := mustCtl(t, "approvals", id, "-page", "1"); !strings.Contains(out, "does not count") {
		t.Errorf("%.300s", out)
	}
	t.Setenv("VEILCTL_APPROVER_TOKEN", carol)
	if _, err := ctl(t, "approve", id, "-sha256", hash[1]); err == nil || !strings.Contains(err.Error(), "0 of") {
		t.Errorf("approved unread: %v", err)
	}
	// rows gathers the agent's text from a page, and fails on any other row
	// that veilctl did not write itself.
	var read strings.Builder
	rows := func(out string) {
		for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			if utf8.RuneCountInString(line) > 80 && !strings.HasPrefix(line, "to approve") {
				t.Fatalf("a row the terminal would wrap: %.100s", line)
			}
			if rest, ok := strings.CutPrefix(line, "  | "); ok {
				read.WriteString(rest)
			} else if rest, ok := strings.CutPrefix(line, "  > "); ok {
				read.WriteString(rest)
			} else if !regexp.MustCompile(`^(request |  text sha256 |  the agent's own words|next: |to approve)`).MatchString(line) {
				t.Fatalf("an unmarked row: %.100s", line)
			}
		}
	}
	var last string
	for n := 1; n <= pages; n++ {
		last = mustCtl(t, "approvals", id, "-page", strconv.Itoa(n))
		if !strings.Contains(last, fmt.Sprintf("page %d of %d", n, pages)) || strings.Contains(last, "does not count") {
			t.Fatalf("%.300s", last)
		}
		rows(last)
		// Approving fetches nothing by itself: one page short stays short.
		if n == pages-1 {
			if _, err := ctl(t, "approve", id, "-sha256", hash[1]); err == nil {
				t.Fatal("approved with a page unread")
			}
			if _, err := ctl(t, "approve", id, "-sha256", hash[1]); err == nil {
				t.Fatal("approving showed the page it lacked")
			}
		}
	}
	if strings.Count(read.String(), "a line of a long letter") != 2500 || !strings.Contains(read.String(), "the last words") {
		t.Error("the pages do not add up to the call")
	}
	if !strings.Contains(last, "veilctl approve "+id+" -sha256 "+hash[1]) {
		t.Errorf("%.600s", last[max(0, len(last)-600):])
	}
	if _, err := ctl(t, "approve", id); err == nil {
		t.Error("approved without the hash")
	}
	if out := mustCtl(t, "approve", id, "-sha256", hash[1]); !strings.Contains(out, "is now approved") {
		t.Errorf("%s", out)
	}
	if b := e.authorize(t, tok, "mail", "send_email", string(args)); b["decision"] != "allow" {
		t.Errorf("%v", b)
	}
}

func TestAPageFromTheControlPlaneIsCleanedForTheTerminal(t *testing.T) {
	const evil = "\t\x1b[2J\r‮​ FORGED"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"id": evil, "page": 1, "pages": 1, "text_sha256": evil, "text": "one\n" + evil + "\ntwo\n"})
	}))
	defer ts.Close()
	start(t)
	t.Setenv("VEILCTL_URL", ts.URL)
	out := mustCtl(t, "approvals", "abc", "-page", "1")
	for _, r := range out {
		// A tab would push a row past the width it was wrapped to.
		if r != '\n' && unsafe(r) {
			t.Fatalf("U+%04X reached the terminal", r)
		}
	}
	for _, want := range []string{"  | one\n", `  | \u0009\u001b[2J`, "  | two\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in %q", want, out)
		}
	}
}

func TestAPageNeedsARequestAndANumber(t *testing.T) {
	start(t)
	for _, args := range [][]string{
		{"approvals", "-page", "1"},
		{"approvals", "abc", "def"},
		{"approvals", "abc", "-page", "-1"},
		{"approvals", "abc", "-page", "x"},
		{"approvals", "no-such-request", "-page", "1"},
	} {
		if out, err := ctl(t, args...); err == nil {
			t.Errorf("%v: %s", args, out)
		}
	}
}
