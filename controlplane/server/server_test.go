package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/veil/controlplane/store"
)

const (
	adminToken = "admin-token-0123456789"
	planeToken = "plane-token-0123456789"
	ciToken    = "ci-plane-token-0123456"
)

func start(t *testing.T) *httptest.Server {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "cp.db"))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, adminToken, map[string]string{"laptop": planeToken, "ci": ciToken})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.Close(); st.Close() })
	return ts
}

func call(t *testing.T, ts *httptest.Server, token, method, path, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

const good = `
mode = "enforce"
[[mcp.rules]]
name = "no deletes"
when = 'tool.startsWith("delete")'
action = "deny"
`

func TestTokensKeepTheTwoCallersApart(t *testing.T) {
	ts := start(t)
	if code, _ := call(t, ts, "", "GET", "/v1/policies", ""); code != 401 {
		t.Errorf("no token: %d", code)
	}
	if code, _ := call(t, ts, planeToken, "POST", "/v1/policies?activate=1", good); code != 401 {
		t.Errorf("a data plane changed policy: %d", code)
	}
	if code, _ := call(t, ts, adminToken+"x", "GET", "/v1/policies", ""); code != 401 {
		t.Errorf("wrong token: %d", code)
	}
	if _, err := New(nil, adminToken, map[string]string{"a": adminToken}); err == nil {
		t.Error("a plane with the admin token was accepted")
	}
	if _, err := New(nil, adminToken, map[string]string{"a": planeToken, "b": planeToken}); err == nil {
		t.Error("two planes with one token were accepted")
	}
	if _, err := New(nil, "short", nil); err == nil {
		t.Error("a short token was accepted")
	}
	// A plane is who its token says, whatever it claims.
	if code, _ := call(t, ts, ciToken, "POST", "/v1/plane/status", `{"name":"laptop","version":9,"ok":true}`); code != 403 {
		t.Errorf("ci reported as laptop: %d", code)
	}
	if code, _ := call(t, ts, ciToken, "POST", "/v1/plane/audit?name=laptop", `{"action":"forwarded"}`); code != 403 {
		t.Errorf("ci sent audit as laptop: %d", code)
	}
	call(t, ts, ciToken, "POST", "/v1/plane/status", `{"version":2,"ok":true}`)
	if _, body := call(t, ts, adminToken, "GET", "/v1/planes", ""); !strings.Contains(body, `"name":"ci","version":2`) || strings.Contains(body, "laptop") {
		t.Errorf("planes: %s", body)
	}
}

func TestPoliciesAreCheckedStoredActivatedAndRolledBack(t *testing.T) {
	ts := start(t)
	code, body := call(t, ts, adminToken, "POST", "/v1/policies", "listen = '0.0.0.0:1'\nmode = 'loud'\n")
	if code != 400 || !strings.Contains(body, "listen is where a data plane listens") || !strings.Contains(body, `mode = \"loud\"`) {
		t.Fatalf("bad policy: %d %s", code, body)
	}
	code, body = call(t, ts, adminToken, "POST", "/v1/policies?activate=1&note=first", good)
	if code != 201 || !strings.Contains(body, `"version":1`) {
		t.Fatalf("add: %d %s", code, body)
	}
	call(t, ts, adminToken, "POST", "/v1/policies?activate=1", "mode = 'monitor'\n")
	code, body = call(t, ts, adminToken, "GET", "/v1/policies/active", "")
	if code != 200 || !strings.Contains(body, `"version":2`) {
		t.Fatalf("active: %d %s", code, body)
	}
	if code, _ := call(t, ts, adminToken, "POST", "/v1/policies/1/activate", ""); code != 200 {
		t.Fatalf("rollback: %d", code)
	}
	_, body = call(t, ts, adminToken, "GET", "/v1/policies/active", "")
	if !strings.Contains(body, `"version":1`) || !strings.Contains(body, "no deletes") {
		t.Fatalf("after rollback: %s", body)
	}
	if code, _ := call(t, ts, adminToken, "POST", "/v1/policies/9/activate", ""); code != 404 {
		t.Fatalf("activate missing: %d", code)
	}
}

func TestADataPlaneWaitsForTheNextPolicy(t *testing.T) {
	ts := start(t)
	// Nothing active yet, nothing to wait for.
	if code, _ := call(t, ts, planeToken, "GET", "/v1/plane/policy?name=laptop&after=0&wait=0", ""); code != 304 {
		t.Fatalf("before any policy: %d", code)
	}

	got := make(chan string, 1)
	go func() {
		_, body := call(t, ts, planeToken, "GET", "/v1/plane/policy?name=laptop&after=0&wait=10", "")
		got <- body
	}()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	call(t, ts, adminToken, "POST", "/v1/policies?activate=1", good)
	select {
	case body := <-got:
		var p store.Policy
		if err := json.Unmarshal([]byte(body), &p); err != nil || p.Version != 1 || !strings.Contains(p.Body, "no deletes") {
			t.Fatalf("pushed: %s", body)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("the waiting plane got it late: %v", time.Since(start))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiting plane never got the policy")
	}
	// Already has it: no change within the wait.
	if code, _ := call(t, ts, planeToken, "GET", "/v1/plane/policy?name=laptop&after=1&wait=0", ""); code != 304 {
		t.Fatalf("up to date: %d", code)
	}
	call(t, ts, planeToken, "POST", "/v1/plane/status", `{"name":"laptop","version":1,"ok":true}`)
	_, body := call(t, ts, adminToken, "GET", "/v1/planes", "")
	if !strings.Contains(body, `"name":"laptop","version":1,"ok":true`) {
		t.Fatalf("planes: %s", body)
	}
}

func TestADryRunReplaysTheAuditWithoutChangingAnything(t *testing.T) {
	ts := start(t)
	call(t, ts, planeToken, "POST", "/v1/plane/audit", `{"kind":"mcp","action":"forwarded","server":"gh","direction":"to_server","method":"tools/call","tool":"delete_repo"}`+"\n")
	code, body := call(t, ts, adminToken, "POST", "/v1/dryrun", good)
	if code != 200 || !strings.Contains(body, `"newly_blocked":1`) || !strings.Contains(body, "no deletes") {
		t.Fatalf("dry run: %d %s", code, body)
	}
	if _, body := call(t, ts, adminToken, "GET", "/v1/policies", ""); body != "null\n" {
		t.Fatalf("a dry run stored a policy: %s", body)
	}
	if code, _ := call(t, ts, planeToken, "POST", "/v1/dryrun", good); code != 401 {
		t.Fatalf("a plane ran a dry run: %d", code)
	}
}

func TestAuditLinesAreIngestedAndSearched(t *testing.T) {
	ts := start(t)
	batch := `{"ts_ms":1000,"action":"forwarded","path":"/v1/messages"}
{"kind":"mcp","ts_ms":2000,"action":"blocked","tool":"delete_repo"}
this line is not json
`
	code, body := call(t, ts, planeToken, "POST", "/v1/plane/audit?name=laptop", batch)
	if code != 202 || !strings.Contains(body, `"stored":2`) || !strings.Contains(body, `"skipped":1`) {
		t.Fatalf("ingest: %d %s", code, body)
	}
	_, body = call(t, ts, adminToken, "GET", "/v1/audit?kind=mcp&action=blocked", "")
	if strings.Count(body, "\n") != 1 || !strings.Contains(body, "delete_repo") {
		t.Fatalf("search: %q", body)
	}
	huge := strings.Repeat("x", maxLine+1)
	if code, _ := call(t, ts, planeToken, "POST", "/v1/plane/audit?name=laptop", huge); code != 413 {
		t.Fatalf("a line too long: %d", code)
	}
}

func TestAnchorsOverHTTP(t *testing.T) {
	ts := start(t)
	rec := strings.Repeat("a", 64)
	body := func(seq int, head string) string {
		b, _ := json.Marshal(store.Anchor{Record: rec, Seq: int64(seq), Head: head, Name: "f00d"})
		return string(b)
	}
	if code, _ := call(t, ts, planeToken, "POST", "/v1/plane/anchor", body(1, rec)); code != http.StatusCreated {
		t.Fatalf("first anchor: %d", code)
	}
	if code, _ := call(t, ts, planeToken, "POST", "/v1/plane/anchor", body(1, rec)); code != http.StatusOK {
		t.Fatalf("again: %d", code)
	}
	if code, msg := call(t, ts, planeToken, "POST", "/v1/plane/anchor", body(1, strings.Repeat("b", 64))); code != http.StatusBadRequest {
		t.Fatalf("record 1 under another name: %d %s", code, msg)
	}
	call(t, ts, planeToken, "POST", "/v1/plane/anchor", body(2, strings.Repeat("b", 64)))
	if code, _ := call(t, ts, planeToken, "POST", "/v1/plane/anchor", body(2, strings.Repeat("c", 64))); code != http.StatusConflict {
		t.Fatalf("a rewrite: %d", code)
	}
	// Another plane gets a copy of its own: it neither changes this one,
	// nor learns whether anyone else anchors the record.
	if code, out := call(t, ts, ciToken, "GET", "/v1/plane/anchors?record="+rec, ""); code != http.StatusOK || strings.TrimSpace(out) != "null" {
		t.Fatalf("another plane reading: %d %s", code, out)
	}
	call(t, ts, ciToken, "POST", "/v1/plane/anchor", body(1, rec))
	if code, msg := call(t, ts, ciToken, "POST", "/v1/plane/anchor", body(2, strings.Repeat("c", 64))); code != http.StatusCreated {
		t.Fatalf("another plane's own copy: %d %s", code, msg)
	}
	if code, _ := call(t, ts, "", "POST", "/v1/plane/anchor", body(3, strings.Repeat("c", 64))); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}
	code, out := call(t, ts, planeToken, "GET", "/v1/plane/anchors?record="+rec, "")
	var as []store.Anchor
	json.Unmarshal([]byte(out), &as)
	if code != http.StatusOK || len(as) != 2 {
		t.Fatalf("%d %s", code, out)
	}
	code, out = call(t, ts, adminToken, "GET", "/v1/anchors?record="+rec, "")
	json.Unmarshal([]byte(out), &as)
	if code != http.StatusOK || len(as) != 4 {
		t.Fatalf("admin: %d %s", code, out)
	}
	code, out = call(t, ts, planeToken, "GET", "/v1/plane/anchors?workspace=f00d", "")
	var hs []store.Anchor
	json.Unmarshal([]byte(out), &hs)
	if code != http.StatusOK || len(hs) != 1 || hs[0].Seq != 2 {
		t.Fatalf("histories: %d %s", code, out)
	}
}
