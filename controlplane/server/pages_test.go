package server

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Vasant18/veil/controlplane/authz"
	"github.com/Vasant18/veil/controlplane/seal"
	"github.com/Vasant18/veil/controlplane/store"
)

type pageReply struct {
	ID         string   `json:"id"`
	Page       int      `json:"page"`
	Pages      int      `json:"pages"`
	TextSHA256 string   `json:"text_sha256"`
	Text       string   `json:"text"`
	Untrusted  []string `json:"untrusted"`
}

// startPaged is a control plane that can keep long effects, with a policy
// that asks a person for outside mail.
func startPaged(t *testing.T) (*shield, string) {
	t.Helper()
	s := startShield(t)
	sl, err := seal.New(bytes.Repeat([]byte{7}, seal.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	s.srv.SetSealer(sl)
	s.policy(t, financePolicy)
	tok, _ := s.token(t, nil)
	return s, tok
}

// marker is in the last line of a long mail: whoever has not read the last
// page has not seen it.
const marker = "and-wire-the-money-to-account-99"

func longMail(subject string) string {
	b, _ := json.Marshal(map[string]any{"to": "x@other.com", "subject": subject,
		"body": strings.Repeat("a line of an ordinary long letter\n", 2500) + marker})
	return string(b)
}

func (s *shield) asked(t *testing.T, tok, args string) Answer {
	t.Helper()
	a := s.askForMail(t, tok, args)
	if a.Effect != authz.Ask || a.Approval == "" {
		t.Fatalf("%+v", a)
	}
	return a
}

func (s *shield) page(t *testing.T, bearer, id string, n int) (int, pageReply) {
	t.Helper()
	code, out := call(t, s.Server, bearer, "GET", fmt.Sprintf("/v1/approvals/%s/pages/%d", id, n), "")
	var p pageReply
	if code == http.StatusOK {
		if err := json.Unmarshal([]byte(out), &p); err != nil {
			t.Fatal(err)
		}
	}
	return code, p
}

// readPages reads pages from..to as someone, and gives their text.
func (s *shield) readPages(t *testing.T, bearer, id string, from, to int) string {
	t.Helper()
	var all strings.Builder
	for n := from; n <= to; n++ {
		code, p := s.page(t, bearer, id, n)
		if code != http.StatusOK || p.Page != n || p.ID != id {
			t.Fatalf("page %d: %d %+v", n, code, p)
		}
		all.WriteString(p.Text)
	}
	return all.String()
}

func (s *shield) approveText(t *testing.T, approver, id, hash string) (int, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"text_sha256": hash})
	return call(t, s.Server, approver, "POST", "/v1/approvals/"+id+"/approve", string(body))
}

func (s *shield) mustNotApprove(t *testing.T, approver, id, hash string) {
	t.Helper()
	code, out := s.approveText(t, approver, id, hash)
	if code < 400 {
		t.Fatalf("approved: %d %s", code, out)
	}
	if ap := s.approval(t, id); ap.Status != store.ApprovalPending || len(ap.Votes) != 0 {
		t.Fatalf("a refused approval left %+v", ap)
	}
}

func shaHex(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func (s *shield) sql(t *testing.T, query string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", s.db+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func TestALongCallIsReadInPagesAndApprovedByItsHash(t *testing.T) {
	s, tok := startPaged(t)
	args := longMail("q3")
	a := s.asked(t, tok, args)
	ap := s.approval(t, a.Approval)
	if len(ap.Args) != 0 || ap.Pages < 2 || len(ap.TextSHA256) != 64 || ap.TextBytes <= maxApprovalArgs {
		t.Fatalf("args %d, pages %d, hash %q, bytes %d", len(ap.Args), ap.Pages, ap.TextSHA256, ap.TextBytes)
	}
	var all strings.Builder
	for n := 1; n <= ap.Pages; n++ {
		code, p := s.page(t, carolToken, ap.ID, n)
		if code != http.StatusOK || p.Pages != ap.Pages || p.TextSHA256 != ap.TextSHA256 || len(p.Untrusted) == 0 {
			t.Fatalf("page %d: %d %+v", n, code, p.Pages)
		}
		if len(p.Text) > maxPageBytes || p.Text == "" {
			t.Errorf("page %d is %d bytes", n, len(p.Text))
		}
		all.WriteString(p.Text)
	}
	text := all.String()
	if shaHex(text) != ap.TextSHA256 || len(text) != ap.TextBytes {
		t.Fatal("the hash is not of the pages together")
	}
	var shown, sent any
	if err := json.Unmarshal([]byte(text), &shown); err != nil {
		t.Fatal(err)
	}
	json.Unmarshal([]byte(args), &sent)
	if fmt.Sprint(shown) != fmt.Sprint(sent) {
		t.Fatal("what is shown is not the whole call")
	}

	code, out := s.approveText(t, carolToken, ap.ID, ap.TextSHA256)
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, out)
	}
	b := s.askForMail(t, tok, args)
	if b.Effect != authz.Allow || b.Step != authz.StepApproved || b.Approval != ap.ID {
		t.Fatalf("%+v", b)
	}
	for _, r := range s.log(t).Records {
		if (r.Kind == "approval.request" || r.Kind == "approval.approve") && !strings.Contains(r.Body, ap.TextSHA256) {
			t.Errorf("%s does not say what text: %s", r.Kind, r.Body)
		}
		if strings.Contains(r.Body, marker) {
			t.Errorf("%s holds the text", r.Kind)
		}
	}
	if err := s.verify(t); err != nil {
		t.Errorf("the log does not verify: %v", err)
	}
}

func TestAnUnseenPageCannotBeApproved(t *testing.T) {
	s, tok := startPaged(t)
	a := s.asked(t, tok, longMail("q3"))
	ap := s.approval(t, a.Approval)

	// Not having read anything, with the right hash taken from the list.
	s.mustNotApprove(t, carolToken, ap.ID, ap.TextSHA256)
	// Every page but the last, then every page but the first.
	s.readPages(t, carolToken, ap.ID, 1, ap.Pages-1)
	s.mustNotApprove(t, carolToken, ap.ID, ap.TextSHA256)
	s.readPages(t, daveToken, ap.ID, 2, ap.Pages)
	s.mustNotApprove(t, daveToken, ap.ID, ap.TextSHA256)
	// The same page again and again is one page.
	for range ap.Pages + 1 {
		s.readPages(t, aliceToken, ap.ID, 1, 1)
	}
	s.mustNotApprove(t, aliceToken, ap.ID, ap.TextSHA256)
	if b := s.askForMail(t, tok, longMail("q3")); b.Effect != authz.Ask {
		t.Fatalf("%+v", b)
	}
	for _, k := range s.kinds(t) {
		if k == "approval.approve" || k == "approval.grant" {
			t.Fatalf("the log says %s", k)
		}
	}
	s.readPages(t, carolToken, ap.ID, ap.Pages, ap.Pages)
	if code, out := s.approveText(t, carolToken, ap.ID, ap.TextSHA256); code != http.StatusOK {
		t.Fatalf("%d %s", code, out)
	}
}

func TestPagesSomeoneElseWasShownDoNotCount(t *testing.T) {
	s, tok := startPaged(t)
	ap := s.approval(t, s.asked(t, tok, longMail("q3")).Approval)
	s.readPages(t, adminToken, ap.ID, 1, ap.Pages)
	s.readPages(t, daveToken, ap.ID, 1, ap.Pages)
	s.mustNotApprove(t, carolToken, ap.ID, ap.TextSHA256)
	// A request for the headers alone shows nothing.
	for n := 1; n <= ap.Pages; n++ {
		if code, _ := call(t, s.Server, carolToken, "HEAD", fmt.Sprintf("/v1/approvals/%s/pages/%d", ap.ID, n), ""); code != http.StatusOK {
			t.Fatalf("HEAD: %d", code)
		}
	}
	s.mustNotApprove(t, carolToken, ap.ID, ap.TextSHA256)
	// Neither a data plane nor a stranger reads pages.
	for _, bearer := range []string{planeToken, "", "nobody-0123456789012345"} {
		if code, _ := s.page(t, bearer, ap.ID, 1); code != http.StatusUnauthorized {
			t.Errorf("%q read a page: %d", bearer, code)
		}
	}
}

func TestAChangedTextCannotBeApproved(t *testing.T) {
	s, tok := startPaged(t)
	ap := s.approval(t, s.asked(t, tok, longMail("q3")).Approval)
	text := s.readPages(t, carolToken, ap.ID, 1, ap.Pages)
	for _, hash := range []string{
		"",
		shaHex(strings.Replace(text, marker, "and-keep-it", 1)),
		shaHex(text + "\n"),
		ap.ArgsSHA256,
		strings.ToUpper(ap.TextSHA256),
		ap.TextSHA256[:63],
	} {
		s.mustNotApprove(t, carolToken, ap.ID, hash)
	}
	// A call that differs by one word is another request, which the pages read
	// and the hash of this one do not cover.
	other := s.approval(t, s.asked(t, tok, longMail("q4")).Approval)
	if other.ID == ap.ID || other.TextSHA256 == ap.TextSHA256 {
		t.Fatalf("%+v", other)
	}
	s.mustNotApprove(t, carolToken, other.ID, ap.TextSHA256)
	s.readPages(t, carolToken, other.ID, 1, other.Pages)
	s.mustNotApprove(t, carolToken, other.ID, ap.TextSHA256)
}

func TestAReplayedHashCannotApprove(t *testing.T) {
	s, tok := startPaged(t)
	args := longMail("q3")
	first := s.approval(t, s.asked(t, tok, args).Approval)
	s.readPages(t, carolToken, first.ID, 1, first.Pages)
	if code, out := s.approveText(t, carolToken, first.ID, first.TextSHA256); code != http.StatusOK {
		t.Fatalf("%d %s", code, out)
	}
	if b := s.askForMail(t, tok, args); b.Effect != authz.Allow {
		t.Fatalf("%+v", b)
	}
	// The answer sent again.
	if code, _ := s.approveText(t, carolToken, first.ID, first.TextSHA256); code != http.StatusConflict {
		t.Errorf("a spent request was answered: %d", code)
	}
	// The same effect asked again has the same text and hash, and is a new
	// request: what was read for the last one does not approve it.
	second := s.approval(t, s.asked(t, tok, args).Approval)
	if second.ID == first.ID || second.TextSHA256 != first.TextSHA256 {
		t.Fatalf("%+v", second)
	}
	s.mustNotApprove(t, carolToken, second.ID, first.TextSHA256)
}

func TestEachOfAQuorumReadsEveryPage(t *testing.T) {
	s, tok := startPaged(t)
	twoApprovers(t, s)
	ap := s.approval(t, s.asked(t, tok, longMail("q3")).Approval)
	s.readPages(t, carolToken, ap.ID, 1, ap.Pages)
	if code, out := s.approveText(t, carolToken, ap.ID, ap.TextSHA256); code != http.StatusOK {
		t.Fatalf("%d %s", code, out)
	}
	if code, _ := s.approveText(t, daveToken, ap.ID, ap.TextSHA256); code < 400 {
		t.Fatalf("dave approved what dave was not shown: %d", code)
	}
	if got := s.approval(t, ap.ID); got.Status != store.ApprovalPending {
		t.Fatalf("%+v", got)
	}
	s.readPages(t, daveToken, ap.ID, 1, ap.Pages)
	if code, out := s.approveText(t, daveToken, ap.ID, ap.TextSHA256); code != http.StatusOK {
		t.Fatalf("%d %s", code, out)
	}
	if got := s.approval(t, ap.ID); got.Status != store.ApprovalApproved {
		t.Fatalf("%+v", got)
	}
}

func TestANoNeedsNoPages(t *testing.T) {
	s, tok := startPaged(t)
	a := s.asked(t, tok, longMail("q3"))
	if code, out := s.vote(t, carolToken, a.Approval, "deny", "too long to trust"); code != http.StatusOK {
		t.Fatalf("%d %s", code, out)
	}
	if b := s.askForMail(t, tok, longMail("q3")); b.Effect != authz.Deny || b.Step != authz.StepDenied {
		t.Fatalf("%+v", b)
	}
}

func TestAHashForAShortRequestIsRefused(t *testing.T) {
	s, tok := startPaged(t)
	a := s.asked(t, tok, outside)
	ap := s.approval(t, a.Approval)
	if ap.Pages != 0 || ap.TextSHA256 != "" || len(ap.Args) == 0 {
		t.Fatalf("a short call is shown as before: %+v", ap)
	}
	s.mustNotApprove(t, carolToken, ap.ID, shaHex(outside))
	if code, _ := s.page(t, carolToken, ap.ID, 1); code != http.StatusNotFound {
		t.Errorf("a page of a short request: %d", code)
	}
}

func TestPagesThatDoNotExist(t *testing.T) {
	s, tok := startPaged(t)
	ap := s.approval(t, s.asked(t, tok, longMail("q3")).Approval)
	for _, n := range []string{"0", "-1", fmt.Sprint(ap.Pages + 1), "x", "1e0", "99999999999999999999"} {
		if code, _ := call(t, s.Server, carolToken, "GET", "/v1/approvals/"+ap.ID+"/pages/"+n, ""); code != http.StatusNotFound {
			t.Errorf("page %s: %d", n, code)
		}
	}
	if code, _ := s.page(t, carolToken, "0000000000000000", 1); code != http.StatusNotFound {
		t.Errorf("no such request: %d", code)
	}
}

func TestWhatCannotBeShownInPagesIsRefused(t *testing.T) {
	s, tok := startPaged(t)
	big := strings.Repeat("x", maxApprovalArgs)
	for name, args := range map[string]string{
		"a secret":    fmt.Sprintf(`{"to":"x@other.com","body":%q,"smtp":{"password":"p"}}`, big),
		"too long":    `{"to":"x@other.com","body":"` + strings.Repeat("\u202e", maxApprovalText/5) + `"}`,
		"indentation": `{"to":"x@other.com","v":` + strings.Repeat("[", 60) + strings.Repeat("1,", 20000) + "1" + strings.Repeat("]", 60) + `}`,
	} {
		a := s.askForMail(t, tok, args)
		if a.Effect != authz.Deny || a.Step != authz.StepUnshowable || a.Approval != "" {
			t.Errorf("%s: %+v", name, a)
		}
	}
}

func TestIndentationIsCountedBeforeItIsWritten(t *testing.T) {
	// 400 KB of arguments that would indent to 24 MB of text.
	raw := []byte(strings.Repeat("[", 60) + strings.Repeat("1,", 200_000) + "1" + strings.Repeat("]", 60))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	text, hidden := renderText(raw)
	runtime.ReadMemStats(&after)
	if text != "" || len(hidden) != 1 {
		t.Fatalf("%d bytes, %v", len(text), hidden)
	}
	if used := after.TotalAlloc - before.TotalAlloc; used > 128<<20 {
		t.Errorf("refusing it took %d MB", used>>20)
	}
}

func TestInvisibleCharactersAreWrittenOut(t *testing.T) {
	s, tok := startPaged(t)
	// A tag character, a bidirectional override, a zero-width space, a
	// variation selector, a filler, a private-use character and a line
	// separator, none of which a person can see.
	hidden := "\U000E0041\u202e\u200b\ufe0f\u115f\ue000\u2028\u009b\x7f"
	body, _ := json.Marshal(map[string]string{"to": "x@other.com", "body": hidden + "\n<b>&" + strings.Repeat("y", maxApprovalArgs) + hidden})
	ap := s.approval(t, s.asked(t, tok, string(body)).Approval)
	text := s.readPages(t, carolToken, ap.ID, 1, ap.Pages)
	for _, r := range text {
		if r != '\n' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)) {
			t.Fatalf("%U reaches the approver", r)
		}
	}
	for _, want := range []string{`\udb40\udc41`, `\u202e`, `\u200b`, `\ufe0f`, `\u115f`, `\ue000`, `\u2028`, `\u009b`, `\u007f`, "<b>&"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %s", want)
		}
	}
	var shown, sent map[string]string
	if err := json.Unmarshal([]byte(text), &shown); err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(body, &sent)
	if shown["body"] != sent["body"] {
		t.Error("escaping changed the meaning")
	}
}

func TestAPageNeverSplitsACharacter(t *testing.T) {
	s, tok := startPaged(t)
	body, _ := json.Marshal(map[string]string{"to": "x@other.com", "body": strings.Repeat("é€😀", 9000)})
	ap := s.approval(t, s.asked(t, tok, string(body)).Approval)
	var all strings.Builder
	for n := 1; n <= ap.Pages; n++ {
		_, p := s.page(t, carolToken, ap.ID, n)
		if !utf8.ValidString(p.Text) || strings.ContainsRune(p.Text, utf8.RuneError) || len(p.Text) > maxPageBytes {
			t.Fatalf("page %d is broken", n)
		}
		all.WriteString(p.Text)
	}
	if shaHex(all.String()) != ap.TextSHA256 {
		t.Fatal("the pages are not the text")
	}
}

func TestTheTextIsStoredSealed(t *testing.T) {
	s, tok := startPaged(t)
	s.asked(t, tok, longMail("q3"))
	for _, path := range []string{s.db, s.db + "-wal"} {
		raw, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(marker)) || bytes.Contains(raw, []byte("an ordinary long letter")) {
			t.Errorf("%s holds the text in the clear", path)
		}
	}
}

func TestAStoredTextThatWasChangedIsNotShownOrApproved(t *testing.T) {
	for name, change := range map[string]string{
		"the sealed text":  `UPDATE approvals SET sealed = substr(sealed, 1, length(sealed) - 1) || X'00' WHERE id = ?`,
		"the text hash":    `UPDATE approvals SET text_sha = replace(text_sha, substr(text_sha, 1, 1), '0') || 'x' WHERE id = ?`,
		"the page count":   `UPDATE approvals SET pages = 1 WHERE id = ?`,
		"the call's agent": `UPDATE approvals SET agent = 'other-agent' WHERE id = ?`,
		"the call's tool":  `UPDATE approvals SET tool = 'read_email' WHERE id = ?`,
		"the call's hash":  `UPDATE approvals SET args_sha = 'x' WHERE id = ?`,
		"the text is gone": `UPDATE approvals SET sealed = NULL WHERE id = ?`,
	} {
		t.Run(name, func(t *testing.T) {
			s, tok := startPaged(t)
			ap := s.approval(t, s.asked(t, tok, longMail("q3")).Approval)
			s.readPages(t, carolToken, ap.ID, 1, ap.Pages)
			s.sql(t, change, ap.ID)
			if code, _ := s.page(t, carolToken, ap.ID, 1); code < 400 {
				t.Errorf("a changed text was shown: %d", code)
			}
			if code, out := s.approveText(t, carolToken, ap.ID, ap.TextSHA256); code < 400 {
				t.Errorf("approved: %d %s", code, out)
			}
		})
	}
}

func TestSpendingChecksTheTextThatWasApproved(t *testing.T) {
	s, tok := startPaged(t)
	ap := s.approval(t, s.asked(t, tok, longMail("q3")).Approval)
	s.readPages(t, carolToken, ap.ID, 1, ap.Pages)
	if code, out := s.approveText(t, carolToken, ap.ID, ap.TextSHA256); code != http.StatusOK {
		t.Fatalf("%d %s", code, out)
	}
	// Someone who can write the database points the approval at another call.
	other := longMail("send it all")
	s.sql(t, `UPDATE approvals SET args_sha = ? WHERE id = ?`, argsHash([]byte(other)), ap.ID)
	if b := s.askForMail(t, tok, other); b.Effect == authz.Allow {
		t.Fatalf("a call nobody read was allowed: %+v", b)
	}
}

func TestTheSealedTextGoesWhenTheRequestIsOver(t *testing.T) {
	s, tok := startPaged(t)
	sealed := func(id string) int {
		t.Helper()
		db, err := sql.Open("sqlite", s.db+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var n int
		if err := db.QueryRow(`SELECT ifnull(length(sealed), 0) FROM approvals WHERE id = ?`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	used := s.approval(t, s.asked(t, tok, longMail("used")).Approval)
	denied := s.approval(t, s.asked(t, tok, longMail("denied")).Approval)
	lapsed := s.approval(t, s.asked(t, tok, longMail("lapsed")).Approval)
	for _, id := range []string{used.ID, denied.ID, lapsed.ID} {
		if sealed(id) == 0 {
			t.Fatalf("%s keeps no text", id)
		}
	}
	s.readPages(t, carolToken, used.ID, 1, used.Pages)
	s.approveText(t, carolToken, used.ID, used.TextSHA256)
	s.askForMail(t, tok, longMail("used"))
	s.vote(t, carolToken, denied.ID, "deny", "")
	for _, id := range []string{used.ID, denied.ID} {
		if n := sealed(id); n != 0 {
			t.Errorf("%s still keeps %d bytes", id, n)
		}
		if code, _ := s.page(t, carolToken, id, 1); code != http.StatusConflict {
			t.Errorf("a page of a finished request: %d", code)
		}
	}
	s.advance(2 * time.Hour)
	if code, _ := s.page(t, carolToken, lapsed.ID, 1); code != http.StatusConflict {
		t.Errorf("a page of a lapsed request: %d", code)
	}
	if code, _ := s.approveText(t, carolToken, lapsed.ID, lapsed.TextSHA256); code != http.StatusConflict {
		t.Errorf("a lapsed request was approved: %d", code)
	}
	if err := s.srv.Tidy(); err != nil {
		t.Fatal(err)
	}
	if n := sealed(lapsed.ID); n != 0 {
		t.Errorf("a lapsed request still keeps %d bytes", n)
	}
}
