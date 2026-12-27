package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Vasant18/veil/controlplane/seal"
	"github.com/Vasant18/veil/controlplane/store"
)

// A call too long to show in one piece is rendered as indented text, sealed,
// and read in pages. Its approval is for the SHA-256 of the whole text.
const (
	maxPageBytes    = 32 << 10
	maxApprovalText = 1 << 20
)

// SetSealer lets the control plane keep long calls, sealed, to be read in
// pages. Without it a call too long to show is refused.
func (s *Server) SetSealer(sl *seal.Sealer) { s.sealer = sl }

// renderText is the whole of a call's arguments as an approver reads them:
// indented JSON in which every character that cannot be seen is written as an
// escape. The same arguments always give the same text. What cannot be shown
// is listed, and then there is no text.
func renderText(raw []byte) (string, []string) {
	if !utf8.Valid(raw) {
		return "", []string{"the arguments are not UTF-8"}
	}
	v, hidden := hideSecrets(raw)
	if len(hidden) > 0 {
		return "", hidden
	}
	tooLong := []string{fmt.Sprintf("the arguments come to more than %d bytes of text", maxApprovalText)}
	// Deeply nested values make indentation out of all proportion to their
	// size, so it is counted before any of it is written.
	if indentBytes(v, 0, maxApprovalText) > maxApprovalText {
		return "", tooLong
	}
	var out strings.Builder
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return "", []string{"the arguments cannot be written out"}
	}
	var b strings.Builder
	for _, r := range strings.TrimSuffix(out.String(), "\n") {
		switch {
		case r == '\n' || !unseen(r):
			b.WriteRune(r)
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&b, "\\u%04x\\u%04x", hi, lo)
		default:
			fmt.Fprintf(&b, "\\u%04x", r)
		}
		if b.Len() > maxApprovalText {
			return "", tooLong
		}
	}
	return b.String(), nil
}

// unseen reports whether a person could miss a character: controls, format and
// direction characters, spaces other than the plain one, private-use and
// unassigned code points, variation selectors and fillers.
func unseen(r rune) bool {
	return !unicode.IsPrint(r) || unicode.In(r, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}

// indentBytes counts the indentation of v's text, stopping once over limit.
func indentBytes(v any, depth, limit int) int {
	var children []any
	switch t := v.(type) {
	case map[string]any:
		for _, x := range t {
			children = append(children, x)
		}
	case []any:
		children = t
	}
	if len(children) == 0 {
		return 0
	}
	n := 2*depth + len(children)*2*(depth+1)
	for _, x := range children {
		if n > limit {
			break
		}
		n += indentBytes(x, depth+1, limit-n)
	}
	return n
}

// paginate cuts a text into pages of at most maxPageBytes, at the end of a line
// where there is one in the second half of the page, and never inside a
// character. The pages together are the text.
func paginate(text string) []string {
	var pages []string
	for len(text) > maxPageBytes {
		cut := strings.LastIndexByte(text[:maxPageBytes], '\n') + 1
		if cut <= maxPageBytes/2 {
			cut = maxPageBytes
			for !utf8.RuneStart(text[cut]) {
				cut--
			}
		}
		pages = append(pages, text[:cut])
		text = text[cut:]
	}
	return append(pages, text)
}

func textHash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// textBinding ties a sealed text to its request: moved to another row, or with
// the row's call or page count changed, it does not open.
func textBinding(a *store.Approval) []byte {
	b, _ := json.Marshal([]any{a.ID, a.Agent, a.Plane, a.Server, a.Tool, a.ArgsSHA256, a.TextSHA256, a.Pages})
	return b
}

// pagesOf opens a request's sealed text, checks it is the text the request
// names, and cuts it into its pages.
func (s *Server) pagesOf(ctx context.Context, a *store.Approval) ([]string, error) {
	sealed, err := s.store.Sealed(ctx, a.ID)
	if err != nil {
		return nil, err
	}
	gone := unreadable(a.ID)
	if s.sealer == nil || len(sealed) == 0 {
		return nil, gone
	}
	text, err := s.sealer.Open(sealed, textBinding(a))
	if err != nil {
		return nil, fmt.Errorf("%w (%v)", gone, err)
	}
	pages := paginate(string(text))
	if textHash(string(text)) != a.TextSHA256 || len(pages) != a.Pages {
		return nil, gone
	}
	return pages, nil
}

// unreadable is the conflict for a request whose text is gone or not the one
// it names.
type unreadable string

func (u unreadable) Error() string        { return "the text of approval " + string(u) + " cannot be read" }
func (u unreadable) Is(target error) bool { return target == store.ErrConflict }

type pageView struct {
	ID         string   `json:"id"`
	Page       int      `json:"page"`
	Pages      int      `json:"pages"`
	TextSHA256 string   `json:"text_sha256"`
	Text       string   `json:"text"`
	Untrusted  []string `json:"untrusted"`
}

// getApprovalPage gives one page of a long request. A page given to an approver
// is recorded as shown to them; the admin may read, and it counts for nobody.
func (s *Server) getApprovalPage(w http.ResponseWriter, r *http.Request) {
	ctx, now := r.Context(), s.now()
	a, err := s.store.Approval(ctx, r.PathValue("id"), now)
	if err != nil {
		storeError(w, err)
		return
	}
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || n < 1 || n > a.Pages {
		storeError(w, fmt.Errorf("approval %s has no such page: %w", a.ID, store.ErrNotFound))
		return
	}
	if a.Status != store.ApprovalPending && a.Status != store.ApprovalApproved {
		fail(w, http.StatusConflict, fmt.Sprintf("approval %s is %s and its text is not kept", a.ID, a.Status))
		return
	}
	pages, err := s.pagesOf(ctx, a)
	if errors.Is(err, store.ErrConflict) {
		log.Printf("veilcp: page of approval %s: %v", a.ID, err)
	}
	if err != nil {
		storeError(w, err)
		return
	}
	// HEAD reaches here too, and shows nothing.
	if who := s.approver(r); who != "" && r.Method == http.MethodGet && a.Status == store.ApprovalPending {
		if err := s.store.ShowPage(ctx, a.ID, who, n, now); err != nil {
			storeError(w, err)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, pageView{ID: a.ID, Page: n, Pages: a.Pages, TextSHA256: a.TextSHA256, Text: pages[n-1], Untrusted: []string{"text"}})
}
