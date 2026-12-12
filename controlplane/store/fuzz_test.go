package store

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func FuzzAudit(f *testing.F) {
	f.Add(`{"action":"forwarded"}`)
	f.Add(`{"kind":"mcp","action":"blocked","tool":"x"}`)
	f.Add("{\"action\":\"a\",\"x\":\"\xff\"}")
	f.Add(`{"action":"a" , "n": [1, {"b": null}] }`)
	s, err := Open(filepath.Join(f.TempDir(), "cp.db"))
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { s.Close() })
	f.Fuzz(func(t *testing.T, line string) {
		ctx := context.Background()
		stored, _, err := s.AddAudit(ctx, "p", [][]byte{[]byte(line)})
		if err != nil {
			t.Fatal(err)
		}
		if stored == 0 {
			return
		}
		got, err := s.Audit(ctx, Query{Limit: 1})
		if err != nil || len(got) != 1 {
			t.Fatalf("stored but not read back: %v", err)
		}
		out := string(got[0])
		if !utf8.ValidString(out) || !json.Valid(got[0]) {
			t.Fatalf("stored a line that is not UTF-8 JSON: %q", out)
		}
		if strings.IndexFunc(out, unicode.IsControl) >= 0 {
			t.Fatalf("a control character was stored raw: %q", out)
		}
	})
}
