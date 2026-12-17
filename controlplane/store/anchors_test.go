package store

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func hash(c string) string { return strings.Repeat(c, 64) }

func TestAnchorsKeepTheFirstWord(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	rec := hash("a")
	for _, a := range []Anchor{{rec, 1, rec, "f00d", "", 0}, {rec, 2, hash("b"), "f00d", "", 0}, {rec, 5, hash("c"), "f00d", "", 0}} {
		if added, err := s.AddAnchor(ctx, "laptop", a); err != nil || !added {
			t.Fatalf("%+v: added %v, %v", a, added, err)
		}
	}
	// The same again is fine, and not new.
	if added, err := s.AddAnchor(ctx, "laptop", Anchor{Record: rec, Seq: 2, Head: hash("b"), Name: "f00d"}); err != nil || added {
		t.Fatalf("again: %v %v", added, err)
	}
	// Another hash for a record already anchored is a rewritten history.
	if _, err := s.AddAnchor(ctx, "laptop", Anchor{Record: rec, Seq: 2, Head: hash("d"), Name: "f00d"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a rewrite: %v", err)
	}
	// Another plane anchoring the same record, a rewritten history and
	// all, keeps its own copy and leaves this one as it was.
	for _, a := range []Anchor{{rec, 1, rec, "beef", "", 0}, {rec, 2, hash("d"), "beef", "", 0}, {rec, 5, hash("e"), "beef", "", 0}} {
		if _, err := s.AddAnchor(ctx, "ci", a); err != nil {
			t.Fatalf("another plane's own copy: %v", err)
		}
	}
	// Nor move it under another name.
	if _, err := s.AddAnchor(ctx, "laptop", Anchor{Record: rec, Seq: 6, Head: hash("e"), Name: "beef"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("another name: %v", err)
	}
	as, err := s.Anchors(ctx, "laptop", rec)
	if err != nil || len(as) != 3 || as[1].Head != hash("b") || as[2].Seq != 5 || as[0].Plane != "laptop" || as[0].Name != "f00d" {
		t.Fatalf("%+v %v", as, err)
	}
	if all, _ := s.Anchors(ctx, "", rec); len(all) != 6 {
		t.Fatalf("every plane's: %+v", all)
	}
	// A second history under the same name shows up beside the first.
	other := hash("9")
	s.AddAnchor(ctx, "laptop", Anchor{Record: other, Seq: 1, Head: other, Name: "f00d"})
	hs, err := s.Histories(ctx, "laptop", "f00d")
	if err != nil || len(hs) != 2 || hs[0].Record != rec || hs[0].Seq != 5 || hs[1].Record != other {
		t.Fatalf("histories %+v %v", hs, err)
	}
	if hs, _ := s.Histories(ctx, "ci", "f00d"); len(hs) != 0 {
		t.Fatal("another plane saw the histories")
	}
	if hs, _ := s.Histories(ctx, "ci", "beef"); len(hs) != 1 || hs[0].Seq != 5 || hs[0].Head != hash("e") {
		t.Fatalf("the other plane's own history: %+v", hs)
	}
}

func TestAnchorsMustBeAnchors(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	for _, a := range []Anchor{
		{Record: "short", Seq: 1, Head: "short", Name: "f00d"},
		{Record: hash("A"), Seq: 1, Head: hash("A"), Name: "f00d"},
		{Record: hash("a"), Seq: 0, Head: hash("a"), Name: "f00d"},
		{Record: hash("a"), Seq: 1, Head: hash("b"), Name: "f00d"}, // record 1 is the record's name
		{Record: hash("a"), Seq: 1, Head: hash("a"), Name: "Not Hex"},
	} {
		if _, err := s.AddAnchor(ctx, "laptop", a); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", a, err)
		}
	}
}
