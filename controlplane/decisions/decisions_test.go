package decisions

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/Vasant18/veil/controlplane/token"
)

type issuer struct {
	kid  string
	priv ed25519.PrivateKey
}

func newIssuer() (issuer, KeySet) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	kid := token.KeyID(pub)
	return issuer{kid, priv}, KeySet{kid: pub}
}

func (i issuer) checkpoint(r Record, at int64) Checkpoint {
	sig := ed25519.Sign(i.priv, append([]byte(CheckpointDomain()), CheckpointMessage(r.Seq, r.Hash, at)...))
	return Checkpoint{Seq: r.Seq, Head: r.Hash, TimeMs: at, KID: i.kid, Signature: base64.StdEncoding.EncodeToString(sig)}
}

func chain(n int) []Record {
	var out []Record
	var prev *Record
	for i := 1; i <= n; i++ {
		r := Next(prev, int64(1000+i), "decision", fmt.Sprintf(`{"n":%d}`, i))
		out = append(out, r)
		prev = &out[len(out)-1]
	}
	return out
}

func TestAChainVerifiesFromTheStartAndFromTheMiddle(t *testing.T) {
	recs := chain(10)
	if recs[0].Prev != Genesis || recs[0].Seq != 1 {
		t.Fatalf("%+v", recs[0])
	}
	if err := Verify(recs, "", nil, nil, true); err != nil {
		t.Fatal(err)
	}
	if err := Verify(recs[4:], recs[3].Hash, nil, nil, true); err != nil {
		t.Errorf("a stretch from the middle: %v", err)
	}
	if err := Verify(recs[4:], Genesis, nil, nil, true); err == nil {
		t.Error("a stretch with the wrong link before it")
	}
	if err := Verify(nil, "", nil, nil, true); err != nil {
		t.Errorf("an empty chain: %v", err)
	}
}

func TestEveryAlterationBreaksTheChain(t *testing.T) {
	for name, mod := range map[string]func([]Record) []Record{
		"a body changed":      func(r []Record) []Record { r[4].Body = `{"n":99}`; return r },
		"a kind changed":      func(r []Record) []Record { r[4].Kind = "agent.add"; return r },
		"a time changed":      func(r []Record) []Record { r[4].TimeMs++; return r },
		"a number changed":    func(r []Record) []Record { r[4].Seq = 55; return r },
		"a hash changed":      func(r []Record) []Record { r[4].Hash = r[3].Hash; return r },
		"a link changed":      func(r []Record) []Record { r[4].Prev = Genesis; return r },
		"a record removed":    func(r []Record) []Record { return append(r[:4:4], r[5:]...) },
		"two swapped":         func(r []Record) []Record { r[4], r[5] = r[5], r[4]; return r },
		"one repeated":        func(r []Record) []Record { return append(r[:5:5], r[4:]...) },
		"the first removed":   func(r []Record) []Record { return r[1:] },
		"a field joined over": func(r []Record) []Record { r[4].Kind, r[4].Body = "decision{", `"n":5}`; return r },
	} {
		recs := mod(chain(10))
		if err := Verify(recs, "", nil, nil, true); err == nil {
			t.Errorf("%s: the chain still verifies", name)
		}
	}
}

func TestForgedRecordsThatLinkAreStillCaught(t *testing.T) {
	// A number skipped, with the hash and link rebuilt to fit.
	recs := chain(6)
	jump := Record{Seq: 8, Prev: recs[4].Hash, TimeMs: 1, Kind: "decision", Body: "{}"}
	jump.Hash = Hash(jump.Seq, jump.Prev, jump.TimeMs, jump.Kind, jump.Body)
	if err := Verify(append(recs[:5:5], jump), "", nil, nil, true); err == nil {
		t.Error("a record that skips numbers verifies")
	}
	// A record taken from another chain and given this chain's link: its own
	// hash still holds only if the hash leaves the link out.
	other := make([]Record, 0, 6)
	var prev *Record
	for i := 1; i <= 6; i++ {
		other = append(other, Next(prev, int64(2000+i), "decision", fmt.Sprintf(`{"other":%d}`, i)))
		prev = &other[len(other)-1]
	}
	spliced := other[4]
	spliced.Prev = recs[3].Hash
	if err := Verify(append(recs[:4:4], spliced), "", nil, nil, true); err == nil {
		t.Error("a record spliced from another chain verifies")
	}
}

// relinked is the log from record from on, as a control plane that dropped
// the start of it would serve it: relinked to start from nothing, and every
// hash recomputed so the chain holds together.
func relinked(recs []Record, from int, prev string) []Record {
	out := make([]Record, 0, len(recs)-from)
	for _, r := range recs[from:] {
		r.Prev = prev
		r.Hash = Hash(r.Seq, r.Prev, r.TimeMs, r.Kind, r.Body)
		prev = r.Hash
		out = append(out, r)
	}
	return out
}

func TestALogWithItsStartDroppedDoesNotPassForTheWholeLog(t *testing.T) {
	iss, keys := newIssuer()
	recs := chain(10)
	cps := []Checkpoint{iss.checkpoint(recs[2], 3000), iss.checkpoint(recs[9], 9000)}
	for name, stretch := range map[string][]Record{
		"relinked to nothing":     relinked(recs, 4, ""),
		"relinked to the genesis": relinked(recs, 4, Genesis),
	} {
		if err := Verify(stretch, "", nil, nil, true); err == nil || !strings.Contains(err.Error(), "does not start at its first record") {
			t.Errorf("%s: %v", name, err)
		}
		// And with checkpoints, one of which names a record that was dropped.
		if err := Verify(stretch, "", cps, keys, true); err == nil {
			t.Errorf("%s with checkpoints: still verifies", name)
		}
	}
	// A first record numbered 1 whose link is not the genesis value is no start either.
	bad := chain(3)
	bad[0].Prev = "ab"
	bad[0].Hash = Hash(bad[0].Seq, bad[0].Prev, bad[0].TimeMs, bad[0].Kind, bad[0].Body)
	if err := Verify(relinked(bad, 0, "ab"), "", nil, nil, true); err == nil {
		t.Error("a first record that is not linked to the genesis verifies")
	}
	// A page from the middle, given the link before it, is still fine.
	if err := Verify(recs[4:], recs[3].Hash, cps[1:], keys, true); err != nil {
		t.Errorf("a stretch from the middle: %v", err)
	}
	// A checkpoint that names a record the whole log does not have.
	if err := Verify(recs, "", []Checkpoint{iss.checkpoint(Record{Seq: 0, Hash: recs[0].Hash}, 1)}, keys, true); err == nil {
		t.Error("a checkpoint for record 0")
	}
}

func TestARewrittenTailIsCaughtByACheckpointSignedBeforeIt(t *testing.T) {
	iss, keys := newIssuer()
	recs := chain(10)
	cps := []Checkpoint{iss.checkpoint(recs[4], 5000), iss.checkpoint(recs[9], 9000)}
	if err := Verify(recs, "", cps, keys, true); err != nil {
		t.Fatal(err)
	}
	// Records 4 to 10 rewritten, and their hashes recomputed so the chain links.
	forged := chain(10)
	prev := &forged[2]
	for i := 3; i < 10; i++ {
		forged[i] = Next(prev, int64(1000+i+1), "decision", `{"n":"forged"}`)
		prev = &forged[i]
	}
	if err := Verify(forged, "", nil, nil, true); err != nil {
		t.Fatalf("the forgery should link on its own: %v", err)
	}
	err := Verify(forged, "", cps, keys, true)
	if err == nil || !strings.Contains(err.Error(), "rewritten") {
		t.Errorf("a rewritten tail: %v", err)
	}
	// Past the last checkpoint a rewrite is not yet caught: what the interval
	// between checkpoints costs.
	tail := chain(10)
	tail[9] = Next(&tail[8], 1010, "decision", `{"n":"late"}`)
	if err := Verify(tail, "", cps[:1], keys, true); err != nil {
		t.Errorf("a rewrite after the last checkpoint: %v", err)
	}
}

func TestACutLogIsCaughtByACheckpointBeyondIt(t *testing.T) {
	iss, keys := newIssuer()
	recs := chain(10)
	cps := []Checkpoint{iss.checkpoint(recs[9], 9000)}
	err := Verify(recs[:7], "", cps, keys, true)
	if err == nil || !strings.Contains(err.Error(), "cut short") {
		t.Errorf("a cut log: %v", err)
	}
	// A page that is not the end of the log is not cut.
	if err := Verify(recs[:7], "", cps, keys, false); err != nil {
		t.Errorf("a page: %v", err)
	}
}

func TestOnlyAnIssuerKeyMakesACheckpoint(t *testing.T) {
	iss, keys := newIssuer()
	other, _ := newIssuer()
	recs := chain(5)
	good := iss.checkpoint(recs[4], 1)
	for name, cp := range map[string]Checkpoint{
		"another key's": other.checkpoint(recs[4], 1),
		"a changed head": func() Checkpoint {
			c := good
			c.Head = recs[3].Hash
			return c
		}(),
		"a changed time": func() Checkpoint { c := good; c.TimeMs++; return c }(),
		"a changed seq":  func() Checkpoint { c := good; c.Seq = 4; return c }(),
		"no signature":   func() Checkpoint { c := good; c.Signature = ""; return c }(),
		"unknown key":    func() Checkpoint { c := good; c.KID = "ffffffffffffffff"; return c }(),
		"a token's signature": func() Checkpoint {
			c := good
			sig := ed25519.Sign(iss.priv, append([]byte("veil agent token v1\x00"), CheckpointMessage(c.Seq, c.Head, c.TimeMs)...))
			c.Signature = base64.StdEncoding.EncodeToString(sig)
			return c
		}(),
	} {
		if err := Verify(recs, "", []Checkpoint{cp}, keys, true); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := Verify(recs, "", []Checkpoint{good, good}, keys, true); err == nil {
		t.Error("a checkpoint twice")
	}
	if err := Verify(recs, "", []Checkpoint{iss.checkpoint(recs[4], 1), iss.checkpoint(recs[2], 1)}, keys, true); err == nil {
		t.Error("checkpoints out of order")
	}
}

func TestIssuerKeysAreReadFromWhatTheControlPlanePublishes(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	ks, err := Keys([]token.PublicKey{{KID: token.KeyID(pub), Public: base64.StdEncoding.EncodeToString(pub)}})
	if err != nil || len(ks) != 1 {
		t.Fatalf("%v %v", err, ks)
	}
	if _, err := Keys([]token.PublicKey{{KID: "x", Public: "AAAA"}}); err == nil {
		t.Error("a short key")
	}
}

func FuzzVerify(f *testing.F) {
	f.Add("decision", `{"a":1}`, int64(5), "x")
	f.Fuzz(func(t *testing.T, kind, body string, at int64, prev string) {
		r := Next(nil, at, kind, body)
		if err := Verify([]Record{r}, prev, nil, nil, true); err != nil {
			t.Fatalf("a record made by Next does not verify: %v", err)
		}
		r.Body += "x"
		if Verify([]Record{r}, prev, nil, nil, true) == nil {
			t.Fatal("an altered record verifies")
		}
	})
}
