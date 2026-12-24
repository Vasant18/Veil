// Package decisions is the control plane's record of what it decided and who
// changed what: a chain of records, each holding the hash of the one before,
// with checkpoints signed by the issuer key. A record altered or removed
// breaks the chain after it; a chain rewritten from some record on is caught
// by the next checkpoint that was signed before the rewrite.
package decisions

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	"github.com/Vasant18/veil/controlplane/token"
)

const (
	// Genesis is the hash before the first record.
	Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

	checkpointDomain = "veil decision checkpoint v1\x00"
	recordDomain     = "veil decision record v1\x00"
)

// Record is one entry. Body is JSON text, kept as the exact bytes that were
// hashed: a record re-encoded in transit would no longer match its hash.
type Record struct {
	Seq    int64  `json:"seq"`
	Prev   string `json:"prev"`
	TimeMs int64  `json:"time_ms"`
	Kind   string `json:"kind"`
	Body   string `json:"body"`
	Hash   string `json:"hash"`
}

// Checkpoint is a signed statement of where the chain stood.
type Checkpoint struct {
	Seq       int64  `json:"seq"`
	Head      string `json:"head"`
	TimeMs    int64  `json:"time_ms"`
	KID       string `json:"kid"`
	Signature string `json:"signature"`
}

// Hash is the hash of a record's content and its place in the chain.
func Hash(seq int64, prev string, timeMs int64, kind, body string) string {
	h := sha256.New()
	h.Write([]byte(recordDomain))
	for _, f := range []string{strconv.FormatInt(seq, 10), prev, strconv.FormatInt(timeMs, 10), kind} {
		h.Write([]byte(f))
		h.Write([]byte{'\n'})
	}
	h.Write([]byte(body))
	return hex.EncodeToString(h.Sum(nil))
}

// Next is the record that follows prev in the chain. prev is nil for the
// first.
func Next(prev *Record, timeMs int64, kind, body string) Record {
	r := Record{Seq: 1, Prev: Genesis, TimeMs: timeMs, Kind: kind, Body: body}
	if prev != nil {
		r.Seq, r.Prev = prev.Seq+1, prev.Hash
	}
	r.Hash = Hash(r.Seq, r.Prev, r.TimeMs, r.Kind, r.Body)
	return r
}

// CheckpointMessage is what an issuer key signs for a checkpoint.
func CheckpointMessage(seq int64, head string, timeMs int64) []byte {
	return []byte(strconv.FormatInt(seq, 10) + "\n" + head + "\n" + strconv.FormatInt(timeMs, 10))
}

// CheckpointDomain is the domain a checkpoint's signature is made under.
func CheckpointDomain() string { return checkpointDomain }

// KeySet finds an issuer public key by its id.
type KeySet map[string]ed25519.PublicKey

// Verify checks a stretch of the chain. records must be consecutive; if they
// do not start at 1, prev is the hash of the record before the first. It
// checks every hash and link, and every checkpoint that falls in or after the
// stretch against the records it names. A checkpoint past the end of the
// records means they were cut short, when atEnd says the records run to the
// head.
func Verify(records []Record, prev string, checkpoints []Checkpoint, keys KeySet, atEnd bool) error {
	// With no link given the stretch claims to be the whole log from its
	// start, and then it starts at the first record, linked to the genesis
	// value: a log with its beginning dropped does not pass for one.
	fromStart := prev == ""
	if fromStart && len(records) > 0 && (records[0].Seq != 1 || records[0].Prev != Genesis) {
		return fmt.Errorf("the log does not start at its first record: it begins at record %d", records[0].Seq)
	}
	if len(records) > 0 && records[0].Seq == 1 {
		prev = Genesis
	}
	byseq := map[int64]string{}
	for i, r := range records {
		if i > 0 && r.Seq != records[i-1].Seq+1 {
			return fmt.Errorf("record %d follows record %d: records are missing", r.Seq, records[i-1].Seq)
		}
		if r.Prev != prev {
			return fmt.Errorf("record %d does not follow the record before it: its link is %.12s, expected %.12s", r.Seq, r.Prev, prev)
		}
		if want := Hash(r.Seq, r.Prev, r.TimeMs, r.Kind, r.Body); r.Hash != want {
			return fmt.Errorf("record %d was altered: its hash is %.12s, its content hashes to %.12s", r.Seq, r.Hash, want)
		}
		prev = r.Hash
		byseq[r.Seq] = r.Hash
	}
	var last int64
	if len(records) > 0 {
		last = records[len(records)-1].Seq
	}
	var lastCP int64
	for _, c := range checkpoints {
		if c.Seq <= lastCP {
			return fmt.Errorf("checkpoint %d is out of order", c.Seq)
		}
		lastCP = c.Seq
		pub, ok := keys[c.KID]
		sig, err := base64.StdEncoding.DecodeString(c.Signature)
		if !ok || err != nil || !ed25519.Verify(pub, append([]byte(checkpointDomain), CheckpointMessage(c.Seq, c.Head, c.TimeMs)...), sig) {
			return fmt.Errorf("checkpoint %d is not signed by an issuer key", c.Seq)
		}
		h, ok := byseq[c.Seq]
		if ok && h != c.Head {
			return fmt.Errorf("record %d does not match the checkpoint signed for it: the log was rewritten from there", c.Seq)
		}
		if atEnd && c.Seq > last {
			return fmt.Errorf("checkpoint %d is signed but the log ends at record %d: the log was cut short", c.Seq, last)
		}
		if !ok && fromStart && atEnd {
			return fmt.Errorf("checkpoint %d names a record the log does not have", c.Seq)
		}
	}
	return nil
}

// Keys reads issuer public keys, as GET /v1/agent/keys lists them.
func Keys(list []token.PublicKey) (KeySet, error) {
	ks := KeySet{}
	for _, k := range list {
		raw, err := base64.StdEncoding.DecodeString(k.Public)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("an issuer key is not a 32-byte base64")
		}
		ks[k.KID] = ed25519.PublicKey(raw)
	}
	return ks, nil
}
