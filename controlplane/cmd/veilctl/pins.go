package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Vasant18/veil/controlplane/decisions"
	"github.com/Vasant18/veil/controlplane/token"
)

// The log is checked against keys the operator pinned here, and against the
// newest checkpoint this machine has already seen. Neither comes from the
// control plane being checked: a control plane that rewrote its log could
// serve keys of its own that make the rewrite verify.
//
//	VEILCTL_STATE        a directory, default ~/.veilctl
//	VEILCTL_ISSUER_KEYS  the pinned keys' file, default STATE/issuer-keys
//
// keyID names an issuer key in the protocol: 64 bits of a hash, enough to find
// a key and not enough to trust one. A test can make two keys share one.
var keyID = func(pub []byte) string { return token.KeyID(ed25519.PublicKey(pub)) }

// fingerprint is the whole SHA-256 of a public key, what an operator compares
// before trusting it.
func fingerprint(pub []byte) string {
	sum := sha256.Sum256(pub)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// grouped writes a fingerprint in eight groups of eight, to read aloud or
// compare by eye.
func grouped(fp string) string {
	var parts []string
	for i := 0; i < len(fp); i += 8 {
		parts = append(parts, fp[i:i+8])
	}
	return strings.Join(parts, " ")
}

// normalFingerprint reads a fingerprint as typed, with or without the
// grouping, and says whether it is a whole one.
func normalFingerprint(s string) (string, bool) {
	s = strings.ToUpper(strings.NewReplacer(" ", "", ":", "", "-", "").Replace(s))
	raw, err := hex.DecodeString(s)
	return s, err == nil && len(raw) == sha256.Size
}

func stateDir() (string, error) {
	if d := os.Getenv("VEILCTL_STATE"); d != "" {
		return d, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("set VEILCTL_STATE: there is no home directory to keep what veilctl has pinned")
	}
	return filepath.Join(home, ".veilctl"), nil
}

func pinsPath() (string, error) {
	if p := os.Getenv("VEILCTL_ISSUER_KEYS"); p != "" {
		return p, nil
	}
	d, err := stateDir()
	return filepath.Join(d, "issuer-keys"), err
}

// writeFile replaces a state file whole, readable by this user only.
func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".veilctl-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// loadPins reads the pinned keys: one "KID BASE64-PUBLIC-KEY" a line.
func loadPins() ([]token.PublicKey, error) {
	path, err := pinsPath()
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no issuer key is pinned (%s): read their fingerprints with `veilctl issuer pin`, compare them with a record the control plane cannot change, then `veilctl issuer pin -confirm FINGERPRINT`", path)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []token.PublicKey
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kid, pub, ok := strings.Cut(line, " ")
		if !ok {
			return nil, fmt.Errorf("%s: a line that is not \"KEY_ID PUBLIC_KEY\"", path)
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pub))
		if err != nil || len(raw) != ed25519.PublicKeySize || keyID(raw) != kid {
			return nil, fmt.Errorf("%s: key %s is not a public key with that id", path, clean(kid))
		}
		for _, k := range out {
			if k.KID == kid {
				return nil, fmt.Errorf("%s: two pinned keys share the id %s", path, clean(kid))
			}
		}
		out = append(out, token.PublicKey{KID: kid, Public: strings.TrimSpace(pub)})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s has no keys in it", path)
	}
	return out, sc.Err()
}

func (c *client) servedKeys() ([]token.PublicKey, error) {
	body, err := c.do("GET", "/v1/agent/keys", nil)
	if err != nil {
		return nil, err
	}
	var keys []token.PublicKey
	return keys, json.Unmarshal(body, &keys)
}

// issuerPin is `veilctl issuer pin [-confirm FINGERPRINT,...]`. It shows the
// keys the control plane serves, each with the whole SHA-256 of its public
// key, and pins only the ones whose fingerprints the operator types, which
// makes them read the fingerprints; nothing is pinned silently. The key id
// the protocol uses is 64 bits and is not accepted.
func issuerPin(c *client, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("issuer pin", flag.ContinueOnError)
	confirm := fs.String("confirm", "", "the SHA-256 fingerprints of the keys to trust, comma separated")
	if err := fs.Parse(args); err != nil {
		return err
	}
	served, err := c.servedKeys()
	if err != nil {
		return err
	}
	prints := map[string]token.PublicKey{}
	var order []string
	for _, k := range served {
		raw, err := base64.StdEncoding.DecodeString(k.Public)
		if err != nil || len(raw) != ed25519.PublicKeySize || keyID(raw) != k.KID {
			return fmt.Errorf("the control plane served a key that does not match its id (%s)", clean(k.KID))
		}
		fp := fingerprint(raw)
		prints[fp] = k
		order = append(order, fp)
	}
	if *confirm == "" {
		fmt.Fprintln(out, "The control plane serves these issuer keys:")
		for _, fp := range order {
			whole(out, fmt.Sprintf("  %s  %s", clean(prints[fp].KID), grouped(fp)))
		}
		fmt.Fprintln(out, "Compare the fingerprints with a record the control plane cannot change, then trust them with:")
		fmt.Fprintln(out, "  veilctl issuer pin -confirm FINGERPRINT[,FINGERPRINT...]")
		return nil
	}
	want := map[string]bool{}
	for _, f := range strings.Split(*confirm, ",") {
		fp, ok := normalFingerprint(f)
		if !ok {
			return fmt.Errorf("%q is not a whole SHA-256 fingerprint (64 hex digits); the short key id is not enough to trust a key", clean(strings.TrimSpace(f)))
		}
		want[fp] = true
	}
	have, err := loadPins()
	if err != nil && !strings.HasPrefix(err.Error(), "no issuer key is pinned") {
		return err
	}
	pinned := map[string]token.PublicKey{}
	for _, k := range have {
		raw, _ := base64.StdEncoding.DecodeString(k.Public)
		pinned[fingerprint(raw)] = k
	}
	for fp := range want {
		k, ok := prints[fp]
		if !ok {
			return fmt.Errorf("the control plane does not serve a key with fingerprint %s; nothing was pinned", grouped(fp))
		}
		pinned[fp] = k
	}
	kids := map[string]bool{}
	for _, k := range pinned {
		if kids[k.KID] {
			return fmt.Errorf("two keys share the id %s; nothing was pinned", clean(k.KID))
		}
		kids[k.KID] = true
	}
	fps := make([]string, 0, len(pinned))
	for fp := range pinned {
		fps = append(fps, fp)
	}
	sort.Strings(fps)
	var b strings.Builder
	for _, fp := range fps {
		fmt.Fprintf(&b, "%s %s\n", pinned[fp].KID, pinned[fp].Public)
	}
	path, err := pinsPath()
	if err != nil {
		return err
	}
	if err := writeFile(path, []byte(b.String())); err != nil {
		return err
	}
	fmt.Fprintf(out, "pinned %d issuer key(s) in %s\n", len(fps), path)
	for _, fp := range fps {
		fmt.Fprintf(out, "  %s  %s\n", pinned[fp].KID, grouped(fp))
	}
	return nil
}

// pinnedKey finds the pinned key whose public key is exactly this one. Keys
// are compared by their bytes: an id that matches proves nothing.
func pinnedKey(pins []token.PublicKey, served token.PublicKey) (found bool, sameID bool) {
	want, err := base64.StdEncoding.DecodeString(served.Public)
	if err != nil {
		return false, false
	}
	for _, p := range pins {
		have, err := base64.StdEncoding.DecodeString(p.Public)
		if err == nil && bytes.Equal(have, want) {
			return true, true
		}
		if p.KID == served.KID {
			sameID = true
		}
	}
	return false, sameID
}

// seen is the newest checkpoint this machine has verified.
type seen struct {
	Seq  int64  `json:"seq"`
	Head string `json:"head"`
}

func seenPath() (string, error) {
	d, err := stateDir()
	return filepath.Join(d, "last-checkpoint.json"), err
}

func loadSeen() (*seen, error) {
	path, err := seenPath()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s seen
	if err := json.Unmarshal(raw, &s); err != nil || s.Seq < 1 || s.Head == "" {
		return nil, fmt.Errorf("%s is not a record of a checkpoint; move it away to start again", path)
	}
	return &s, nil
}

func saveSeen(s seen) error {
	path, err := seenPath()
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(s)
	return writeFile(path, raw)
}

// extends says whether the log, as read now, holds the record the last
// verification ended at, unchanged, and has not been cut back before it.
func extends(prev seen, recs []decisions.Record, cps []decisions.Checkpoint) error {
	if len(cps) == 0 {
		return fmt.Errorf("the control plane returned no checkpoints, and this machine has seen one at record %d: the log was cut back or its checkpoints were hidden", prev.Seq)
	}
	if last := cps[len(cps)-1]; last.Seq < prev.Seq {
		return fmt.Errorf("the newest checkpoint is at record %d, before the one this machine saw at record %d: the log was cut back", last.Seq, prev.Seq)
	}
	for _, r := range recs {
		if r.Seq == prev.Seq {
			if r.Hash != prev.Head {
				return fmt.Errorf("record %d is not the one this machine verified before: the log was rewritten", prev.Seq)
			}
			return nil
		}
	}
	return fmt.Errorf("the log no longer holds record %d, which this machine verified before", prev.Seq)
}
