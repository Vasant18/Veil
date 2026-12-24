package main

import (
	"bufio"
	"crypto/ed25519"
	"encoding/base64"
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
		return nil, fmt.Errorf("no issuer key is pinned (%s): read the keys with `veilctl issuer keys`, compare them with the control plane's own record of them from somewhere else, then `veilctl issuer pin -confirm KEY_ID`", path)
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
		if err != nil || len(raw) != ed25519.PublicKeySize || token.KeyID(raw) != kid {
			return nil, fmt.Errorf("%s: key %s is not a public key with that id", path, clean(kid))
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

// issuerPin is `veilctl issuer pin [-confirm KID,...]`. It shows the keys the
// control plane serves and pins only the ones the operator names, which makes
// them read the ids; nothing is pinned silently.
func issuerPin(c *client, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("issuer pin", flag.ContinueOnError)
	confirm := fs.String("confirm", "", "the ids of the keys to trust, comma separated")
	if err := fs.Parse(args); err != nil {
		return err
	}
	served, err := c.servedKeys()
	if err != nil {
		return err
	}
	for _, k := range served {
		raw, err := base64.StdEncoding.DecodeString(k.Public)
		if err != nil || len(raw) != ed25519.PublicKeySize || token.KeyID(raw) != k.KID {
			return fmt.Errorf("the control plane served a key that does not match its id (%s)", clean(k.KID))
		}
	}
	if *confirm == "" {
		fmt.Fprintln(out, "The control plane serves these issuer keys:")
		for _, k := range served {
			fmt.Fprintf(out, "  %s\n", clean(k.KID))
		}
		fmt.Fprintln(out, "Compare them with a record the control plane cannot change, then trust them with:")
		fmt.Fprintln(out, "  veilctl issuer pin -confirm KEY_ID[,KEY_ID...]")
		return nil
	}
	want := map[string]bool{}
	for _, id := range strings.Split(*confirm, ",") {
		want[strings.TrimSpace(id)] = true
	}
	have, err := loadPins()
	if err != nil && !strings.HasPrefix(err.Error(), "no issuer key is pinned") {
		return err
	}
	pinned := map[string]token.PublicKey{}
	for _, k := range have {
		pinned[k.KID] = k
	}
	for _, k := range served {
		if want[k.KID] {
			pinned[k.KID] = k
			delete(want, k.KID)
		}
	}
	if len(want) > 0 {
		names := make([]string, 0, len(want))
		for id := range want {
			names = append(names, clean(id))
		}
		sort.Strings(names)
		return fmt.Errorf("the control plane does not serve key(s) %s; nothing was pinned", strings.Join(names, ", "))
	}
	ids := make([]string, 0, len(pinned))
	for id := range pinned {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var b strings.Builder
	for _, id := range ids {
		fmt.Fprintf(&b, "%s %s\n", id, pinned[id].Public)
	}
	path, err := pinsPath()
	if err != nil {
		return err
	}
	if err := writeFile(path, []byte(b.String())); err != nil {
		return err
	}
	fmt.Fprintf(out, "pinned %d issuer key(s) in %s: %s\n", len(ids), path, strings.Join(ids, ", "))
	return nil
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
