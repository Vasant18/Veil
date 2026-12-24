package token

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Issuer holds the keys that sign tokens: one current, and the earlier ones.
// An earlier key still checks tokens for as long as a token it signed can
// live; after that its seed is erased and only the public key stays, so old
// signatures can still be checked.
type Issuer struct {
	mu   sync.RWMutex
	path string
	keys []keyRec
}

type keyRec struct {
	KID       string `json:"kid"`
	Public    string `json:"public"`
	Seed      string `json:"seed,omitempty"`
	CreatedMs int64  `json:"created_ms"`
	RetiredMs int64  `json:"retired_ms,omitempty"`

	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

type issuerFile struct {
	Keys []keyRec `json:"keys"`
}

// PublicKey is an issuer key as it is published.
type PublicKey struct {
	KID       string `json:"kid"`
	Public    string `json:"public"`
	CreatedMs int64  `json:"created_ms"`
	RetiredMs int64  `json:"retired_ms,omitempty"`
}

// KeyID names an issuer public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// NewIssuer makes an issuer that keeps its keys in memory only.
func NewIssuer(now time.Time) (*Issuer, error) {
	i := &Issuer{}
	if err := i.add(now); err != nil {
		return nil, err
	}
	return i, nil
}

// OpenIssuer reads the issuer's key file, making it with a first key when it
// does not exist. The file holds secrets: it is written 0600, and one that
// others can read is refused.
func OpenIssuer(path string, now time.Time) (*Issuer, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		i := &Issuer{path: path}
		if err := i.add(now); err != nil {
			return nil, err
		}
		return i, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s holds signing keys and others can read it: chmod 600 %s", path, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f issuerFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	i := &Issuer{path: path, keys: f.Keys}
	current := 0
	for n := range i.keys {
		k := &i.keys[n]
		raw, err := base64.StdEncoding.DecodeString(k.Public)
		pub := ed25519.PublicKey(raw)
		if err != nil || len(pub) != ed25519.PublicKeySize || KeyID(pub) != k.KID {
			return nil, fmt.Errorf("%s: key %q is not what its id says", path, k.KID)
		}
		k.pub = pub
		if k.RetiredMs == 0 {
			current++
			seed, err := base64.StdEncoding.DecodeString(k.Seed)
			if err != nil || len(seed) != ed25519.SeedSize {
				return nil, fmt.Errorf("%s: the current key has no seed", path)
			}
			k.priv = ed25519.NewKeyFromSeed(seed)
			if !k.priv.Public().(ed25519.PublicKey).Equal(pub) {
				return nil, fmt.Errorf("%s: the current key's seed is not for its public key", path)
			}
		} else if k.Seed != "" {
			seed, err := base64.StdEncoding.DecodeString(k.Seed)
			if err != nil || len(seed) != ed25519.SeedSize {
				return nil, fmt.Errorf("%s: key %s has a bad seed", path, k.KID)
			}
			k.priv = ed25519.NewKeyFromSeed(seed)
		}
	}
	if current != 1 {
		return nil, fmt.Errorf("%s: want exactly one current key, found %d", path, current)
	}
	return i, nil
}

func (i *Issuer) add(now time.Time) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	for n := range i.keys {
		if i.keys[n].RetiredMs == 0 {
			i.keys[n].RetiredMs = now.UnixMilli()
		}
	}
	i.keys = append(i.keys, keyRec{
		KID: KeyID(pub), Public: base64.StdEncoding.EncodeToString(pub),
		Seed: base64.StdEncoding.EncodeToString(priv.Seed()), CreatedMs: now.UnixMilli(),
		priv: priv, pub: pub,
	})
	return i.save()
}

// Rotate makes a new current key. The old one keeps checking tokens until the
// last token it signed has expired.
func (i *Issuer) Rotate(now time.Time) (string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if err := i.add(now); err != nil {
		return "", err
	}
	i.erase(now)
	return i.keys[len(i.keys)-1].KID, i.save()
}

// Tidy erases the seeds of keys no token can still depend on.
func (i *Issuer) Tidy(now time.Time) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.erase(now) {
		return nil
	}
	return i.save()
}

func (i *Issuer) erase(now time.Time) bool {
	changed := false
	for n := range i.keys {
		k := &i.keys[n]
		if k.RetiredMs != 0 && k.Seed != "" && !graceLeft(k.RetiredMs, now) {
			k.Seed, k.priv = "", nil
			changed = true
		}
	}
	return changed
}

// graceLeft reports whether a token signed just before a key was retired
// could still be valid.
func graceLeft(retiredMs int64, now time.Time) bool {
	return now.UnixMilli() < retiredMs+(MaxTTL+LoginWindow).Milliseconds()
}

func (i *Issuer) current() (string, ed25519.PrivateKey) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	for _, k := range i.keys {
		if k.RetiredMs == 0 {
			return k.KID, k.priv
		}
	}
	panic("token: issuer without a current key")
}

// usable finds the public key for a token's key id: the current one, or a
// retired one still inside its grace.
func (i *Issuer) usable(kid string, now time.Time) (ed25519.PublicKey, bool) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	for _, k := range i.keys {
		if k.KID == kid && (k.RetiredMs == 0 || graceLeft(k.RetiredMs, now)) {
			return k.pub, true
		}
	}
	return nil, false
}

// Public lists every issuer public key, retired ones included, so signatures
// made long ago can still be checked.
func (i *Issuer) Public() []PublicKey {
	i.mu.RLock()
	defer i.mu.RUnlock()
	out := make([]PublicKey, 0, len(i.keys))
	for _, k := range i.keys {
		out = append(out, PublicKey{KID: k.KID, Public: k.Public, CreatedMs: k.CreatedMs, RetiredMs: k.RetiredMs})
	}
	return out
}

// SignRaw signs a message of the control plane's own, under a domain that
// keeps it apart from tokens.
func (i *Issuer) SignRaw(domain string, msg []byte) (kid string, sig []byte) {
	kid, priv := i.current()
	return kid, ed25519.Sign(priv, append([]byte(domain), msg...))
}

// VerifyRaw checks a signature made by SignRaw with any key the issuer ever
// had.
func (i *Issuer) VerifyRaw(kid, domain string, msg, sig []byte) bool {
	i.mu.RLock()
	defer i.mu.RUnlock()
	for _, k := range i.keys {
		if k.KID == kid {
			return ed25519.Verify(k.pub, append([]byte(domain), msg...), sig)
		}
	}
	return false
}

func (i *Issuer) save() error {
	if i.path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(issuerFile{Keys: i.keys}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(i.path), ".issuer-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), i.path)
}
