// Package agents is who an agent is: a name, an owner, roles, attributes and
// the Ed25519 public keys it logs in with. Its private key never leaves the
// host it runs on.
package agents

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

const (
	Active   = "active"
	Disabled = "disabled"

	maxRoles = 32
	maxAttrs = 32
	maxValue = 256
)

var (
	nameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	attrRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
)

// Agent is one registered agent.
type Agent struct {
	Name      string            `json:"name"`
	Owner     string            `json:"owner"`
	Roles     []string          `json:"roles"`
	Attrs     map[string]string `json:"attrs"`
	Status    string            `json:"status"`
	Keys      []Key             `json:"keys,omitempty"`
	CreatedMs int64             `json:"created_ms,omitempty"`
}

// Key is one public key an agent logs in with.
type Key struct {
	ID      string `json:"kid"`
	Public  string `json:"public"` // base64 of the 32 bytes
	AddedMs int64  `json:"added_ms,omitempty"`
}

// ValidName reports whether s can name an agent, a role or an owner.
func ValidName(s string) bool { return nameRe.MatchString(s) }

// Check reports what is wrong with an agent's fields, all at once.
func (a *Agent) Check() error {
	var errs []error
	if !ValidName(a.Name) {
		errs = append(errs, fmt.Errorf("name %q: 1 to 64 letters, digits, dots, dashes or underscores", a.Name))
	}
	if a.Name == "unknown" {
		errs = append(errs, errors.New(`name "unknown" is kept for calls from agents that are not registered`))
	}
	if !ValidName(a.Owner) {
		errs = append(errs, fmt.Errorf("owner %q: 1 to 64 letters, digits, dots, dashes or underscores", a.Owner))
	}
	if len(a.Roles) > maxRoles {
		errs = append(errs, fmt.Errorf("at most %d roles", maxRoles))
	}
	seen := map[string]bool{}
	for _, r := range a.Roles {
		if !ValidName(r) {
			errs = append(errs, fmt.Errorf("role %q: 1 to 64 letters, digits, dots, dashes or underscores", r))
		}
		if seen[r] {
			errs = append(errs, fmt.Errorf("role %q is listed twice", r))
		}
		seen[r] = true
	}
	if len(a.Attrs) > maxAttrs {
		errs = append(errs, fmt.Errorf("at most %d attributes", maxAttrs))
	}
	for k, v := range a.Attrs {
		if !attrRe.MatchString(k) {
			errs = append(errs, fmt.Errorf("attribute %q: a lowercase letter, then up to 31 lowercase letters, digits or underscores", k))
		}
		if len(v) > maxValue || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			errs = append(errs, fmt.Errorf("attribute %s: at most %d bytes, no control characters", k, maxValue))
		}
	}
	switch a.Status {
	case "", Active, Disabled:
	default:
		errs = append(errs, fmt.Errorf("status %q: want %s or %s", a.Status, Active, Disabled))
	}
	return errors.Join(errs...)
}

// KeyID names a public key: the first 16 hex digits of its SHA-256.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// ParsePublic reads a public key written by EncodePublic.
func ParsePublic(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("a public key is 32 bytes, base64")
	}
	return ed25519.PublicKey(b), nil
}

func EncodePublic(pub ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(pub) }

// GenerateKey makes a key pair. The private key file holds the 32-byte seed,
// base64, on one line.
func GenerateKey() (privateFile string, pub ed25519.PublicKey, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	return base64.StdEncoding.EncodeToString(priv.Seed()) + "\n", pub, nil
}

// ParsePrivate reads a private key file written by GenerateKey.
func ParsePrivate(text string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, errors.New("a private key file holds a 32-byte seed, base64")
	}
	return ed25519.NewKeyFromSeed(b), nil
}
