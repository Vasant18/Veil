// Package seal keeps text encrypted at rest under a key that is not in the
// database.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

// KeySize is the size of the key: AES-256.
const KeySize = 32

// Sealer seals and opens under one key, with AES-256-GCM.
type Sealer struct{ aead cipher.AEAD }

// New makes a sealer from a key of KeySize bytes.
func New(key []byte) (*Sealer, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("a sealing key is %d bytes, not %d", KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead}, nil
}

// Load reads the key in a file, one line of base64, and makes the file with a
// new key if it is missing. A file others can read is refused.
func Load(path string) (*Sealer, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return create(path)
	}
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s holds the sealing key and others can read it: chmod 600 %s", path, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("%s: the sealing key is not base64", path)
	}
	s, err := New(key)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

func create(path string) (*Sealer, error) {
	key := make([]byte, KeySize)
	rand.Read(key)
	// O_EXCL: never write over a key something was sealed with.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n")
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
		return nil, fmt.Errorf("writing the sealing key: %w", err)
	}
	return New(key)
}

// Seal encrypts plain. The binding is not stored: Open needs the same one.
func (s *Sealer) Seal(plain, binding []byte) ([]byte, error) {
	return s.aead.Seal(nil, nil, plain, binding), nil
}

// Open decrypts what Seal made with the same key and binding.
func (s *Sealer) Open(sealed, binding []byte) ([]byte, error) {
	plain, err := s.aead.Open(nil, nil, sealed, binding)
	if err != nil {
		return nil, errors.New("the sealed text does not open: it was changed, or the key is another one")
	}
	return plain, nil
}
