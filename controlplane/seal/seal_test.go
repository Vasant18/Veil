package seal

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestASealedTextOpensOnlyWithItsKeyAndItsBinding(t *testing.T) {
	a, err := New(bytes.Repeat([]byte{1}, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	plain, bind := []byte("the text of a long call"), []byte("request one")
	sealed, err := a.Seal(plain, bind)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, plain) {
		t.Fatal("not sealed")
	}
	if again, _ := a.Seal(plain, bind); bytes.Equal(again, sealed) {
		t.Error("the same nonce twice")
	}
	if got, err := a.Open(sealed, bind); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("%q %v", got, err)
	}
	b, _ := New(bytes.Repeat([]byte{2}, KeySize))
	bent := bytes.Clone(sealed)
	bent[len(bent)-1] ^= 1
	for name, try := range map[string]func() ([]byte, error){
		"another key":     func() ([]byte, error) { return b.Open(sealed, bind) },
		"another binding": func() ([]byte, error) { return a.Open(sealed, []byte("request two")) },
		"a changed byte":  func() ([]byte, error) { return a.Open(bent, bind) },
		"nothing":         func() ([]byte, error) { return a.Open(nil, bind) },
		"a stump":         func() ([]byte, error) { return a.Open(sealed[:5], bind) },
	} {
		if _, err := try(); err == nil {
			t.Errorf("opened with %s", name)
		}
	}
	for _, n := range []int{0, 16, 31, 33} {
		if _, err := New(make([]byte, n)); err == nil {
			t.Errorf("a %d-byte key was taken", n)
		}
	}
}

func TestTheKeyFileIsMadeOnceAndKeptPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seal.key")
	a, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", info.Mode(), err)
	}
	sealed, _ := a.Seal([]byte("x"), nil)
	b, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(sealed, nil); err != nil {
		t.Errorf("a restart lost the key: %v", err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("a key others can read was taken")
	}
	os.Chmod(path, 0o600)
	for _, bad := range []string{"", "short", "not base64 at all !!", "QUJD\n"} {
		os.WriteFile(path, []byte(bad), 0o600)
		if _, err := Load(path); err == nil {
			t.Errorf("%q was taken for a key", bad)
		}
	}
}
