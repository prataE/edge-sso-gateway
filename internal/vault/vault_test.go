package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestVaultRoundTripAndRotation(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	t.Setenv(MasterKeyEnv, base64.StdEncoding.EncodeToString(key))
	dir := filepath.Join(t.TempDir(), "vault")
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("invalid-test-value")
	if err := store.Set("test", data); err != nil {
		t.Fatal(err)
	}
	plain, revision, err := store.Get("test")
	if err != nil || !bytes.Equal(plain, data) {
		t.Fatal("round trip failed")
	}
	name := filepath.Join(dir, "test.enc")
	raw, err := os.ReadFile(name)
	stat, statErr := os.Stat(name)
	if err != nil || statErr != nil || (runtime.GOOS != "windows" && stat.Mode().Perm() != 0600) || bytes.Contains(raw, data) {
		t.Fatal("unsafe vault record")
	}
	if err := store.Set("test", data); err != nil {
		t.Fatal(err)
	}
	_, next, err := store.Get("test")
	if err != nil || next == revision {
		t.Fatal("record nonce was reused")
	}
	if err := os.WriteFile(filepath.Join(dir, "other.enc"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Get("other"); err == nil {
		t.Fatal("ciphertext copied to another reference")
	}
	refs, err := store.List()
	if err != nil || len(refs) != 2 || refs[0] != "other" || refs[1] != "test" {
		t.Fatal("incorrect references")
	}
	if err := store.Delete("test"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Get("test"); err == nil {
		t.Fatal("deleted credential remained")
	}
	t.Setenv(MasterKeyEnv, "")
	if _, err := Open(dir); err == nil {
		t.Fatal("missing key accepted")
	}
}
