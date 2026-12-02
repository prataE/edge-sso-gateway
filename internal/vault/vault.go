package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"

	"github.com/prataE/edge-sso-gateway/internal/config"
	"github.com/prataE/edge-sso-gateway/internal/statefile"
)

const MasterKeyEnv = "SSO_GATEWAY_MASTER_KEY"
const DefaultDir = "/root/sso-gateway/vault"

var ErrCredential = errors.New("credential unavailable")

type Store struct {
	dir      string
	aead     cipher.AEAD
	pauseKey []byte
}

func Open(dir string) (*Store, error) {
	value := os.Getenv(MasterKeyEnv)
	if value == "" {
		return nil, errors.New(MasterKeyEnv)
	}
	key, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(key) != 32 {
		return nil, errors.New(MasterKeyEnv + " must contain a base64-encoded 32-byte key")
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("cannot initialize vault cipher")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.New("cannot initialize vault cipher")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("sso-gateway browser pause v1"))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, errors.New("cannot create vault directory")
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm() != 0700) {
		return nil, errors.New("vault directory must have mode 0700")
	}
	return &Store{dir: dir, aead: aead, pauseKey: mac.Sum(nil)}, nil
}

func (s *Store) PauseMAC(data []byte) []byte {
	mac := hmac.New(sha256.New, s.pauseKey)
	mac.Write(data)
	return mac.Sum(nil)
}

func (s *Store) Get(ref string) ([]byte, [32]byte, error) {
	var revision [32]byte
	if !config.ValidRef(ref) {
		return nil, revision, ErrCredential
	}
	name := filepath.Join(s.dir, ref+".enc")
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) || info.Size() > 128*1024 {
		return nil, revision, ErrCredential
	}
	sealed, err := os.ReadFile(name)
	if err != nil || len(sealed) < 1+s.aead.NonceSize()+s.aead.Overhead() || sealed[0] != 1 {
		return nil, revision, ErrCredential
	}
	end := 1 + s.aead.NonceSize()
	data, err := s.aead.Open(nil, sealed[1:end], sealed[end:], []byte(ref))
	if err != nil {
		return nil, revision, ErrCredential
	}
	return data, sha256.Sum256(sealed), nil
}

func (s *Store) Set(ref string, data []byte) error {
	if !config.ValidRef(ref) || len(data) == 0 || len(data) > 64*1024 {
		return errors.New("invalid credential input")
	}
	nonce := make([]byte, 1+s.aead.NonceSize())
	nonce[0] = 1
	if _, err := io.ReadFull(rand.Reader, nonce[1:]); err != nil {
		return errors.New("cannot generate nonce")
	}
	sealed := s.aead.Seal(nonce, nonce[1:], data, []byte(ref))
	file, err := os.CreateTemp(s.dir, ".credential-")
	if err != nil {
		return errors.New("cannot create credential")
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(sealed)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return errors.New("cannot write credential")
	}
	if os.Rename(file.Name(), filepath.Join(s.dir, ref+".enc")) != nil {
		return errors.New("cannot replace credential")
	}
	return s.sync()
}

func (s *Store) Delete(ref string) error {
	if !config.ValidRef(ref) || os.Remove(filepath.Join(s.dir, ref+".enc")) != nil {
		return errors.New("cannot delete credential")
	}
	return s.sync()
}

func (s *Store) sync() error {
	// Windows does not support fsync on directory handles.
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(s.dir)
	if err != nil {
		return errors.New("cannot open vault directory")
	}
	defer dir.Close()
	if dir.Sync() != nil {
		return errors.New("cannot sync vault directory")
	}
	return nil
}

func (s *Store) List() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, errors.New("cannot read vault directory")
	}
	var refs []string
	for _, entry := range entries {
		ref := entry.Name()
		if entry.Type().IsRegular() && filepath.Ext(ref) == ".enc" {
			ref = ref[:len(ref)-4]
			if config.ValidRef(ref) {
				refs = append(refs, ref)
			}
		}
	}
	sort.Strings(refs)
	return refs, nil
}

// BackupRaw returns ciphertext only. It is bound to ref by AEAD.
func (s *Store) BackupRaw(ref string) ([]byte, bool, error) {
	if !config.ValidRef(ref) {
		return nil, false, ErrCredential
	}
	data, err := statefile.ReadPrivate(filepath.Join(s.dir, ref+".enc"), 128*1024)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil || !s.validRaw(data) {
		return nil, false, ErrCredential
	}
	return data, true, nil
}

func (s *Store) Has(ref string) bool {
	_, ok, err := s.BackupRaw(ref)
	return ok && err == nil
}

func (s *Store) validRaw(raw []byte) bool {
	return len(raw) >= 1+s.aead.NonceSize()+s.aead.Overhead() && len(raw) <= 128*1024 && raw[0] == 1
}

func (s *Store) RestoreRaw(ref string, raw []byte) error {
	if !config.ValidRef(ref) || !s.validRaw(raw) {
		return ErrCredential
	}
	end := 1 + s.aead.NonceSize()
	plain, err := s.aead.Open(nil, raw[1:end], raw[end:], []byte(ref))
	clear(plain)
	if err != nil {
		return ErrCredential
	}
	if err := statefile.Write(filepath.Join(s.dir, ref+".enc"), raw, 0600); err != nil {
		return errors.New("cannot restore credential")
	}
	return s.sync()
}
