package vault

import (
	"crypto/rand"
	"errors"
)

// Seal encrypts internal state in a namespace distinct from vault references.
func (s *Store) Seal(purpose string, plaintext []byte) ([]byte, error) {
	if purpose == "" {
		return nil, errors.New("missing state purpose")
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, plaintext, []byte("sso-state\x00"+purpose)), nil
}

func (s *Store) Open(purpose string, sealed []byte) ([]byte, error) {
	size := s.aead.NonceSize()
	if purpose == "" || len(sealed) < size+s.aead.Overhead() {
		return nil, errors.New("invalid encrypted state")
	}
	return s.aead.Open(nil, sealed[:size], sealed[size:], []byte("sso-state\x00"+purpose))
}
