package oidc

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/prataE/edge-sso-gateway/internal/config"
	"github.com/prataE/edge-sso-gateway/internal/statefile"
	"github.com/prataE/edge-sso-gateway/internal/vault"
)

const sessionPurpose = "oidc-sessions-v1"
const maxSessions = 4096
const maxSessionFile = 32 << 20

type Session struct {
	App, Domain, User, Subject, Kid string
	Created, Seen, AccessExpires    time.Time
	RefreshToken                    string
}

type Sessions struct {
	cfg    config.OIDCSessionConfig
	vault  *vault.Store
	mu     sync.Mutex
	values map[string]Session
}

// OpenSessions returns an empty usable store alongside an error if previous
// state could not be recovered. The caller must log the error and require login.
func OpenSessions(cfg config.OIDCSessionConfig, store *vault.Store) (*Sessions, error) {
	s := &Sessions{cfg: cfg, vault: store, values: map[string]Session{}}
	raw, err := statefile.ReadPrivate(cfg.File, maxSessionFile)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	plain, err := store.Open(sessionPurpose, raw)
	if err != nil {
		return s, errors.New("previous session data cannot be decrypted")
	}
	defer clear(plain)
	var recovered map[string]Session
	if json.Unmarshal(plain, &recovered) != nil || len(recovered) > maxSessions {
		return s, errors.New("invalid previous session data")
	}
	now := time.Now()
	for id, v := range recovered {
		if len(id) == 43 && s.alive(v, now) {
			s.values[id] = v
		}
	}
	return s, nil
}

func (s *Sessions) alive(v Session, now time.Time) bool {
	return !v.Created.IsZero() && !v.Seen.Before(v.Created) && !v.Created.After(now) && !v.Seen.After(now) && now.Before(v.Created.Add(s.cfg.AbsoluteTTL)) && now.Before(v.Seen.Add(s.cfg.IdleTTL))
}

func (s *Sessions) persist() error {
	plain, err := json.Marshal(s.values)
	if err != nil {
		return err
	}
	defer clear(plain)
	sealed, err := s.vault.Seal(sessionPurpose, plain)
	if err != nil {
		return err
	}
	if len(sealed) > maxSessionFile {
		return errors.New("session store capacity exceeded")
	}
	return statefile.Write(s.cfg.File, sealed, 0600)
}

func (s *Sessions) Add(v Session) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for id, entry := range s.values {
		if !s.alive(entry, now) {
			delete(s.values, id)
		}
	}
	if len(s.values) >= maxSessions {
		return "", errors.New("session store capacity exceeded")
	}
	id := Random()
	s.values[id] = v
	if err := s.persist(); err != nil {
		delete(s.values, id)
		return "", err
	}
	return id, nil
}

func (s *Sessions) Get(id, app, domain string) (Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.values[id]
	return v, ok && v.App == app && v.Domain == domain && s.alive(v, time.Now())
}

func (s *Sessions) Update(id string, old, next Session) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.values[id]
	if !ok || !s.alive(current, time.Now()) || current != old {
		return false
	}
	s.values[id] = next
	if err := s.persist(); err != nil {
		s.values[id] = current
		return false
	}
	return true
}

func (s *Sessions) Touch(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.values[id]
	now := time.Now()
	if ok && s.alive(v, now) && now.Sub(v.Seen) >= 30*time.Second {
		v.Seen = now
		s.values[id] = v
	}
}

func (s *Sessions) Delete(id, app, domain string) error {
	return s.remove(func(k string, s Session) bool { return k == id && s.App == app && s.Domain == domain })
}
func (s *Sessions) ClearAll() error { return s.remove(func(string, Session) bool { return true }) }
func (s *Sessions) DeleteByKid(kid string) error {
	return s.remove(func(_ string, s Session) bool { return s.Kid == kid })
}
func (s *Sessions) remove(should func(string, Session) bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, v := range s.values {
		if should(id, v) {
			delete(s.values, id)
		}
	}
	if err := s.persist(); err != nil {
		_ = os.Remove(s.cfg.File)
		return err
	}
	return nil
}
