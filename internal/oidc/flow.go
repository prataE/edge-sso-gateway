package oidc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"
)

// Transit binds an authentication attempt to the originating application,
// browser, and validated local return path. It is never serialized in a URL.
type Transit struct {
	App, Domain, Return, Nonce, Verifier, Session string
	Browser, FlowCookie                           [32]byte
}

type entry struct {
	value   Transit
	expires time.Time
}

type Tickets struct {
	mu     sync.Mutex
	values map[string]entry
}

func Random() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func Binding(secret string) [32]byte { return sha256.Sum256([]byte(secret)) }

func (t *Tickets) Issue(v Transit, ttl time.Duration) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.values == nil {
		t.values = make(map[string]entry)
	}
	now := time.Now()
	for k, e := range t.values {
		if !now.Before(e.expires) {
			delete(t.values, k)
		}
	}
	if len(t.values) >= 4096 {
		return "", false
	}
	key := Random()
	t.values[key] = entry{v, now.Add(ttl)}
	return key, true
}

// Take validates and consumes a ticket atomically. A mismatched browser or
// device cannot consume a legitimate browser's ticket.
func (t *Tickets) Take(key string, matches func(Transit) bool) (Transit, bool) {
	if len(key) != 43 {
		return Transit{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.values[key]
	if !ok {
		return Transit{}, false
	}
	if !time.Now().Before(e.expires) {
		delete(t.values, key)
		return Transit{}, false
	}
	if matches != nil && !matches(e.value) {
		return Transit{}, false
	}
	delete(t.values, key)
	return e.value, true
}
