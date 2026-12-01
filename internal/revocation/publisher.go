package revocation

import (
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/prataE/edge-sso-gateway/internal/statefile"
)

type Publisher struct {
	PolicyFile, UsersFile, StateFile, LegacyFile, LegacyApp, LegacyDomain string
	Key                                                                   []byte
	InitialBans                                                           []string
	mu                                                                    sync.Mutex
	state                                                                 Snapshot
	v1, v2                                                                []byte
	expires                                                               time.Time
}

func sign(key []byte, label string, value any) ([]byte, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return json.Marshal(envelope{Payload: payload, Signature: base64.StdEncoding.EncodeToString(mac(key, label, payload))})
}

func (p *Publisher) Load() error {
	if len(p.Key) < 32 {
		return errors.New("snapshot key too short")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now().UTC()
	policy, err := readPolicy(p.PolicyFile, p.UsersFile, now)
	if err != nil {
		return err
	}
	if data, err := statefile.ReadPrivate(p.StateFile, maxSnapshot); err == nil {
		current, err := Verify(data, p.Key, policy.Scope, policy.DomainSuffix)
		if err != nil {
			return err
		}
		p.state = *current
	} else if os.IsNotExist(err) {
		data, err := statefile.ReadPrivate(p.LegacyFile, maxSnapshot)
		if err != nil {
			return err
		}
		var env envelope
		var prior struct {
			App           string               `json:"app"`
			Version       int64                `json:"version"`
			RoleVersion   int64                `json:"role_version"`
			Epoch         int64                `json:"epoch"`
			EpochAt       time.Time            `json:"epoch_at"`
			DisabledUsers map[string]time.Time `json:"disabled_users"`
			RevokedUsers  map[string]time.Time `json:"revoked_users"`
			RevokedSubs   map[string]time.Time `json:"revoked_subs"`
			BannedKids    map[string]time.Time `json:"banned_kids"`
		}
		if json.Unmarshal(data, &env) != nil {
			return errors.New("invalid legacy snapshot")
		}
		sig, err := base64.StdEncoding.DecodeString(env.Signature)
		if err != nil || !hmac.Equal(sig, mac(p.Key, "sso snapshot response v1\x00", env.Payload)) || json.Unmarshal(env.Payload, &prior) != nil || prior.App != p.LegacyApp || prior.Version < 1 || prior.RoleVersion < 1 {
			return errors.New("invalid legacy snapshot")
		}
		p.state = Snapshot{Version: prior.Version, RoleVersion: prior.RoleVersion, Epoch: prior.Epoch, EpochAt: prior.EpochAt, RevokedUsers: prior.RevokedUsers, RevokedSubs: prior.RevokedSubs, BannedKids: prior.BannedKids}
	} else {
		return err
	}
	return p.refresh(now, nil)
}

func (p *Publisher) Refresh() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.refresh(time.Now().UTC(), nil)
}

func cloneTimes(m map[string]time.Time) map[string]time.Time {
	n := make(map[string]time.Time, len(m))
	for k, v := range m {
		n[k] = v
	}
	return n
}

func (p *Publisher) refresh(now time.Time, change func(*Snapshot)) error {
	next, err := readPolicy(p.PolicyFile, p.UsersFile, now)
	if err != nil {
		return err
	}
	old := p.state
	if old.Scope != "" && (old.Scope != next.Scope || old.DomainSuffix != next.DomainSuffix) {
		return errors.New("snapshot policy scope changed")
	}
	next.Version, next.RoleVersion = old.Version+1, old.RoleVersion+1
	next.Epoch, next.EpochAt = old.Epoch, old.EpochAt
	next.RevokedUsers, next.RevokedSubs, next.BannedKids = cloneTimes(old.RevokedUsers), cloneTimes(old.RevokedSubs), cloneTimes(old.BannedKids)
	for _, kid := range p.InitialBans {
		if _, ok := next.BannedKids[kid]; !ok {
			next.BannedKids[kid] = now
		}
	}
	if change != nil {
		change(next)
	}
	v2, err := sign(p.Key, "sso snapshot response v2\x00", next)
	if err != nil {
		return err
	}
	accounts := next.DefaultAccounts
	if a, ok := next.DomainAccounts[p.LegacyDomain]; ok {
		accounts = a
	}
	legacy := map[string]any{"app": p.LegacyApp, "version": next.Version, "role_version": next.RoleVersion, "epoch": next.Epoch, "epoch_at": next.EpochAt, "issued_at": next.IssuedAt, "expires_at": next.ExpiresAt, "accounts": accounts, "disabled_users": next.DisabledUsers, "revoked_users": next.RevokedUsers, "revoked_subs": next.RevokedSubs, "banned_kids": next.BannedKids}
	v1, err := sign(p.Key, "sso snapshot response v1\x00", legacy)
	if err != nil {
		return err
	}
	if _, err = Verify(v2, p.Key, next.Scope, next.DomainSuffix); err != nil {
		return err
	}
	if err = statefile.Write(p.StateFile, v2, 0600); err != nil {
		return err
	}
	p.state = *next
	if err = statefile.Write(p.LegacyFile, v1, 0600); err != nil {
		p.expires = time.Time{}
		return err
	}
	p.v1, p.v2, p.expires = v1, v2, next.ExpiresAt
	return nil
}

func (p *Publisher) Change(action, value string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now().UTC()
	if (action == "revoke-all" && value != "") || ((action == "ban-kid" || action == "revoke-user") && (value == "" || len(value) > 256)) {
		return errors.New("invalid publisher action")
	}
	switch action {
	case "revoke-all", "ban-kid", "revoke-user":
	default:
		return errors.New("invalid publisher action")
	}
	return p.refresh(now, func(s *Snapshot) {
		switch action {
		case "revoke-all":
			s.Epoch++
			s.EpochAt = now
		case "ban-kid":
			s.BannedKids[value] = now
		case "revoke-user":
			s.RevokedUsers[value] = now
		}
	})
}

func (p *Publisher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet || (r.URL.Path != "/snapshot" && r.URL.Path != "/snapshot-v2") {
		http.NotFound(w, r)
		return
	}
	expected := base64.RawURLEncoding.EncodeToString(mac(p.Key, "sso snapshot request v1", nil))
	if !hmac.Equal([]byte(expected), []byte(r.Header.Get("X-SSO-Snapshot-Key"))) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.expires.After(time.Now()) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/snapshot" {
		_, _ = w.Write(p.v1)
	} else {
		_, _ = w.Write(p.v2)
	}
}
