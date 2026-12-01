package revocation

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prataE/edge-sso-gateway/internal/config"
	"github.com/prataE/edge-sso-gateway/internal/statefile"
)

const maxSnapshot = 2 << 20

type Account struct {
	Groups  []string `json:"groups"`
	Allowed bool     `json:"allowed"`
}

type Snapshot struct {
	SchemaVersion   int                           `json:"schema_version"`
	Scope           string                        `json:"scope"`
	DomainSuffix    string                        `json:"domain_suffix"`
	Version         int64                         `json:"version"`
	Epoch           int64                         `json:"epoch"`
	EpochAt         time.Time                     `json:"epoch_at"`
	RoleVersion     int64                         `json:"role_version"`
	IssuedAt        time.Time                     `json:"issued_at"`
	ExpiresAt       time.Time                     `json:"expires_at"`
	RevokedSubs     map[string]time.Time          `json:"revoked_subs"`
	DisabledUsers   map[string]time.Time          `json:"disabled_users"`
	RevokedUsers    map[string]time.Time          `json:"revoked_users"`
	BannedKids      map[string]time.Time          `json:"banned_kids"`
	DefaultAccounts map[string]Account            `json:"default_accounts"`
	DomainAccounts  map[string]map[string]Account `json:"domain_accounts"`
}

type envelope struct {
	Payload   json.RawMessage `json:"payload"`
	Signature string          `json:"signature"`
}

func mac(key []byte, label string, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(label))
	h.Write(data)
	return h.Sum(nil)
}

func Verify(data, key []byte, scope, suffix string) (*Snapshot, error) {
	var env envelope
	var snap Snapshot
	if len(key) < 32 || len(data) > maxSnapshot || json.Unmarshal(data, &env) != nil {
		return nil, errors.New("invalid snapshot envelope")
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil || !hmac.Equal(sig, mac(key, "sso snapshot response v2\x00", env.Payload)) || json.Unmarshal(env.Payload, &snap) != nil {
		return nil, errors.New("invalid snapshot signature or payload")
	}
	if snap.SchemaVersion != 2 || snap.Scope != scope || snap.DomainSuffix != suffix || snap.Version < 1 || snap.RoleVersion < 1 || snap.Epoch < 0 || (snap.Epoch > 0 && (snap.EpochAt.IsZero() || snap.EpochAt.After(snap.IssuedAt))) || !snap.ExpiresAt.After(snap.IssuedAt) || snap.ExpiresAt.Sub(snap.IssuedAt) > 30*time.Minute || snap.DefaultAccounts == nil || snap.DomainAccounts == nil || snap.DisabledUsers == nil || snap.RevokedUsers == nil || snap.RevokedSubs == nil || snap.BannedKids == nil {
		return nil, errors.New("invalid snapshot scope or policy")
	}
	return &snap, nil
}

func (s *Snapshot) Fresh(now time.Time) bool {
	return s != nil && !s.IssuedAt.After(now.Add(30*time.Second)) && s.ExpiresAt.After(now)
}

func (s *Snapshot) Allows(now time.Time, domain, user, sub, kid string, created time.Time, users, groups []string) bool {
	if !s.Fresh(now) || !validSubdomain(domain, s.DomainSuffix) || user == "" || sub == "" || kid == "" || created.IsZero() {
		return false
	}
	if s.Epoch > 0 && !created.After(s.EpochAt) {
		return false
	}
	if _, ok := s.BannedKids[kid]; ok {
		return false
	}
	if _, ok := s.DisabledUsers[user]; ok {
		return false
	}
	if t, ok := s.RevokedUsers[user]; ok && !created.After(t) {
		return false
	}
	if t, ok := s.RevokedSubs[sub]; ok && !created.After(t) {
		return false
	}
	accounts := s.DefaultAccounts
	if override, ok := s.DomainAccounts[domain]; ok {
		accounts = override
	}
	acct, ok := accounts[user]
	if !ok || !acct.Allowed {
		return false
	}
	if slices.Contains(users, user) {
		return true
	}
	for _, g := range groups {
		if slices.Contains(acct.Groups, g) {
			return true
		}
	}
	return false
}

type Client struct {
	cfg       config.RevocationSnapshotConfig
	key       []byte
	http      *http.Client
	mu        sync.RWMutex
	current   *Snapshot
	banned    map[string]time.Time
	watermark time.Time
}

func NewClient(cfg config.RevocationSnapshotConfig) (*Client, error) {
	key, err := statefile.ReadPrivate(cfg.KeyFile, 4096)
	if err != nil {
		return nil, errors.New("cannot read snapshot key")
	}
	key = []byte(strings.TrimSpace(string(key)))
	if len(key) < 32 {
		return nil, errors.New("snapshot key too short")
	}
	c := &Client{cfg: cfg, key: key, http: &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if raw, err := statefile.ReadPrivate(cfg.File, maxSnapshot); err == nil {
		if s, err := Verify(raw, key, cfg.Scope, cfg.DomainSuffix); err == nil && !s.IssuedAt.After(time.Now().Add(30*time.Second)) {
			c.current = s
		}
	}
	return c, nil
}

func (c *Client) Current() *Snapshot { c.mu.RLock(); defer c.mu.RUnlock(); return c.current }

func (c *Client) Pull(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-SSO-Snapshot-Key", base64.RawURLEncoding.EncodeToString(mac(c.key, "sso snapshot request v1", nil)))
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New("snapshot unavailable")
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxSnapshot+1))
	if err != nil {
		return err
	}
	s, err := Verify(raw, c.key, c.cfg.Scope, c.cfg.DomainSuffix)
	if err != nil {
		return err
	}
	if !s.Fresh(time.Now()) {
		return errors.New("stale snapshot")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old := c.current; old != nil {
		if s.Version < old.Version || s.Epoch < old.Epoch || s.RoleVersion < old.RoleVersion || s.IssuedAt.Before(old.IssuedAt) {
			return errors.New("snapshot rollback")
		}
		if s.Version == old.Version {
			return nil
		}
	}
	if err = statefile.Write(c.cfg.File, raw, 0600); err != nil {
		return err
	}
	c.current = s
	return nil
}

func (c *Client) Run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		delay := time.Minute
		if c.Pull(ctx) != nil {
			delay = 10 * time.Second
		}
		timer.Reset(delay)
	}
}

func (c *Client) BanKid(kid string) error {
	if kid == "" || len(kid) > 256 || strings.ContainsAny(kid, "\r\n\x00") {
		return errors.New("invalid signing key ID")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.banned == nil {
		c.banned = map[string]time.Time{}
	}
	c.banned[kid] = time.Now()
	return nil
}
func (c *Client) RevokeAll() { c.mu.Lock(); defer c.mu.Unlock(); c.watermark = time.Now() }
func (c *Client) Banned(kid string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.current.Fresh(time.Now()) {
		return true
	}
	_, local := c.banned[kid]
	_, remote := c.current.BannedKids[kid]
	return local || remote
}
func (c *Client) Allows(now time.Time, domain, user, sub, kid string, created time.Time, users, groups []string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if _, ok := c.banned[kid]; ok || !created.After(c.watermark) {
		return false
	}
	return c.current.Allows(now, domain, user, sub, kid, created, users, groups)
}
