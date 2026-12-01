package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"sync"
	"time"

	"github.com/prataE/edge-sso-gateway/internal/config"
	"github.com/prataE/edge-sso-gateway/internal/statefile"
)

type publicKey struct {
	alg string
	key any
}
type jset struct {
	Keys []struct {
		Kid, Alg, Kty, Use, N, E, Crv, X, Y string
		Ops                                 []string `json:"key_ops"`
	} `json:"keys"`
}
type JWKS struct {
	cfg                config.OIDCConfig
	http               *http.Client
	mu                 sync.Mutex
	keys               map[string]publicKey
	fetched, attempted time.Time
}

func NewJWKS(cfg config.OIDCConfig) *JWKS {
	j := &JWKS{cfg: cfg, http: newHTTP()}
	if raw, err := statefile.ReadPrivate(cfg.JWKSCache.File, 1<<20); err == nil {
		var cache struct {
			Fetched time.Time
			Raw     json.RawMessage
		}
		if json.Unmarshal(raw, &cache) == nil && !cache.Fetched.After(time.Now()) {
			if keys, err := parseKeys(cache.Raw); err == nil {
				j.keys, j.fetched = keys, cache.Fetched
			}
		}
	}
	return j
}

func parseKeys(raw []byte) (map[string]publicKey, error) {
	var set jset
	if json.Unmarshal(raw, &set) != nil || len(set.Keys) > 128 {
		return nil, errors.New("invalid JWKS")
	}
	keys := map[string]publicKey{}
	seen := map[string]bool{}
	decode := func(s string) []byte { b, _ := base64.RawURLEncoding.Strict().DecodeString(s); return b }
	for _, k := range set.Keys {
		if k.Kid == "" || len(k.Kid) > 256 {
			continue
		}
		if seen[k.Kid] {
			return nil, errors.New("ambiguous signing key")
		}
		seen[k.Kid] = true
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if len(k.Ops) > 0 && (len(k.Ops) != 1 || k.Ops[0] != "verify") {
			continue
		}
		switch k.Kty {
		case "RSA":
			n, e := new(big.Int).SetBytes(decode(k.N)), new(big.Int).SetBytes(decode(k.E))
			if (k.Alg == "" || k.Alg == "RS256") && n.BitLen() >= 2048 && n.BitLen() <= 8192 && n.Bit(0) == 1 && e.IsInt64() && e.Int64() >= 3 && e.Int64() <= 1<<31-1 && e.Bit(0) == 1 {
				keys[k.Kid] = publicKey{"RS256", &rsa.PublicKey{N: n, E: int(e.Int64())}}
			}
		case "EC":
			x, y := decode(k.X), decode(k.Y)
			xx, yy := new(big.Int).SetBytes(x), new(big.Int).SetBytes(y)
			if (k.Alg == "" || k.Alg == "ES256") && k.Crv == "P-256" && len(x) == 32 && len(y) == 32 && elliptic.P256().IsOnCurve(xx, yy) {
				keys[k.Kid] = publicKey{"ES256", &ecdsa.PublicKey{Curve: elliptic.P256(), X: xx, Y: yy}}
			}
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("JWKS contains no usable keys")
	}
	return keys, nil
}

func (j *JWKS) refresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, j.cfg.JWKSURL, nil)
	if err != nil {
		return err
	}
	res, err := j.http.Do(req)
	if err != nil {
		return errors.New("JWKS unavailable")
	}
	defer res.Body.Close()
	var raw json.RawMessage
	if res.StatusCode != 200 || readJSON(res, &raw) != nil {
		return errors.New("JWKS unavailable")
	}
	keys, err := parseKeys(raw)
	if err != nil {
		return err
	}
	now := time.Now()
	b, err := json.Marshal(struct {
		Fetched time.Time
		Raw     json.RawMessage
	}{now, raw})
	if err != nil {
		return err
	}
	if err = statefile.Write(j.cfg.JWKSCache.File, b, 0600); err != nil {
		return err
	}
	j.keys, j.fetched = keys, now
	return nil
}

func (j *JWKS) Run(ctx context.Context) {
	tick := time.NewTimer(0)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		j.mu.Lock()
		c, cancel := context.WithTimeout(ctx, j.cfg.JWKSCache.StartupTimeout)
		err := j.refresh(c)
		cancel()
		j.mu.Unlock()
		next := j.cfg.JWKSCache.RefreshInterval
		if err != nil {
			next = 10 * time.Second
		}
		tick.Reset(next)
	}
}

func (j *JWKS) Key(ctx context.Context, kid, alg string) (any, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	get := func() any {
		if k, ok := j.keys[kid]; ok && k.alg == alg && time.Since(j.fetched) < j.cfg.JWKSCache.TTL {
			return k.key
		}
		return nil
	}
	if k := get(); k != nil {
		return k, nil
	}
	if time.Since(j.attempted) >= j.cfg.JWKSCache.UnknownKidCooldown {
		j.attempted = time.Now()
		_ = j.refresh(ctx)
	}
	if k := get(); k != nil {
		return k, nil
	}
	return nil, errors.New("unknown signing key")
}
