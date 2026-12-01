package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/prataE/edge-sso-gateway/internal/config"
	"github.com/prataE/edge-sso-gateway/internal/oidc"
	"github.com/prataE/edge-sso-gateway/internal/revocation"
)

func TestSharedOIDCFlow(t *testing.T) {
	const callback = "sso.edge.example.test"
	const device1 = "device1.relay.edge.example.test"
	const app = "app.edge.example.test"
	const pending = "offline.relay.edge.example.test"
	const clientID = "test-client"
	const sessionName = "__Host-test-session"
	ctx := context.Background()
	signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := []byte("local-test-only-snapshot-key-0000")
	var issuer string
	var version atomic.Int64
	var policy atomic.Value
	var nonce atomic.Value
	policy.Store("active")
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/keys":
			enc := base64.RawURLEncoding
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kid": "test-key", "alg": "ES256", "kty": "EC", "crv": "P-256", "x": enc.EncodeToString(signing.X.FillBytes(make([]byte, 32))), "y": enc.EncodeToString(signing.Y.FillBytes(make([]byte, 32)))}}})
		case "/snapshot":
			now := time.Now().UTC()
			accounts := map[string]revocation.Account{}
			revoked := map[string]time.Time{}
			banned := map[string]time.Time{}
			mode := policy.Load().(string)
			if mode != "empty" {
				accounts["admin"] = revocation.Account{Allowed: true}
			}
			if mode == "revoked" {
				revoked["admin"] = now
			}
			if mode == "banned" {
				banned["test-key"] = now
			}
			raw, e := json.Marshal(revocation.Snapshot{SchemaVersion: 2, Scope: "edge-test", DomainSuffix: ".edge.example.test", Version: version.Add(1), RoleVersion: 1, IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute), DefaultAccounts: accounts, DomainAccounts: map[string]map[string]revocation.Account{}, DisabledUsers: map[string]time.Time{}, RevokedUsers: revoked, RevokedSubs: map[string]time.Time{}, BannedKids: banned})
			if e != nil {
				t.Error(e)
				w.WriteHeader(500)
				return
			}
			mac := hmac.New(sha256.New, key)
			mac.Write([]byte("sso snapshot response v2\x00"))
			mac.Write(raw)
			_ = json.NewEncoder(w).Encode(map[string]any{"payload": json.RawMessage(raw), "signature": base64.StdEncoding.EncodeToString(mac.Sum(nil))})
		case "/api/oidc/token":
			if r.ParseForm() != nil || r.Form.Get("client_id") != clientID || r.Form.Get("code") != "local-code" || r.Form.Get("code_verifier") == "" {
				w.WriteHeader(400)
				return
			}
			now := time.Now()
			token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"iss": issuer, "aud": clientID, "sub": "test-subject", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "nonce": nonce.Load(), "preferred_username": "admin"})
			token.Header["kid"] = "test-key"
			signed, e := token.SignedString(signing)
			if e != nil {
				t.Error(e)
				w.WriteHeader(500)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": signed})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	issuer = provider.URL
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/login" {
			w.WriteHeader(204)
			return
		}
		if r.Header.Get("Authorization") == "" {
			t.Error("upstream credential missing")
			w.WriteHeader(401)
			return
		}
		if r.URL.Path == "/rewrite" {
			if r.Host != "internal.example.test" || r.Header.Get("Origin") != "http://internal.example.test" {
				t.Error("upstream Host or Origin not rewritten")
			}
			w.Header().Set("Location", "http://internal.example.test/done")
			w.WriteHeader(302)
			return
		}
		w.WriteHeader(200)
	}))
	defer upstream.Close()
	origin, _ := url.Parse(upstream.URL)
	redirect, _ := url.Parse("https://" + callback + "/_sso/callback")
	dir := t.TempDir()
	secret := filepath.Join(dir, "client")
	snapshotKey := filepath.Join(dir, "key")
	if err = os.WriteFile(secret, []byte("test-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(snapshotKey, key, 0600); err != nil {
		t.Fatal(err)
	}
	oc := &config.OIDCConfig{Issuer: issuer, ClientID: clientID, ClientSecretFile: secret, RedirectURI: redirect.String(), RedirectURL: redirect, CallbackHost: callback, CallbackPath: redirect.Path, SharedCallback: true, JWKSURL: issuer + "/keys", JWKSCache: config.JWKSCacheConfig{File: filepath.Join(dir, "jwks.json"), TTL: time.Hour, UnknownKidCooldown: time.Second}, Session: config.OIDCSessionConfig{File: filepath.Join(dir, "sessions"), CookieName: sessionName, IdleTTL: time.Hour, AbsoluteTTL: time.Hour, RefreshBeforeExpiry: time.Minute}, RevocationSnapshot: config.RevocationSnapshotConfig{URL: issuer + "/snapshot", KeyFile: snapshotKey, File: filepath.Join(dir, "snapshot"), Scope: "edge-test", DomainSuffix: ".edge.example.test"}}
	store := testStore(t)
	cfg := &config.Config{Identity: config.Identity{OIDC: oc, Header: "Remote-User", AllowedUsers: []string{"admin"}}, PendingDomains: []string{pending}, UnknownHostStatus: 404}
	for _, p := range []struct{ id, domain string }{{"device1", device1}, {"app", app}} {
		if err = store.Set(p.id, []byte(p.id+"-token")); err != nil {
			t.Fatal(err)
		}
		cfg.Applications = append(cfg.Applications, config.App{ID: p.id, Domain: p.domain, Origin: origin, UpstreamHost: "internal.example.test", Auth: config.Auth{Type: "bearer", CredentialRef: p.id}, StripQuery: []string{"token"}, OIDCDeviceTokenCompat: true, Routes: []config.Route{{Path: "/api/auth/login", Methods: []string{"POST"}, Mode: "client_token"}, {Path: "/**", Mode: "oidc_sso"}}})
	}
	g := New(cfg, store, testLogger(), Transport())
	client, err := oidc.NewClient(*oc)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := revocation.NewClient(oc.RevocationSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := oidc.OpenSessions(oc.Session, store)
	if err != nil {
		t.Fatal(err)
	}
	g.oidc = &oidcGateway{cfg: oc, client: client, keys: oidc.NewJWKS(*oc), rev: rev, sessions: sessions}
	pull := func(mode string) {
		t.Helper()
		policy.Store(mode)
		if err := rev.Pull(ctx); err != nil {
			t.Fatal(err)
		}
	}
	pull("active")
	request := func(method, target string, want int, headers map[string]string, cookies ...*http.Cookie) *http.Response {
		t.Helper()
		r := httptest.NewRequest(method, target, nil)
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("X-Forwarded-Proto", "https")
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		res := w.Result()
		if res.StatusCode != want {
			t.Fatalf("%s %s: status %d want %d", method, r.URL.Path, res.StatusCode, want)
		}
		return res
	}
	cookie := func(res *http.Response, name string) *http.Cookie {
		t.Helper()
		for _, c := range res.Cookies() {
			if c.Name == name {
				return c
			}
		}
		t.Fatalf("missing cookie %s", name)
		return nil
	}
	login := func(host string) *http.Cookie {
		t.Helper()
		first := request("GET", "https://"+host+"/view?a=1&token=discard", 302, nil)
		start := first.Header.Get("Location")
		s, _ := url.Parse(start)
		if s == nil || s.Host != callback || s.Path != "/_sso/start" {
			t.Fatal("wrong start endpoint")
		}
		s.Fragment = "" // Browsers never send URL fragments to the server.
		begin := request("GET", s.String(), 302, nil)
		dest, _ := url.Parse(begin.Header.Get("Location"))
		if dest == nil || dest.Query().Get("redirect_uri") != redirect.String() {
			t.Fatal("wrong callback URI")
		}
		nonce.Store(dest.Query().Get("nonce"))
		cb := redirect.String() + "?code=local-code&state=" + url.QueryEscape(dest.Query().Get("state"))
		request("GET", cb, 403, nil)
		returned := request("GET", cb, 302, nil, cookie(begin, flowCookie))
		complete := returned.Header.Get("Location")
		u, _ := url.Parse(complete)
		if u == nil || u.Host != host || u.Path != "/_sso/complete" {
			t.Fatal("wrong completion domain")
		}
		request("GET", complete, 403, nil)
		final := request("GET", complete, 302, nil, cookie(first, browserCookie))
		if final.Header.Get("Location") != "/view?a=1#" {
			t.Fatal("original path and sanitized query not restored")
		}
		c := cookie(final, sessionName)
		if c.Domain != "" || !c.Secure || !c.HttpOnly {
			t.Fatal("session cookie not bound to original host")
		}
		return c
	}
	a, b := login(device1), login(app)
	request("GET", "https://"+device1+"/view", 200, nil, a)
	request("GET", "https://"+app+"/view", 200, nil, b)
	request("GET", "https://"+app+"/view", 302, nil, a)
	request("GET", "https://"+app+"/view", 401, map[string]string{"Authorization": "Bearer device1-token"})
	request("GET", "https://"+device1+"/view", 200, map[string]string{"Authorization": "Bearer device1-token"})
	request("POST", "https://"+device1+"/api/auth/login", 204, nil)
	if r := request("GET", "https://"+app+"/rewrite", 302, map[string]string{"Origin": "https://" + app}, b); r.Header.Get("Location") != "/done" {
		t.Fatal("upstream Location not rewritten")
	}
	request("GET", "https://"+pending+"/", 503, nil)
	request("GET", "https://unknown.edge.example.test/", 404, nil)
	for _, mode := range []string{"empty", "banned", "revoked"} {
		pull(mode)
		request("POST", "https://"+device1+"/view", 401, nil, a)
	}
	pull("active")
	if err := g.RevokeAll(); err != nil {
		t.Fatal(err)
	}
	request("POST", "https://"+device1+"/view", 401, nil, a)
}
