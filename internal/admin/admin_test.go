package admin

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prataE/edge-sso-gateway/internal/config"
	"github.com/prataE/edge-sso-gateway/internal/proxy"
	"github.com/prataE/edge-sso-gateway/internal/vault"
)

func TestNodeRegistryLifecycle(t *testing.T) {
	t.Setenv(vault.MasterKeyEnv, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	dir := t.TempDir()
	store, err := vault.Open(filepath.Join(dir, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	const first = "backend-test-first"
	const second = "backend-test-second"
	const adminKey = "admin-fixture-not-a-production-token"
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := r.Header.Get("Authorization"); a != "Bearer "+first && a != "Bearer "+second {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(200)
	}))
	defer backend.Close()
	parsed, _ := url.Parse(backend.URL)
	appsPath := filepath.Join(dir, "apps.json")
	tokenPath := filepath.Join(dir, "admin-token")
	cfgPath := filepath.Join(dir, "config.yaml")
	auditPath := filepath.Join(dir, "audit.jsonl")
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) []byte {
		t.Helper()
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	write(appsPath, `{"version":1,"applications":[]}`)
	write(tokenPath, adminKey)
	write(cfgPath, fmt.Sprintf(`version: 1
listen: 127.0.0.1:18082
unknown_host_status: 404
apps_file: %s
admin:
  listen: 127.0.0.1:18089
  token_file: %s
  node_id: fixture
  allowed_domain_suffix: .example.test
  reserved_domains: [reserved.example.test]
  audit_log: %s
  allowed_upstreams:
    - {scheme: http, cidr: 127.0.0.1/32, ports: [%s, 18082]}
    - {scheme: https, cidr: 127.0.0.1/32, ports: [14447], require_matching_sni_host: true}
`, filepath.ToSlash(appsPath), filepath.ToSlash(tokenPath), filepath.ToSlash(auditPath), parsed.Port()))
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	rt := proxy.Transport()
	defer rt.CloseIdleConnections()
	logger := slog.New(slog.DiscardHandler)
	gw := proxy.New(cfg, store, logger, rt)
	s, err := New(cfg, gw, store, rt, logger)
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, key string, body any, want int) string {
		t.Helper()
		var data []byte
		if body != nil {
			var e error
			data, e = json.Marshal(body)
			if e != nil {
				t.Fatal(e)
			}
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(data))
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: got %d want %d (%s)", method, path, w.Code, want, w.Body.String())
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("missing cache policy")
		}
		for _, secret := range []string{first, second, adminKey} {
			if strings.Contains(w.Body.String(), secret) {
				t.Fatal("secret in admin response")
			}
		}
		return w.Body.String()
	}
	const root = "/api/v1/apps"
	const item = root + "/fixture"
	const host = "app.example.test"
	live := func(domain string, want int) {
		t.Helper()
		r := httptest.NewRequest("GET", "http://"+domain+"/", nil)
		r.RemoteAddr = "127.0.0.1:2345"
		r.Header.Set("Remote-User", "admin")
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("live route got %d want %d", w.Code, want)
		}
	}
	call("GET", "/api/v1/info", "", nil, 401)
	call("GET", "/api/v1/info", "wrong", nil, 401)
	if !strings.Contains(call("GET", "/api/v1/info", adminKey, nil, 200), `"node_id":"fixture"`) {
		t.Fatal("missing node ID")
	}
	app := config.App{ID: "fixture", Domain: host, Upstream: backend.URL, Auth: config.Auth{Type: "bearer", CredentialRef: "fixture-ref"}, Routes: []config.Route{{Path: "/**", Mode: "sso"}}}
	for _, edit := range []func(*config.App){
		func(a *config.App) { a.Domain = "reserved.example.test" }, func(a *config.App) { a.Upstream = "https://upstream.example.test" },
		func(a *config.App) { a.Upstream = "http://127.0.0.1:18082" }, func(a *config.App) { a.Upstream = "http://127.0.0.1:22" },
		func(a *config.App) { a.Upstream = "https://169.254.169.254" }, func(a *config.App) {
			a.Upstream = "https://127.0.0.1:14447"
			a.UpstreamHost = host
			a.UpstreamTLSServerName = "other.example.test"
		},
		func(a *config.App) { a.Routes = append([]config.Route{{Path: "/public", Mode: "public"}}, a.Routes...) },
	} {
		bad := app
		edit(&bad)
		call("POST", root+"/preview", adminKey, upsertReq{App: &bad, Credential: first}, 400)
	}
	if err = store.Set(app.Auth.CredentialRef, []byte(first)); err != nil {
		t.Fatal(err)
	}
	call("PUT", item, adminKey, upsertReq{App: &app, Credential: second}, 400)
	if err = store.Delete(app.Auth.CredentialRef); err != nil {
		t.Fatal(err)
	}
	before := read(appsPath)
	call("PUT", item, adminKey, upsertReq{App: &app, Credential: "unaccepted-fixture"}, 422)
	if store.Has(app.Auth.CredentialRef) || !bytes.Equal(before, read(appsPath)) {
		t.Fatal("failed probe mutated state")
	}
	live(host, 404)
	call("POST", root+"/preview", adminKey, upsertReq{App: &app, Credential: first, Probe: true}, 200)
	if store.Has(app.Auth.CredentialRef) || !bytes.Equal(before, read(appsPath)) {
		t.Fatal("preview mutated state")
	}
	call("PUT", item, adminKey, upsertReq{App: &app, Credential: first}, 200)
	live(host, 200)
	if !strings.Contains(call("GET", root, adminKey, nil, 200), `"has_credential":true`) {
		t.Fatal("missing credential status")
	}
	changed := app
	changed.Upstream = "http://127.0.0.1:" + parsed.Port() + "/"
	call("PUT", item, adminKey, upsertReq{App: &changed, Credential: second}, 400)
	call("POST", item+"/test", adminKey, nil, 200)
	sealed, _, err := store.BackupRaw(app.Auth.CredentialRef)
	if err != nil {
		t.Fatal(err)
	}
	call("POST", item+"/credential", adminKey, credReq{Credential: "unaccepted-fixture"}, 422)
	saved, _, err := store.BackupRaw(app.Auth.CredentialRef)
	if err != nil || !bytes.Equal(sealed, saved) {
		t.Fatal("failed rotation mutated vault")
	}
	call("POST", item+"/credential", adminKey, credReq{Credential: second}, 200)
	changed.Auth.CredentialRef = "fresh-ref"
	call("PUT", item, adminKey, upsertReq{App: &changed}, 400)
	call("PUT", item, adminKey, upsertReq{App: &changed, Credential: first}, 200)
	live(host, 200)
	call("DELETE", item+"?mode=pending&delete_credential=true", adminKey, nil, 200)
	live(host, 503)
	if store.Has(changed.Auth.CredentialRef) {
		t.Fatal("credential not removed")
	}
	call("DELETE", "/api/v1/pending/"+host, adminKey, nil, 200)
	live(host, 404)
	call("PUT", item, adminKey, upsertReq{State: "pending", Domain: host}, 200)
	live(host, 503)
	call("PUT", item, adminKey, upsertReq{App: &changed, Credential: first}, 200)
	live(host, 200)
	call("DELETE", item, adminKey, nil, 200)
	live(host, 404)
	for _, secret := range []string{first, second, adminKey} {
		if bytes.Contains(read(auditPath), []byte(secret)) {
			t.Fatal("secret leaked in audit log")
		}
	}
}
