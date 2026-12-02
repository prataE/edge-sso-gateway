package controlplane

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/prataE/edge-sso-gateway/internal/config"
)

const fixtureToken = "fixture-control-plane-token-length-32"

func tokenFixture(t *testing.T, value string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}
func testConfig(t *testing.T, origin string) *Config {
	return &Config{Version: 1, UIListen: "127.0.0.1:18093", APIListen: "127.0.0.1:18094", TokenFile: tokenFixture(t, fixtureToken), AllowedUsers: []string{"admin"}, UserHeader: "Remote-User", Nodes: []NodeConfig{{ID: "edge", DisplayName: "Test edge", DomainSuffix: ".example.test", URL: origin, TokenFile: tokenFixture(t, fixtureToken), DefaultRouteMode: "oidc_sso", RelayUpstream: "https://127.0.0.1:14447"}}}
}
func TestConfigFailsClosed(t *testing.T) {
	for name, mutate := range map[string]func(*Config){
		"public UI": func(c *Config) { c.UIListen = "8.8.8.8:18093" }, "public API": func(c *Config) { c.APIListen = "8.8.8.8:18094" },
		"public node": func(c *Config) { c.Nodes[0].URL = "http://8.8.8.8:18091" }, "DNS node": func(c *Config) { c.Nodes[0].URL = "http://localhost:18091" },
		"short token": func(c *Config) { c.TokenFile = tokenFixture(t, "short") }, "short node token": func(c *Config) { c.Nodes[0].TokenFile = tokenFixture(t, "short") },
	} {
		t.Run(name, func(t *testing.T) {
			c := testConfig(t, "http://127.0.0.1:18091")
			mutate(c)
			if c.Validate() == nil {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}
}
func TestPresets(t *testing.T) {
	c := testConfig(t, "http://127.0.0.1:18091")
	for _, spec := range presets {
		r := ManageAppRequest{ID: "demo", Preset: spec.ID, Domain: "demo.example.test", Upstream: "http://127.0.0.1:8443", CredentialRef: "demo-ref", Cookie: "session"}
		switch spec.ID {
		case "codexhost_relay":
			r.Upstream = ""
		case "trusted_header_service", "pending":
			r.CredentialRef = ""
		case "api_login_service":
			r.Auth = &config.Auth{}
		case "raw":
			r.App = &config.App{ID: "demo", Domain: r.Domain}
		}
		id, p, e := CompileRequest(c.Nodes[0], r)
		if e != nil || id != "demo" {
			t.Fatalf("%s: %s %v", spec.ID, id, e)
		}
		switch spec.ID {
		case "pending":
			if p["state"] != "pending" {
				t.Fatal(p)
			}
		case "codexhost_relay":
			a := p["app"].(*config.App)
			if len(a.Routes) != 3 || !a.OIDCDeviceTokenCompat || a.StripQuery[0] != "token" || a.UpstreamTLSServerName != r.Domain {
				t.Fatal("bad relay preset")
			}
		case "trusted_header_service":
			if p["app"].(*config.App).Auth.ForwardUserHeader != "Remote-User" {
				t.Fatal("missing user header")
			}
		}
	}
}
func TestControlPlane(t *testing.T) {
	fixtureCredential := "test-backend-private-credential"
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+fixtureToken {
			t.Error("missing node authorization")
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/info":
			io.WriteString(w, `{"node_id":"edge","mode":"oidc","app_count":2,"pending_count":1,"snapshot_fresh":true,"snapshot_version":5}`)
		case "/api/v1/apps":
			io.WriteString(w, `{"applications":[],"pending_domains":[]}`)
		case "/api/v1/apps/preview", "/api/v1/apps/demo", "/api/v1/apps/demo/credential":
			if r.Method != "DELETE" {
				var payload map[string]any
				if json.NewDecoder(r.Body).Decode(&payload) != nil || payload["credential"] != fixtureCredential {
					t.Error("node should receive expected credential")
				}
			}
			io.WriteString(w, `{"ok":true}`)
		case "/api/v1/apps/demo/test":
			io.WriteString(w, `{"authenticated":true,"status":200}`)
		case "/api/v1/revocation/revoke-all":
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
			io.WriteString(w, `{}`)
		}
	}))
	defer mock.Close()
	cfg := testConfig(t, mock.URL)
	cfg.AuditLog = filepath.Join(t.TempDir(), "audit")
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	offline := cfg.Nodes[0]
	offline.ID = "offline"
	offline.URL = dead.URL
	offline.DefaultRouteMode = "sso"
	cfg.Nodes = append(cfg.Nodes, offline)
	if runtime.GOOS != "windows" {
		dir, err := os.MkdirTemp("", "cp-sock-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		path := filepath.Join(dir, "socket")
		ln, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/revoke-all" {
				t.Error("unexpected publisher operation")
			}
			w.WriteHeader(204)
		})}
		defer srv.Close()
		go srv.Serve(ln)
		cfg.SnapshotPublisher = &PublisherConfig{Socket: path, Scope: "fixture"}
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	call := func(h http.Handler, method, path, body string, headers map[string]string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status || strings.Contains(w.Body.String(), fixtureToken) || strings.Contains(w.Body.String(), fixtureCredential) {
			t.Fatalf("%s %s got %d want %d", method, path, w.Code, status)
		}
		return w
	}
	ui, api := s.UIHandler(), s.APIHandler()
	auth := map[string]string{"Authorization": "Bearer " + fixtureToken}
	user := map[string]string{"Remote-User": "admin"}
	call(ui, "GET", "/", "", nil, 401)
	if w := call(ui, "GET", "/", "", user, 200); !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("missing CSP")
	}
	call(ui, "GET", "/assets/app.js", "", user, 200)
	root := "/api/v1/nodes/edge/apps"
	call(ui, "POST", root+"/demo/test", "", user, 403)
	call(ui, "POST", root+"/demo/test", "", map[string]string{"Remote-User": "admin", "X-SSO-Admin-CSRF": "1", "Sec-Fetch-Site": "cross-site"}, 403)
	call(ui, "POST", root+"/demo/test", "", map[string]string{"Remote-User": "admin", "X-SSO-Admin-CSRF": "1"}, 200)
	call(api, "GET", "/api/v1/overview", "", nil, 401)
	if w := call(api, "GET", "/api/v1/overview", "", auth, 200); !strings.Contains(w.Body.String(), `"online":false`) || !strings.Contains(w.Body.String(), `"snapshot_fresh":true`) {
		t.Fatal("bad aggregation")
	}
	body := `{"preset":"bearer_service","id":"demo","domain":"demo.example.test","upstream":"http://127.0.0.1:8080","credential_ref":"demo-ref","credential":"` + fixtureCredential + `"}`
	call(api, "POST", root+"/preview", body, auth, 200)
	call(api, "PUT", root+"/demo", body, auth, 200)
	call(api, "POST", root+"/demo/credential", `{"credential":"`+fixtureCredential+`"}`, auth, 200)
	call(api, "DELETE", root+"/demo", "", auth, 200)
	call(api, "POST", "/api/v1/revocation/revoke-all", "", auth, 200)
	call(api, "POST", "/mcp", "", nil, 401)
	call(api, "POST", "/mcp", "", map[string]string{"Authorization": "Bearer " + fixtureToken, "Origin": "https://site.example.test"}, 403)
	mcpAuth := map[string]string{"Authorization": "Bearer " + fixtureToken, "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
	rpc := func(method, params string) string {
		t.Helper()
		w := call(api, "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`, mcpAuth, 200)
		if strings.Contains(w.Body.String(), `"isError":true`) {
			t.Fatalf("RPC %s reported tool error", method)
		}
		return w.Body.String()
	}
	if !strings.Contains(rpc("initialize", `{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}`), `"protocolVersion"`) {
		t.Fatal("initialize failed")
	}
	if !strings.Contains(rpc("tools/list", `{}`), `sso_revoke_sessions`) {
		t.Fatal("tools list failed")
	}
	for _, a := range []string{`{"name":"sso_list_nodes","arguments":{}}`, `{"name":"sso_list_apps","arguments":{"node":"edge"}}`, `{"name":"sso_test_app","arguments":{"node":"edge","id":"demo"}}`, `{"name":"sso_revoke_sessions","arguments":{"action":"revoke-all"}}`} {
		rpc("tools/call", a)
	}
	rpc("tools/call", `{"name":"sso_upsert_app","arguments":`+strings.Replace(body, "{", `{"node":"edge",`, 1)+`}`)
	log, err := os.ReadFile(cfg.AuditLog)
	if err != nil || bytes.Contains(log, []byte(fixtureCredential)) || bytes.Contains(log, []byte(fixtureToken)) {
		t.Fatal("audit missing or leaked secrets")
	}
}
