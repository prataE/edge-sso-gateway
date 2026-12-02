package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `version: 1
listen: 127.0.0.1:18082
applications:
  - id: test
    domain: test.example.test
    upstream: http://127.0.0.1:8888
    auth: {type: bearer, credential_ref: my-reference}
    routes:
      - {path: /v1/private, mode: deny}
      - {path: '/v1/**', mode: passthrough}
      - {path_regex: '^/downloads/[a-z]+$', methods: [GET], mode: public}
      - {path: /admin, mode: sso}
`

func fromString(t *testing.T, value string) (*Config, error) {
	t.Helper()
	name := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(name, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
	return Load(name)
}

func TestRoutes(t *testing.T) {
	cfg, err := fromString(t, sample)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ method, path, mode string }{
		{"GET", "/v1/private", "deny"}, {"GET", "/v1/private/", "deny"}, {"POST", "/v1/models", "passthrough"},
		{"GET", "/v11/models", "deny"}, {"GET", "/v1", "deny"}, {"GET", "/downloads/test", "public"},
		{"POST", "/downloads/test", "deny"}, {"GET", "/admin", "sso"}, {"GET", "/else", "deny"},
	} {
		if got := cfg.Applications[0].RouteMode(tt.method, tt.path); got != tt.mode {
			t.Errorf("%s %s = %s, want %s", tt.method, tt.path, got, tt.mode)
		}
	}
}

func TestValidation(t *testing.T) {
	for _, tt := range []struct{ old, new string }{
		{"127.0.0.1:18082", "0.0.0.0:18082"}, {"127.0.0.1:18082", "127.0.0.1:65536"},
		{"http://127.0.0.1:8888", "http://example.test"}, {"http://127.0.0.1:8888", "https://user:example@example.test"},
		{"credential_ref: my-reference", "credential: invalid-test-value"},
		{"credential_ref: my-reference", "credential_ref: ../../outside"},
		{"mode: deny", "mode: open"},
		{"^/downloads/[a-z]+$", "["},
		{"methods: [GET]", "methods: [get]"},
		{"version: 1", "version: 1\nidentity: {trusted_proxies: [0.0.0.0/0]}"},
		{"version: 1", "version: 1\nidentity: {header: Authorization}"},
	} {
		if _, err := fromString(t, strings.Replace(sample, tt.old, tt.new, 1)); err == nil {
			t.Errorf("accepted invalid configuration for %s", tt.old)
		}
	}
	if _, err := fromString(t, sample+"---\nversion: 2\n"); err == nil {
		t.Fatal("accepted multiple documents")
	}
}

func TestClientTokenConfig(t *testing.T) {
	const clientToken = `version: 1
listen: 127.0.0.1:18082
applications:
  - id: device
    domain: device.example.test
    upstream: http://127.0.0.1:8888
    auth: {type: bearer, credential_ref: my-reference}
    login_url: https://auth.example.test/
    token_passthrough_paths: [/api/auth/login, /api/auth/logout]
    routes: [{path: '/**', mode: client_token}]
`
	cfg, err := fromString(t, clientToken)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Applications[0].RouteMode("GET", "/api/auth/status"); got != "client_token" {
		t.Fatalf("route mode = %s", got)
	}
	for _, tt := range []struct{ old, new string }{
		{"login_url: https://auth.example.test/\n", ""},
		{"login_url: https://auth.example.test/", "login_url: http://auth.example.test/"},
		{"{type: bearer, credential_ref: my-reference}", "{type: cookie, cookie: gateway_auth, credential_ref: my-reference}"},
		{"[/api/auth/login, /api/auth/logout]", "[/api/auth/login, 'bad path']"},
	} {
		if _, err := fromString(t, strings.Replace(clientToken, tt.old, tt.new, 1)); err == nil {
			t.Errorf("accepted invalid client_token configuration for %q", tt.old)
		}
	}
}

func TestProxyAddressConfiguration(t *testing.T) {
	settings := "identity: {trusted_proxies: [192.0.2.1, '2001:db8::/64']}"
	cfg, err := fromString(t, strings.Replace(sample, "version: 1", "version: 1\n"+settings, 1))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Identity.Networks) != 2 || cfg.Identity.Networks[0].String() != "192.0.2.1/32" ||
		cfg.Identity.Networks[1].String() != "2001:db8::/64" {
		t.Fatal("incorrect trusted networks")
	}
}

func TestManagedRegistryValidation(t *testing.T) {
	for _, h := range []string{"Remote-User", "X-Auth-User", "X-Forwarded-User"} {
		if err := (Auth{Type: "none", ForwardUserHeader: h}).compile(); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range []Auth{{Type: "none", CredentialRef: "ref"}, {Type: "none", ForwardUserHeader: "Authorization"}} {
		if a.compile() == nil {
			t.Fatal("invalid credentialless auth accepted")
		}
	}
	p := filepath.Join(t.TempDir(), "apps.json")
	if err := os.WriteFile(p, []byte(`{"version":1,"applications":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	text := "version: 1\nlisten: 127.0.0.1:18082\napps_file: " + filepath.ToSlash(p) + "\n"
	base, err := fromString(t, text)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fromString(t, text+"applications: []\n"); err == nil {
		t.Fatal("inline registry accepted")
	}
	app := App{ID: "one", Domain: "one.example.test", Upstream: "http://127.0.0.1:8080", Auth: Auth{Type: "bearer", CredentialRef: "First"}, Routes: []Route{{Path: "/**", Mode: "sso"}}}
	next := app
	next.ID = "two"
	next.Domain = "two.example.test"
	next.Auth.CredentialRef = "first"
	if _, err = CompileDynamic(base, []App{app, next}, nil); err == nil {
		t.Fatal("duplicate credential accepted")
	}
	for _, addr := range []string{"127.0.0.1:18089", "100.64.12.34:18089", "0.0.0.0:18089", "192.0.2.50:18089"} {
		a := AdminConfig{Listen: addr, TokenFile: p, AllowedDomainSuffix: ".example.test"}
		err := a.compile(p, "127.0.0.1:18082", nil)
		if (err == nil) != (strings.HasPrefix(addr, "127.") || strings.HasPrefix(addr, "100.")) {
			t.Fatalf("unexpected listener policy: %s: %v", addr, err)
		}
	}
	a := AdminConfig{Listen: "127.0.0.1:18089", TokenFile: p, AllowedDomainSuffix: ".example.test", ReservedDomains: []string{"relay.example.test"}}
	if err = a.compile(p, base.Listen, nil); err != nil {
		t.Fatal(err)
	}
	if a.CheckAppPolicy(app, "", base.Listen, false) == nil {
		t.Fatal("empty allowlist allowed upstream")
	}
	a.AllowedUpstreams = []UpstreamRule{{Scheme: "https", CIDR: "127.0.0.1/32", Ports: []int{14447, 18082}, RequireMatchingSNIHost: true}}
	if err = a.compile(p, base.Listen, nil); err != nil {
		t.Fatal(err)
	}
	app.Upstream = "https://127.0.0.1:14447"
	app.UpstreamHost = app.Domain
	app.UpstreamTLSServerName = app.Domain
	if err = a.CheckAppPolicy(app, "", base.Listen, false); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*App){
		func(x *App) { x.Upstream = "https://127.0.0.1:18082" }, func(x *App) { x.Upstream = "https://169.254.169.254" }, func(x *App) { x.Upstream = "https://backend.example.test" },
		func(x *App) { x.UpstreamTLSServerName = "relay.example.test" }, func(x *App) { x.Domain = "relay.example.test" },
		func(x *App) { x.Routes = append([]Route{{Path: "/open", Mode: "public"}}, x.Routes...) }, func(x *App) { x.Routes = append([]Route{{Path: "/open", Mode: "passthrough"}}, x.Routes...) },
	} {
		bad := app
		edit(&bad)
		if a.CheckAppPolicy(bad, "", base.Listen, false) == nil {
			t.Fatal("invalid upstream or routing policy accepted")
		}
	}
}

func TestCompiledAppsRoundTrip(t *testing.T) {
	base := &Config{AppsFile: filepath.Join(t.TempDir(), "apps.json")}
	apps := []App{{ID: "app", Domain: "app.example.test", Upstream: "http://127.0.0.1:8080", Auth: Auth{Type: "none"}, Routes: []Route{{Path: "/**", Mode: "sso"}}}}
	first, err := CompileDynamic(base, apps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.Applications[0].Origin == nil {
		t.Fatal("expected compiled origin")
	}
	encoded, err := MarshalApps(first.Applications, nil)
	if err != nil || strings.Contains(string(encoded), `"-":`) {
		t.Fatalf("invalid registry serialization: %v", err)
	}
	next, err := CompileDynamic(first, first.Applications, []string{"offline.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if len(next.Applications) != 1 || next.Applications[0].Origin == nil || len(next.PendingDomains) != 1 || next.PendingDomains[0] != "offline.example.test" {
		t.Fatal("registry round trip lost routing state")
	}
}
