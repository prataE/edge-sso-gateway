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
