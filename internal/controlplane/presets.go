package controlplane

import (
	"errors"
	"regexp"
	"strings"

	"github.com/prataE/edge-sso-gateway/internal/config"
)

type PresetSpec struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

var presets = []PresetSpec{
	{"codexhost_relay", "CodexHost relay"}, {"bearer_service", "Bearer token"},
	{"cookie_service", "Cookie"}, {"api_login_service", "API login"},
	{"trusted_header_service", "Trusted identity header"}, {"pending", "Pending domain"}, {"raw", "Raw application"},
}

type ManageAppRequest struct {
	ID                string       `json:"id"`
	Preset            string       `json:"preset"`
	Domain            string       `json:"domain"`
	Upstream          string       `json:"upstream"`
	CredentialRef     string       `json:"credential_ref"`
	Credential        string       `json:"credential"`
	Cookie            string       `json:"cookie"`
	ForwardUserHeader string       `json:"forward_user_header"`
	TestPath          string       `json:"test_path"`
	TestStatus        int          `json:"test_status"`
	StripQuery        []string     `json:"strip_query"`
	Auth              *config.Auth `json:"auth"`
	App               *config.App  `json:"app"`
	Probe             bool         `json:"probe"`
}

var label = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func domainOK(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, p := range strings.Split(s, ".") {
		if !label.MatchString(p) {
			return false
		}
	}
	return true
}

// CompileRequest expands an enrollment preset. The node remains the authority
// for allowed upstreams, credential bindings, and verify-before-publish.
func CompileRequest(node NodeConfig, req ManageAppRequest) (string, map[string]any, error) {
	id, domain := req.ID, strings.ToLower(strings.TrimSpace(req.Domain))
	if req.Preset == "raw" && req.App != nil {
		if id == "" {
			id = req.App.ID
		}
		domain = strings.ToLower(req.App.Domain)
	}
	if id == "" && domainOK(domain) {
		id = strings.SplitN(domain, ".", 2)[0]
	}
	if !config.ValidRef(id) || !domainOK(domain) || !strings.HasSuffix(domain, node.DomainSuffix) || domain == strings.TrimPrefix(node.DomainSuffix, ".") {
		return "", nil, errors.New("invalid application ID or domain for node")
	}
	payload := map[string]any{"probe": req.Probe}
	if req.Preset == "pending" {
		if req.Credential != "" || req.App != nil || req.Auth != nil {
			return "", nil, errors.New("pending domains do not accept application credentials")
		}
		payload["state"], payload["domain"] = "pending", domain
		return id, payload, nil
	}
	if req.Credential != "" {
		payload["credential"] = req.Credential
	}
	if req.Preset == "raw" {
		if req.App == nil || req.App.ID != id {
			return "", nil, errors.New("raw application requires matching ID")
		}
		payload["app"] = req.App
		return id, payload, nil
	}
	if req.App != nil || (req.Auth != nil && req.Preset != "api_login_service") {
		return "", nil, errors.New("unexpected raw configuration")
	}
	app := config.App{ID: id, Domain: domain, Upstream: req.Upstream, Auth: config.Auth{CredentialRef: req.CredentialRef}, StripQuery: req.StripQuery, Routes: []config.Route{{Path: "/**", Mode: node.DefaultRouteMode}}}
	if req.TestPath != "" || req.TestStatus != 0 {
		app.Test = config.Check{Method: "GET", Path: req.TestPath, Status: req.TestStatus}
		if app.Test.Path == "" {
			app.Test.Path = "/"
		}
		if app.Test.Status == 0 {
			app.Test.Status = 200
		}
	}
	switch req.Preset {
	case "codexhost_relay":
		if app.Upstream == "" {
			app.Upstream = node.RelayUpstream
		}
		app.UpstreamHost, app.UpstreamTLSServerName = domain, domain
		app.Auth.Type = "bearer"
		app.StripQuery = []string{"token"}
		app.Test = config.Check{Method: "GET", Path: "/api/auth/status", Status: 200, JSONEquals: map[string]any{"authenticated": true}}
		if node.DefaultRouteMode == "oidc_sso" {
			app.OIDCDeviceTokenCompat = true
			app.Routes = append([]config.Route{{Path: "/api/auth/login", Methods: []string{"POST"}, Mode: "client_token"}, {Path: "/api/auth/logout", Methods: []string{"POST"}, Mode: "client_token"}}, app.Routes...)
		}
	case "bearer_service":
		app.Auth.Type = "bearer"
	case "cookie_service":
		if req.Cookie == "" {
			return "", nil, errors.New("cookie name is required")
		}
		app.Auth.Type, app.Auth.Cookie = "cookie", req.Cookie
	case "api_login_service":
		if req.Auth == nil {
			return "", nil, errors.New("API login configuration is required")
		}
		app.Auth = *req.Auth
		app.Auth.Type = "api_login"
		if req.CredentialRef != "" {
			app.Auth.CredentialRef = req.CredentialRef
		}
	case "trusted_header_service":
		if req.Credential != "" || req.CredentialRef != "" {
			return "", nil, errors.New("trusted header services do not accept credentials")
		}
		app.Auth.Type, app.Auth.ForwardUserHeader = "none", req.ForwardUserHeader
		if app.Auth.ForwardUserHeader == "" {
			app.Auth.ForwardUserHeader = "Remote-User"
		}
	default:
		return "", nil, errors.New("unknown preset")
	}
	if app.Upstream == "" || (app.Auth.Type != "none" && !config.ValidRef(app.Auth.CredentialRef)) {
		return "", nil, errors.New("upstream and applicable credential reference required")
	}
	payload["app"] = &app
	return id, payload, nil
}
