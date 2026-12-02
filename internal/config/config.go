package config

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Admin             *AdminConfig `yaml:"admin"`
	AppsFile          string       `yaml:"apps_file"`
	Version           int          `yaml:"version"`
	Listen            string       `yaml:"listen"`
	Identity          Identity     `yaml:"identity"`
	Applications      []App        `yaml:"applications"`
	PendingDomains    []string     `yaml:"pending_domains"`
	UnknownHostStatus int          `yaml:"unknown_host_status"`
}

type Identity struct {
	OIDC           *OIDCConfig    `yaml:"oidc"`
	Header         string         `yaml:"header"`
	AllowedUsers   []string       `yaml:"allowed_users"`
	TrustedProxies []string       `yaml:"trusted_proxies"`
	Networks       []netip.Prefix `yaml:"-"`
	StripHeaders   []string       `yaml:"strip_headers"`
	StripCookies   []string       `yaml:"strip_cookies"`
}

type App struct {
	UpstreamTLSServerName string   `yaml:"upstream_tls_server_name" json:"upstream_tls_server_name,omitempty"`
	UpstreamHost          string   `yaml:"upstream_host" json:"upstream_host,omitempty"`
	AllowedUsers          []string `yaml:"allowed_users" json:"allowed_users,omitempty"`
	AllowedGroups         []string `yaml:"allowed_groups" json:"allowed_groups,omitempty"`
	OIDCDeviceTokenCompat bool     `yaml:"oidc_device_token_compat" json:"oidc_device_token_compat,omitempty"`
	ID                    string   `yaml:"id" json:"id,omitempty"`
	Domain                string   `yaml:"domain" json:"domain,omitempty"`
	Upstream              string   `yaml:"upstream" json:"upstream,omitempty"`
	Origin                *url.URL `yaml:"-" json:"-,omitempty"`
	Auth                  Auth     `yaml:"auth" json:"auth,omitempty"`
	StripQuery            []string `yaml:"strip_query" json:"strip_query,omitempty"`
	StripSSOHeaders       []string `yaml:"strip_sso_headers" json:"strip_sso_headers,omitempty"`
	LoginURL              string   `yaml:"login_url" json:"login_url,omitempty"`
	TokenPassthroughPaths []string `yaml:"token_passthrough_paths" json:"token_passthrough_paths,omitempty"`
	Test                  Check    `yaml:"test" json:"test,omitempty"`
	Routes                []Route  `yaml:"routes" json:"routes,omitempty"`
}

type Auth struct {
	ForwardUserHeader      string       `yaml:"forward_user_header" json:"forward_user_header,omitempty"`
	Type                   string       `yaml:"type" json:"type,omitempty"`
	CredentialRef          string       `yaml:"credential_ref" json:"credential_ref,omitempty"`
	Cookie                 string       `yaml:"cookie" json:"cookie,omitempty"`
	Header                 string       `yaml:"header" json:"header,omitempty"`
	CaptureCookies         []string     `yaml:"capture_cookies" json:"capture_cookies,omitempty"`
	BrowserCookieAllowlist []string     `yaml:"browser_cookie_allowlist" json:"browser_cookie_allowlist,omitempty"`
	Login                  *Login       `yaml:"login" json:"login,omitempty"`
	Verify                 *Check       `yaml:"verify" json:"verify,omitempty"`
	Refresh                *Check       `yaml:"refresh" json:"refresh,omitempty"`
	Invalidation           Invalidation `yaml:"invalidation" json:"invalidation,omitempty"`
	LogoutPaths            []string     `yaml:"logout_paths" json:"logout_paths,omitempty"`
}

type Login struct {
	Check    `yaml:",inline"`
	BodyType string            `yaml:"body_type" json:"body_type,omitempty"`
	Body     map[string]string `yaml:"body" json:"body,omitempty"`
	Mode     string            `yaml:"mode" json:"mode,omitempty"`
}

type Check struct {
	Method     string         `yaml:"method" json:"method,omitempty"`
	Path       string         `yaml:"path" json:"path,omitempty"`
	Status     int            `yaml:"status" json:"status,omitempty"`
	JSONEquals map[string]any `yaml:"json_equals" json:"json_equals,omitempty"`
}

type Invalidation struct {
	JSONEquals    map[string]any `yaml:"json_equals" json:"json_equals,omitempty"`
	RedirectPaths []string       `yaml:"redirect_paths" json:"redirect_paths,omitempty"`
}

type Route struct {
	Path    string   `yaml:"path" json:"path,omitempty"`
	Regex   string   `yaml:"path_regex" json:"path_regex,omitempty"`
	Methods []string `yaml:"methods" json:"methods,omitempty"`
	Mode    string   `yaml:"mode" json:"mode,omitempty"`
	pattern *regexp.Regexp
}

var refPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
var labelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var tokenPattern = regexp.MustCompile("^[a-zA-Z0-9!#$%&'*+.^_`|~-]+$")

func ValidRef(ref string) bool { return refPattern.MatchString(ref) }

func Load(name string) (*Config, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, errors.New("cannot open configuration")
	}
	defer f.Close()
	cfg := Config{Identity: Identity{Header: "Remote-User", AllowedUsers: []string{"admin"}}}
	d := yaml.NewDecoder(f)
	d.KnownFields(true)
	if d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid configuration YAML")
	}
	host, port, err := net.SplitHostPort(cfg.Listen)
	n, _ := strconv.Atoi(port)
	if cfg.Version != 1 || err != nil || !net.ParseIP(host).IsLoopback() || n < 1 || n > 65535 {
		return nil, errors.New("require version 1 and a loopback IP and port")
	}
	if err := cfg.Identity.compile(); err != nil {
		return nil, err
	}
	if cfg.Admin != nil {
		if err := cfg.Admin.compile(cfg.AppsFile, cfg.Listen, cfg.Identity.OIDC); err != nil {
			return nil, err
		}
	}
	if cfg.AppsFile != "" {
		if !filepath.IsAbs(cfg.AppsFile) || cfg.Applications != nil || cfg.PendingDomains != nil {
			return nil, errors.New("apps_file must be absolute and exclusive of inline routes")
		}
		doc, err := loadApps(cfg.AppsFile)
		if err != nil {
			return nil, err
		}
		return CompileDynamic(&cfg, doc.Applications, doc.PendingDomains)
	}
	if len(cfg.Applications) == 0 {
		return nil, errors.New("at least one application required")
	}
	return compileRoutes(&cfg)
}

func compileRoutes(cfg *Config) (*Config, error) {
	refs := make(map[string]bool)
	hosts, ids := make(map[string]bool), make(map[string]bool)
	for i := range cfg.Applications {
		app := &cfg.Applications[i]
		app.Domain = strings.ToLower(app.Domain)
		if !ValidRef(app.ID) || !validHost(app.Domain) || ids[app.ID] || hosts[app.Domain] {
			return nil, fmt.Errorf("application %d has an invalid or duplicate id or domain", i+1)
		}
		if cfg.AppsFile != "" && app.Auth.Type != "none" {
			ref := strings.ToLower(app.Auth.CredentialRef)
			if refs[ref] {
				return nil, errors.New("duplicate application credential reference")
			}
			refs[ref] = true
		}
		ids[app.ID], hosts[app.Domain] = true, true
		if err := app.compile(); err != nil {
			return nil, fmt.Errorf("application %d: %w", i+1, err)
		}
	}
	if err := cfg.compileOIDC(); err != nil {
		return nil, err
	}
	if cfg.UnknownHostStatus == 0 {
		cfg.UnknownHostStatus = http.StatusForbidden
	}
	if cfg.UnknownHostStatus != http.StatusForbidden && cfg.UnknownHostStatus != http.StatusNotFound {
		return nil, errors.New("invalid unknown host status")
	}
	for i, domain := range cfg.PendingDomains {
		domain = strings.ToLower(domain)
		if !validHost(domain) || hosts[domain] || (cfg.Identity.OIDC != nil && domain == cfg.Identity.OIDC.CallbackHost) {
			return nil, errors.New("invalid or duplicate pending domain")
		}
		cfg.PendingDomains[i], hosts[domain] = domain, true
	}
	return cfg, nil
}

func validHost(host string) bool {
	if len(host) > 253 || net.ParseIP(host) != nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !labelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

func (id *Identity) compile() error {
	if !headerAllowed(id.Header) || len(id.AllowedUsers) == 0 {
		return errors.New("invalid identity header or empty allowed user list")
	}
	for _, user := range id.AllowedUsers {
		if user == "" || strings.ContainsAny(user, ",\r\n\t ") {
			return errors.New("invalid allowed user")
		}
	}
	for _, header := range id.StripHeaders {
		if !tokenPattern.MatchString(header) {
			return errors.New("invalid internal header name")
		}
	}
	for _, cookie := range id.StripCookies {
		if !tokenPattern.MatchString(cookie) {
			return errors.New("invalid internal cookie name")
		}
	}
	for _, address := range id.TrustedProxies {
		prefix, err := netip.ParsePrefix(address)
		if err != nil {
			ip, err := netip.ParseAddr(address)
			if err != nil || ip.Zone() != "" {
				return errors.New("invalid trusted proxy address")
			}
			prefix = netip.PrefixFrom(ip, ip.BitLen())
		}
		if prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return errors.New("invalid trusted proxy network")
		}
		id.Networks = append(id.Networks, prefix.Masked())
	}
	return nil
}

func headerAllowed(name string) bool {
	if !tokenPattern.MatchString(name) || strings.Contains(name, "_") {
		return false
	}
	name = strings.ToLower(name)
	return !strings.HasPrefix(name, "x-forwarded-") && !slices.Contains([]string{
		"authorization", "proxy-authorization", "cookie", "set-cookie", "host", "forwarded",
		"connection", "upgrade", "te", "trailer", "transfer-encoding", "keep-alive", "proxy-connection",
		"origin", "referer", "content-type", "content-length", "x-api-key",
	}, name)
}

func (app *App) compile() error {
	origin, err := url.Parse(app.Upstream)
	if err != nil || origin.Hostname() == "" || origin.User != nil ||
		(origin.Path != "" && origin.Path != "/") || origin.RawPath != "" || origin.Fragment != "" ||
		origin.RawQuery != "" || origin.ForceQuery || (origin.Scheme != "https" &&
		!(origin.Scheme == "http" && net.ParseIP(origin.Hostname()).IsLoopback())) {
		return errors.New("upstream must be an HTTPS or literal loopback HTTP origin")
	}
	if p := origin.Port(); p != "" {
		n, _ := strconv.Atoi(p)
		if n < 1 || n > 65535 {
			return errors.New("invalid upstream port")
		}
	}
	for _, host := range []string{app.UpstreamTLSServerName, app.UpstreamHost} {
		if host != "" && (origin.Scheme != "https" || !validHost(host)) {
			return errors.New("invalid upstream TLS or HTTP host override")
		}
	}
	app.Origin = origin
	for i := range app.Routes {
		r := &app.Routes[i]
		switch r.Mode {
		case "sso", "passthrough", "public", "deny", "client_token", "oidc_sso":
		default:
			return fmt.Errorf("route %d has an invalid mode", i+1)
		}
		for _, method := range r.Methods {
			if !tokenPattern.MatchString(method) || method != strings.ToUpper(method) {
				return errors.New("invalid route method")
			}
		}
		switch {
		case r.Path == "" && r.Regex != "":
			r.pattern, err = regexp.Compile(r.Regex)
			if err != nil {
				return fmt.Errorf("route %d has an invalid regular expression", i+1)
			}
		case r.Regex == "" && (validPath(r.Path) || r.Path == "/**" || (strings.HasSuffix(r.Path, "/**") && validPath(strings.TrimSuffix(r.Path, "/**")))):
		default:
			return fmt.Errorf("route %d must have one valid path selector", i+1)
		}
	}
	for _, name := range append(slices.Clone(app.StripSSOHeaders), app.StripQuery...) {
		if !tokenPattern.MatchString(name) {
			return errors.New("invalid strip field name")
		}
	}
	for _, p := range app.TokenPassthroughPaths {
		if !validPath(p) {
			return errors.New("invalid token passthrough path")
		}
	}
	// client_token routes let a caller present the application's own bearer
	// credential directly. The fallback for callers without a valid token is a
	// redirect to the external login portal, so a login URL is mandatory, and
	// only bearer authentication has a single comparable credential.
	clientToken := false
	for _, r := range app.Routes {
		if r.Mode == "client_token" {
			clientToken = true
		}
	}
	if clientToken {
		if app.Auth.Type != "bearer" {
			return errors.New("client_token routes require bearer authentication")
		}
		login, err := url.Parse(app.LoginURL)
		if err != nil || login.Scheme != "https" || login.Hostname() == "" || login.User != nil ||
			login.RawQuery != "" || login.Fragment != "" {
			return errors.New("client_token routes require a valid https login_url")
		}
	}
	if app.Test.Path != "" && !app.Test.valid(http.MethodGet) {
		return errors.New("invalid application test")
	}
	return app.Auth.compile()
}

func userHeaderAllowed(name string) bool {
	switch strings.ToLower(name) {
	case "remote-user", "x-auth-user", "x-forwarded-user":
		return true
	}
	return false
}

func (a Auth) compile() error {
	if a.ForwardUserHeader != "" && !userHeaderAllowed(a.ForwardUserHeader) {
		return errors.New("invalid forwarded user header")
	}
	if a.Type == "none" {
		if a.CredentialRef != "" || a.Cookie != "" || a.Header != "" || a.Login != nil || a.Verify != nil || a.Refresh != nil || len(a.CaptureCookies) != 0 || len(a.BrowserCookieAllowlist) != 0 || len(a.LogoutPaths) != 0 || len(a.Invalidation.JSONEquals) != 0 || len(a.Invalidation.RedirectPaths) != 0 {
			return errors.New("none authentication cannot use backend credentials or sessions")
		}
		return nil
	}
	if !ValidRef(a.CredentialRef) {
		return errors.New("invalid credential reference")
	}
	managed := slices.Clone(a.CaptureCookies)
	if a.Cookie != "" {
		managed = append(managed, a.Cookie)
	}
	for _, name := range append(slices.Clone(managed), a.BrowserCookieAllowlist...) {
		if !tokenPattern.MatchString(name) || name == "sso_gateway_pause" {
			return errors.New("invalid cookie name")
		}
	}
	for _, name := range a.BrowserCookieAllowlist {
		if slices.Contains(managed, name) {
			return errors.New("managed cookies cannot be browser-allowlisted")
		}
	}
	switch a.Type {
	case "bearer", "basic", "cookie", "header":
		if a.Login != nil || a.Verify != nil || a.Refresh != nil || len(a.CaptureCookies) != 0 ||
			(a.Type == "cookie") != (a.Cookie != "") || (a.Type == "header") != (a.Header != "") ||
			(a.Type == "header" && !headerAllowed(a.Header) && !strings.EqualFold(a.Header, "X-Api-Key")) {
			return errors.New("invalid static authentication configuration")
		}
	case "api_login":
		if a.Cookie != "" || a.Header != "" || len(a.CaptureCookies) == 0 ||
			a.Login == nil || a.Verify == nil || !a.Login.Check.valid(http.MethodPost, http.MethodPut, http.MethodPatch) ||
			!a.Verify.valid(http.MethodGet) || len(a.Verify.JSONEquals) == 0 ||
			(a.Refresh != nil && !a.Refresh.valid(http.MethodPost)) {
			return errors.New("invalid API authentication configuration")
		}
		if (a.Login.BodyType != "json" && a.Login.BodyType != "form") || len(a.Login.Body) == 0 ||
			(a.Login.Mode != "" && a.Login.Mode != "admin") {
			return errors.New("invalid login body configuration")
		}
		for key, field := range a.Login.Body {
			if !ValidRef(key) || !ValidRef(field) || (key == "mode" && a.Login.Mode != "") {
				return errors.New("invalid login body field")
			}
		}
	default:
		return errors.New("unknown authentication type")
	}
	for _, p := range append(slices.Clone(a.LogoutPaths), a.Invalidation.RedirectPaths...) {
		if !validPath(p) {
			return errors.New("invalid authentication path")
		}
	}
	if !validJSON(a.Invalidation.JSONEquals) {
		return errors.New("invalid invalidation condition")
	}
	return nil
}

func validPath(p string) bool {
	return strings.HasPrefix(p, "/") && !strings.ContainsAny(p, "*%?#\\\r\n\t ") &&
		(p == "/" || path.Clean(p) == strings.TrimSuffix(p, "/"))
}

func (c Check) valid(methods ...string) bool {
	return validPath(c.Path) && slices.Contains(methods, c.Method) &&
		c.Status >= 200 && c.Status < 300 && validJSON(c.JSONEquals)
}

func validJSON(fields map[string]any) bool {
	for key, v := range fields {
		if !ValidRef(key) {
			return false
		}
		switch v.(type) {
		case string, bool, int, float64:
		default:
			return false
		}
	}
	return true
}

func (app *App) RouteMode(method, path string) string {
	for _, r := range app.Routes {
		if len(r.Methods) != 0 && !slices.Contains(r.Methods, method) {
			continue
		}
		switch {
		case r.pattern != nil:
			if r.pattern.MatchString(path) {
				return r.Mode
			}
		case strings.HasSuffix(r.Path, "/**"):
			if strings.HasPrefix(path, strings.TrimSuffix(r.Path, "**")) {
				return r.Mode
			}
		case r.Path == path || (r.Mode == "deny" && r.Path == strings.TrimSuffix(path, "/")):
			return r.Mode
		}
	}
	return "deny"
}
