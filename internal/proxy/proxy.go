package proxy

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prataE/edge-sso-gateway/internal/auth"
	"github.com/prataE/edge-sso-gateway/internal/config"
	"github.com/prataE/edge-sso-gateway/internal/identity"
	"github.com/prataE/edge-sso-gateway/internal/session"
	"github.com/prataE/edge-sso-gateway/internal/vault"
)

const pauseCookie = "sso_gateway_pause"
const resumePath = "/_sso/resume"
const pauseDuration = 30 * 24 * time.Hour

type Gateway struct {
	oidc     *oidcGateway
	routes   atomic.Pointer[routeTable]
	identity config.Identity
	store    *vault.Store
	rt       http.RoundTripper
	logger   *slog.Logger
	reloadMu sync.Mutex
}

type routeTable struct {
	hosts, apps       map[string]*appProxy
	pending           map[string]bool
	unknownHostStatus int
}

type appProxy struct {
	config            *config.App
	logger            *slog.Logger
	base              http.RoundTripper
	client            *auth.Client
	session           *session.Manager
	store             *vault.Store
	privateCookies    map[string]bool
	sso, pass, public *httputil.ReverseProxy
	clientProxy       *httputil.ReverseProxy
}

// tokenCookieNames are the device token cookies a native client presents.
// They are the only credential the gateway accepts directly from a caller;
// a ?token= query parameter is never treated as a credential.
var tokenCookieNames = []string{"__Host-codexhost_token", "codexhost_token"}

func Transport() *http.Transport {
	rt := http.DefaultTransport.(*http.Transport).Clone()
	rt.Proxy = nil
	rt.DialContext = (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	rt.ResponseHeaderTimeout = 20 * time.Second
	rt.MaxIdleConnsPerHost = 32
	return rt
}

func New(cfg *config.Config, store *vault.Store, logger *slog.Logger, rt http.RoundTripper) *Gateway {
	g := &Gateway{identity: cfg.Identity, store: store, logger: logger, rt: rt}
	g.routes.Store(g.buildRoutes(cfg, nil))
	return g
}

func (g *Gateway) buildRoutes(cfg *config.Config, old *routeTable) *routeTable {
	table := &routeTable{hosts: make(map[string]*appProxy), apps: make(map[string]*appProxy), pending: make(map[string]bool), unknownHostStatus: cfg.UnknownHostStatus}
	for _, domain := range cfg.PendingDomains {
		table.pending[domain] = true
	}
	if table.unknownHostStatus == 0 {
		table.unknownHostStatus = http.StatusForbidden
	}
	private := map[string]bool{pauseCookie: true, "authelia_session": true, "codexhost_token": true, "__Host-codexhost_token": true}
	if cfg.Identity.OIDC != nil {
		for _, name := range []string{browserCookie, flowCookie, "__Host-gz_renew", cfg.Identity.OIDC.Session.CookieName} {
			private[name] = true
		}
	}
	for _, name := range cfg.Identity.StripCookies {
		private[name] = true
	}
	for _, app := range cfg.Applications {
		if app.Auth.Cookie != "" {
			private[app.Auth.Cookie] = true
		}
		for _, name := range app.Auth.CaptureCookies {
			private[name] = true
		}
	}
	for i := range cfg.Applications {
		cfgApp := &cfg.Applications[i]
		app := &appProxy{config: cfgApp, logger: g.logger.With("app", cfgApp.ID), base: auth.TransportForApp(g.rt, cfgApp), store: g.store, privateCookies: private}
		app.client = auth.NewClient(cfgApp, app.logger, g.rt)
		if cfgApp.Auth.Type == "api_login" {
			if old != nil {
				prev := old.apps[cfgApp.ID]
				if prev != nil && prev.session != nil && prev.config.Domain == cfgApp.Domain && prev.config.Upstream == cfgApp.Upstream && prev.config.UpstreamHost == cfgApp.UpstreamHost && prev.config.UpstreamTLSServerName == cfgApp.UpstreamTLSServerName && reflect.DeepEqual(prev.config.Auth, cfgApp.Auth) {
					app.session = prev.session
				}
			}
			if app.session == nil {
				app.session = session.New(app.client, g.store)
			}
		}
		app.sso, app.pass, app.public = app.reverseProxy("sso"), app.reverseProxy("passthrough"), app.reverseProxy("public")
		for _, route := range cfgApp.Routes {
			if route.Mode == "client_token" {
				app.clientProxy = app.reverseProxy("client")
				break
			}
		}
		table.hosts[cfgApp.Domain], table.apps[cfgApp.ID] = app, app
	}
	return table
}

// Reload swaps an already validated registry without replacing identity state.
func (g *Gateway) Reload(cfg *config.Config) error {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()
	if !reflect.DeepEqual(cfg.Identity, g.identity) {
		return errors.New("reload cannot change identity settings")
	}
	g.routes.Store(g.buildRoutes(cfg, g.routes.Load()))
	return nil
}

func (g *Gateway) OIDCStatus() (bool, int64) {
	if g.oidc == nil {
		return false, 0
	}
	s := g.oidc.rev.Current()
	if s == nil {
		return false, 0
	}
	return s.Fresh(time.Now()), s.Version
}

func (g *Gateway) Session(id string, clear bool) (string, bool) {
	app := g.routes.Load().apps[id]
	if app == nil || app.session == nil {
		return "", false
	}
	if clear {
		app.session.Clear()
		return "invalid", true
	}
	return app.session.Inspect(), true
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	host = strings.ToLower(host)
	if o := g.oidc; o != nil && o.cfg.SharedCallback && host == o.cfg.CallbackHost {
		if !identity.Trusted(r, g.identity) || r.Header.Get("X-Forwarded-Proto") != "https" {
			reject(w, 403)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		g.handleCallback(w, r, host)
		return
	}
	table := g.routes.Load()
	if table.pending[host] {
		reject(w, http.StatusServiceUnavailable)
		return
	}
	app := table.hosts[host]
	if app == nil {
		reject(w, table.unknownHostStatus)
		return
	}
	if !safePath(r.URL) {
		reject(w, http.StatusForbidden)
		return
	}

	trusted := identity.Trusted(r, g.identity)
	scheme := "http"
	if r.TLS != nil || (trusted && len(r.Header.Values("X-Forwarded-Proto")) == 1 && r.Header.Get("X-Forwarded-Proto") == "https") {
		scheme = "https"
	}
	user := identity.Consume(r, g.identity, trusted)
	mode := app.config.RouteMode(r.Method, r.URL.Path)
	if app.config.UsesOIDC() {
		if g.oidc == nil {
			reject(w, 503)
			return
		}
		g.oidcRequest(w, r, app, scheme, mode)
		return
	}
	isLogout := auth.MatchesPath(app.config.Auth.LogoutPaths, r.URL.Path)
	isResume := r.URL.Path == resumePath
	switch {
	case mode == "deny" || ((isLogout || isResume) && mode != "sso"):
		app.logResponse(r, "deny", http.StatusForbidden)
		reject(w, http.StatusForbidden)
	case mode == "passthrough":
		app.pass.ServeHTTP(w, r)
	case mode == "public":
		app.public.ServeHTTP(w, r)
	case mode == "client_token":
		g.clientToken(w, r, app, scheme, user)
	case user == "":
		app.logResponse(r, mode, http.StatusUnauthorized)
		reject(w, http.StatusUnauthorized)
	case isLogout || isResume:
		g.accessContext(w, r, app, scheme, user, isLogout)
	case g.paused(r, app, user):
		app.logResponse(r, mode, http.StatusUnauthorized)
		reject(w, http.StatusUnauthorized)
	case app.session != nil && auth.MatchesPath([]string{app.config.Auth.Login.Path}, r.URL.Path):
		// This path is reserved for the server-side exchange.
		app.logResponse(r, "deny", http.StatusForbidden)
		reject(w, http.StatusForbidden)
	default:
		if r.Header.Get("Origin") == scheme+"://"+r.Host {
			r.Header.Set("Origin", app.config.UpstreamOrigin())
		}
		app.sso.ServeHTTP(w, withUser(r, user))
	}
}

func (g *Gateway) accessContext(w http.ResponseWriter, r *http.Request, app *appProxy, scheme, user string, logout bool) {
	origin := r.Header.Get("Origin")
	methodOK := r.Method == http.MethodPost || (!logout && r.Method == http.MethodGet)
	if !methodOK || (origin != "" && origin != scheme+"://"+r.Host) || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		app.logResponse(r, "deny", http.StatusForbidden)
		reject(w, http.StatusForbidden)
		return
	}
	cookie := &http.Cookie{Name: pauseCookie, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: scheme == "https", MaxAge: -1}
	w.Header().Set("Cache-Control", "no-store")
	if logout {
		expires := strconv.FormatInt(time.Now().Add(pauseDuration).Unix(), 10)
		cookie.Value = expires + "." + base64.RawURLEncoding.EncodeToString(g.pauseMAC(app, user, expires))
		cookie.MaxAge = int(pauseDuration.Seconds())
		http.SetCookie(w, cookie)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{\"code\":200,\"message\":\"OK\",\"data\":{\"message\":\"Logged out successfully\"},\"success\":true}\n")
		app.logResponse(r, "sso", http.StatusOK)
		return
	}
	http.SetCookie(w, cookie)
	http.Redirect(w, r, "/", http.StatusSeeOther)
	app.logResponse(r, "sso", http.StatusSeeOther)
}

func (g *Gateway) pauseMAC(app *appProxy, user, expires string) []byte {
	return g.store.PauseMAC([]byte(app.config.ID + "\x00" + app.config.Domain + "\x00" + user + "\x00" + expires))
}

func (g *Gateway) paused(r *http.Request, app *appProxy, user string) bool {
	for _, cookie := range r.CookiesNamed(pauseCookie) {
		expires, sig, ok := strings.Cut(cookie.Value, ".")
		if !ok {
			continue
		}
		deadline, err := strconv.ParseInt(expires, 10, 64)
		if err != nil || deadline <= time.Now().Unix() {
			continue
		}
		value, err := base64.RawURLEncoding.DecodeString(sig)
		if err == nil && hmac.Equal(value, g.pauseMAC(app, user, expires)) {
			return true
		}
	}
	return false
}

// clientToken serves applications whose original domain must accept both the
// unified login and the application's own native clients.
//
//   - Token-exchange paths (login/logout) pass through untouched: the device
//     itself validates the token in the request body, and the gateway never
//     parses it.
//   - A request presenting this application's own bearer token (Authorization
//     header or device token cookie) passes through with the caller's
//     credentials intact, so native clients keep working without a browser
//     login. The token is compared against this application's vault secret
//     only; another application's token never matches.
//   - A request with a trusted identity falls back to the normal SSO proxy,
//     which injects the vault credential.
//   - Anything else is redirected to the external login portal, mirroring
//     Authelia's ?rd=...&rm=... shape. An invalid token is treated exactly
//     like no token, never a plain 401.
func (g *Gateway) clientToken(w http.ResponseWriter, r *http.Request, app *appProxy, scheme, user string) {
	if auth.MatchesPath(app.config.TokenPassthroughPaths, r.URL.Path) || g.validClientToken(app, r) {
		g.forwardClientToken(r, app, scheme)
		app.clientProxy.ServeHTTP(w, r)
		return
	}
	if user != "" {
		g.forwardClientToken(r, app, scheme)
		app.sso.ServeHTTP(w, withUser(r, user))
		return
	}
	// A ?token= value is never a credential, and it must not be reflected
	// into the login redirect target either.
	rd := *r.URL
	query := rd.Query()
	query.Del("token")
	rd.RawQuery = query.Encode()
	target := strings.TrimSuffix(app.config.LoginURL, "/") + "/?rd=" +
		url.QueryEscape(scheme+"://"+r.Host+rd.RequestURI()) + "&rm=" + r.Method
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusFound)
	app.logResponse(r, "client_token", http.StatusFound)
}

func (g *Gateway) forwardClientToken(r *http.Request, app *appProxy, scheme string) {
	if r.Header.Get("Origin") == scheme+"://"+r.Host {
		r.Header.Set("Origin", app.config.UpstreamOrigin())
	}
}

func (g *Gateway) validClientToken(app *appProxy, r *http.Request) bool {
	token := ""
	if value := r.Header.Get("Authorization"); len(value) > len("Bearer ") &&
		strings.EqualFold(value[:len("Bearer ")], "Bearer ") {
		token = value[len("Bearer "):]
	}
	if token == "" {
		for _, name := range tokenCookieNames {
			if cookie, err := r.Cookie(name); err == nil && cookie.Value != "" {
				token = cookie.Value
				break
			}
		}
	}
	if token == "" {
		return false
	}
	data, _, err := app.store.Get(app.config.Auth.CredentialRef)
	if err != nil {
		return false
	}
	defer clear(data)
	return hmac.Equal([]byte(token), data)
}

func safePath(target *url.URL) bool {
	p := target.Path
	if p != "/" && (!strings.HasPrefix(p, "/") || path.Clean(p) != strings.TrimSuffix(p, "/")) {
		return false
	}
	for _, c := range p {
		if c < 0x20 || c == 0x7f || c == '\\' || c == '%' || c == ';' {
			return false
		}
	}
	// The routing decision and what the upstream parses must describe the same path.
	escaped := strings.ToLower(target.RawPath)
	return !strings.Contains(escaped, "%2f") && !strings.Contains(escaped, "%5c")
}

type verifiedUserKey struct{}

func withUser(r *http.Request, user string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), verifiedUserKey{}, user))
}

func userFromContext(ctx context.Context) string {
	user, _ := ctx.Value(verifiedUserKey{}).(string)
	return user
}

type upstreamTransport struct {
	app  *appProxy
	mode string
}

func (t upstreamTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	app := t.app
	if t.mode != "sso" {
		return t.send(req)
	}
	if name := app.config.Auth.ForwardUserHeader; name != "" {
		user := userFromContext(req.Context())
		if user == "" {
			return textResponse(req, http.StatusUnauthorized), nil
		}
		req.Header.Set(name, user)
	}
	if app.config.Auth.Type == "none" {
		return t.send(req)
	}
	if app.session != nil {
		return t.withSession(req)
	}
	data, _, err := app.store.Get(app.config.Auth.CredentialRef)
	if err != nil {
		app.logResponse(req, t.mode, http.StatusBadGateway)
		return textResponse(req, http.StatusBadGateway), nil
	}
	defer clear(data)
	if !auth.Inject(req, app.config.Auth, data) {
		app.logResponse(req, t.mode, http.StatusBadGateway)
		return textResponse(req, http.StatusBadGateway), nil
	}
	res, err := t.send(req)
	if err == nil && res.StatusCode == http.StatusUnauthorized {
		res.Body.Close()
		return textResponse(req, http.StatusUnauthorized), nil
	}
	return res, err
}

func (t upstreamTransport) withSession(req *http.Request) (*http.Response, error) {
	app := t.app
	if refresh := app.config.Auth.Refresh; refresh != nil && req.Method == refresh.Method &&
		auth.MatchesPath([]string{refresh.Path}, req.URL.Path) {
		// Internal recovery owns refresh rotation. Return the status shape to
		// browser refresh callers without submitting their refresh a second time.
		req = req.Clone(req.Context())
		req.URL, req.Method = app.client.Endpoint(app.config.Auth.Verify.Path), http.MethodGet
		req.Body, req.GetBody, req.ContentLength, req.TransferEncoding = nil, nil, 0, nil
		req.Header.Del("Content-Type")
		req.Header.Del("Content-Length")
	}
	// Let the transport decode gzip before inspecting JSON auth markers.
	req.Header.Del("Accept-Encoding")
	state, status := app.session.Ensure(req.Context(), nil)
	if status != 0 {
		app.logResponse(req, t.mode, status)
		return textResponse(req, status), nil
	}
	res, err := t.withCookies(req, state)
	if err != nil || !app.client.Rejected(res, req) {
		return res, err
	}

	replay := canReplay(req, res)
	if replay {
		res.Body.Close()
	}
	restored, status := app.session.Ensure(req.Context(), state)
	if !replay {
		return res, nil
	}
	if status != 0 {
		return textResponse(req, status), nil
	}
	// Return the second response intact. Never start a third upstream request.
	return t.withCookies(req, restored)
}

func canReplay(req *http.Request, res *http.Response) bool {
	return (req.Method == http.MethodGet || req.Method == http.MethodHead) &&
		(req.Body == nil || req.Body == http.NoBody) && len(req.TransferEncoding) == 0 &&
		req.Header.Get("Upgrade") == "" && req.Header.Get("Range") == "" &&
		!strings.Contains(strings.ToLower(req.Header.Get("Accept")), "text/event-stream") &&
		!strings.HasPrefix(strings.ToLower(res.Header.Get("Content-Type")), "text/event-stream")
}

func (t upstreamTransport) withCookies(req *http.Request, state *session.Generation) (*http.Response, error) {
	out := req.Clone(req.Context())
	state.AddCookies(out)
	return t.send(out)
}

func (t upstreamTransport) send(req *http.Request) (*http.Response, error) {
	res, err := t.app.base.RoundTrip(req)
	if err == nil {
		t.app.logResponse(req, t.mode, res.StatusCode)
	}
	return res, err
}

func (app *appProxy) reverseProxy(mode string) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		FlushInterval: -1,
		Transport:     upstreamTransport{app: app, mode: mode},
		ErrorLog:      log.New(io.Discard, "", 0),
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(app.config.Origin)
			if app.config.UpstreamHost != "" {
				p.Out.Host = app.config.UpstreamHost
			}
			if mode == "client" {
				// The caller's own credentials travel untouched, except for
				// the scheme-dependent token cookie name (see
				// translateTokenCookie); only gateway-internal cookies are
				// removed.
				app.stripClientCookies(p.Out)
				app.translateTokenCookie(p.Out)
				stripQuery(p.Out.URL, app.config.StripQuery)
				return
			}
			app.stripCookies(p.Out)
			stripQuery(p.Out.URL, app.config.StripQuery)
			if mode == "sso" {
				headers := slices.Clone(app.config.StripSSOHeaders)
				if app.config.Auth.Type == "header" {
					headers = append(headers, app.config.Auth.Header)
				}
				if slices.Contains([]string{"bearer", "basic", "api_login", "none"}, app.config.Auth.Type) {
					headers = append(headers, "Authorization")
				}
				for name := range p.Out.Header {
					for _, header := range headers {
						if strings.EqualFold(strings.ReplaceAll(name, "_", "-"), header) {
							delete(p.Out.Header, name)
							break
						}
					}
				}
			}
		},
		ModifyResponse: func(res *http.Response) error {
			if raw := res.Header.Get("Location"); raw != "" {
				location, err := url.Parse(raw)
				if err == nil && location.User == nil && location.Host != "" &&
					(strings.EqualFold(location.Host, app.config.Origin.Host) || strings.EqualFold(location.Host, app.config.UpstreamHost)) &&
					(location.Scheme == "" || location.Scheme == app.config.Origin.Scheme) {
					location.Host, location.Scheme = "", ""
					if location.Path == "" {
						location.Path = "/"
					}
					if !strings.HasPrefix(location.Path, "//") {
						res.Header.Set("Location", location.String())
					}
				}
			}
			var allowed []string
			for _, cookie := range res.Cookies() {
				if mode == "client" {
					// The device token cookie is the login result the native
					// client needs (e.g. POST /api/auth/login). Every other
					// upstream cookie is still withheld.
					if slices.Contains(tokenCookieNames, cookie.Name) {
						allowed = append(allowed, cookie.Raw)
					}
					continue
				}
				if !app.privateCookies[cookie.Name] && slices.Contains(app.config.Auth.BrowserCookieAllowlist, cookie.Name) {
					allowed = append(allowed, cookie.Raw)
				}
			}
			res.Header.Del("Set-Cookie")
			res.Header.Del("Set-Cookie2")
			for _, value := range allowed {
				res.Header.Add("Set-Cookie", value)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, _ error) {
			app.logResponse(req, mode, http.StatusBadGateway)
			reject(w, http.StatusBadGateway)
		},
	}
}

func (app *appProxy) stripCookies(req *http.Request) {
	cookies := req.Cookies()
	req.Header.Del("Cookie")
	for _, cookie := range cookies {
		if !app.privateCookies[cookie.Name] &&
			(app.session == nil || slices.Contains(app.config.Auth.BrowserCookieAllowlist, cookie.Name)) {
			req.AddCookie(cookie)
		}
	}
}

// stripClientCookies keeps the caller's own device token cookies (and ordinary
// browser cookies) while removing gateway-internal cookies and other
// applications' managed session cookies.
func (app *appProxy) stripClientCookies(req *http.Request) {
	cookies := req.Cookies()
	req.Header.Del("Cookie")
	for _, cookie := range cookies {
		if app.privateCookies[cookie.Name] && !slices.Contains(tokenCookieNames, cookie.Name) {
			continue
		}
		req.AddCookie(cookie)
	}
}

// translateTokenCookie adapts a device token cookie to the security of the
// upstream connection. The device picks its cookie name from that security:
// over HTTPS it reads __Host-codexhost_token, over plain HTTP only
// codexhost_token. A caller on the public HTTPS origin always presents the
// __Host- name, which a loopback HTTP upstream would ignore, so for HTTP
// upstreams the gateway presents the same (already validated) credential as
// a Bearer token instead, the form the device accepts on any scheme. For
// HTTPS upstreams a plain cookie is renamed to the __Host- name. A request
// that already carries an Authorization header is left alone.
func (app *appProxy) translateTokenCookie(req *http.Request) {
	if req.Header.Get("Authorization") != "" {
		return
	}
	var presented *http.Cookie
	for _, name := range tokenCookieNames {
		if cookie, err := req.Cookie(name); err == nil && cookie.Value != "" {
			presented = cookie
			break
		}
	}
	if presented == nil {
		return
	}
	if app.config.Origin.Scheme == "http" {
		req.Header.Set("Authorization", "Bearer "+presented.Value)
		cookies := req.Cookies()
		req.Header.Del("Cookie")
		for _, c := range cookies {
			if slices.Contains(tokenCookieNames, c.Name) {
				continue
			}
			req.AddCookie(c)
		}
		return
	}
	if presented.Name == "codexhost_token" {
		cookies := req.Cookies()
		req.Header.Del("Cookie")
		for _, c := range cookies {
			if c.Name == "codexhost_token" {
				c = &http.Cookie{Name: "__Host-codexhost_token", Value: c.Value, Path: c.Path}
				if c.Path == "" {
					c.Path = "/"
				}
			}
			req.AddCookie(c)
		}
	}
}

func stripQuery(target *url.URL, keys []string) {
	target.ForceQuery = false
	if len(keys) == 0 || target.RawQuery == "" {
		return
	}
	// Keep the raw syntax of unrelated parameters (including combo asset URLs).
	segments := strings.Split(target.RawQuery, "&")
	kept := segments[:0]
	for _, segment := range segments {
		rawKey, _, _ := strings.Cut(segment, "=")
		decoded, err := url.QueryUnescape(rawKey)
		if slices.Contains(keys, rawKey) || (err == nil && slices.Contains(keys, decoded)) {
			continue
		}
		kept = append(kept, segment)
	}
	target.RawQuery = strings.Join(kept, "&")
}

var downloadToken = regexp.MustCompile(`(/api/subscriptions/)[^/]+(/config\.yaml(?:/|$))`)
var pluginToken = regexp.MustCompile(`(/_magpie/plugin/)[^/]+`)

func (app *appProxy) logResponse(req *http.Request, mode string, status int) {
	p := downloadToken.ReplaceAllString(req.URL.Path, "${1}<token>${2}")
	p = pluginToken.ReplaceAllString(p, "${1}<token>")
	app.logger.Info("response", "method", req.Method, "path", p, "mode", mode, "status", status)
}

func reject(w http.ResponseWriter, status int) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, http.StatusText(status), status)
}

func textResponse(req *http.Request, status int) *http.Response {
	body := http.StatusText(status) + "\n"
	header := make(http.Header)
	header.Set("Content-Type", "text/plain; charset=utf-8")
	header.Set("Content-Length", strconv.Itoa(len(body)))
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	return &http.Response{Status: strconv.Itoa(status) + " " + http.StatusText(status), StatusCode: status,
		Header: header, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: req}
}
