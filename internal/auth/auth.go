package auth

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/prataE/edge-sso-gateway/internal/config"
	"github.com/prataE/edge-sso-gateway/internal/vault"
)

const maxAuthJSON = 64 * 1024

type Client struct {
	App    *config.App
	Logger *slog.Logger
	HTTP   *http.Client
}

type State struct{ jar *cookiejar.Jar }

type Result struct {
	Err         string
	Status      int
	ContentType string
	OK          bool
}

func NewClient(app *config.App, logger *slog.Logger, rt http.RoundTripper) *Client {
	return &Client{App: app, Logger: logger, HTTP: &http.Client{
		Transport: TransportForApp(rt, app), Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func TransportForApp(base http.RoundTripper, app *config.App) http.RoundTripper {
	if app.UpstreamTLSServerName == "" {
		return base
	}
	t, ok := base.(*http.Transport)
	if !ok {
		return base
	}
	clone := t.Clone()
	clone.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: app.UpstreamTLSServerName}
	clone.ForceAttemptHTTP2 = false
	return clone
}

func NewState() *State {
	jar, _ := cookiejar.New(nil)
	return &State{jar: jar}
}

func jarURL(target *url.URL) *url.URL {
	if target.Scheme == "http" && net.ParseIP(target.Hostname()).IsLoopback() {
		alias := *target
		alias.Scheme = "https"
		return &alias
	}
	return target
}

func (s *State) AddCookies(req *http.Request) {
	for _, cookie := range s.jar.Cookies(jarURL(req.URL)) {
		req.AddCookie(cookie)
	}
}

func (s *State) HasCookie(target *url.URL, name string) bool {
	for _, cookie := range s.jar.Cookies(jarURL(target)) {
		if cookie.Name == name && cookie.Value != "" {
			return true
		}
	}
	return false
}

func (s *State) Capture(res *http.Response, target *url.URL, names []string) {
	var managed []*http.Cookie
	for _, cookie := range res.Cookies() {
		if cookie.Domain == "" && slices.Contains(names, cookie.Name) {
			managed = append(managed, cookie)
		}
	}
	s.jar.SetCookies(jarURL(target), managed)
}

func (c *Client) Endpoint(path string) *url.URL {
	target := *c.App.Origin
	target.Path = path
	return &target
}

func (c *Client) HasAccess(s *State) bool {
	return s != nil && s.HasCookie(c.Endpoint(c.App.Auth.Verify.Path), c.App.Auth.CaptureCookies[0])
}

func (c *Client) Login(ctx context.Context, credential []byte) (*State, Result) {
	login := c.App.Auth.Login
	var values map[string]string
	if json.Unmarshal(credential, &values) != nil {
		return nil, Result{}
	}
	fields := make(map[string]string, len(login.Body)+1)
	for name, field := range login.Body {
		if values[field] == "" {
			return nil, Result{}
		}
		fields[name] = values[field]
	}
	if login.Mode != "" {
		fields["mode"] = login.Mode
	}
	var body io.Reader
	var contentType string
	if login.BodyType == "form" {
		form := make(url.Values)
		for key, value := range fields {
			form.Set(key, value)
		}
		body, contentType = strings.NewReader(form.Encode()), "application/x-www-form-urlencoded"
	} else {
		encoded, _ := json.Marshal(fields)
		body, contentType = bytes.NewReader(encoded), "application/json"
	}
	state := NewState()
	result := c.exchange(ctx, state, login.Check, body, contentType)
	c.Logger.Info("login", "status", result.Status, "success", result.OK)
	if !result.OK {
		return nil, result
	}
	verified := c.Verify(ctx, state)
	if !verified.OK {
		return nil, verified
	}
	return state, verified
}

func (c *Client) Refresh(ctx context.Context, s *State) bool {
	check := c.App.Auth.Refresh
	if check == nil || s == nil {
		return false
	}
	// The first cookie is the access cookie. A refresh requires another
	// managed cookie eligible for the refresh endpoint.
	hasRefreshCookie := false
	for _, name := range c.App.Auth.CaptureCookies[1:] {
		if s.HasCookie(c.Endpoint(check.Path), name) {
			hasRefreshCookie = true
			break
		}
	}
	if !hasRefreshCookie {
		return false
	}
	res := c.exchange(ctx, s, *check, nil, "")
	c.Logger.Info("refresh", "status", res.Status, "success", res.OK)
	return res.OK && c.Verify(ctx, s).OK
}

func (c *Client) Verify(ctx context.Context, s *State) Result {
	if !c.HasAccess(s) {
		return Result{}
	}
	return c.exchange(ctx, s, *c.App.Auth.Verify, nil, "")
}

func (c *Client) Test(ctx context.Context, store *vault.Store) Result {
	if c.App.Auth.Type == "none" {
		return c.TestWithCredential(ctx, nil)
	}
	data, _, err := store.Get(c.App.Auth.CredentialRef)
	if err != nil {
		return Result{Err: "vault: " + err.Error()}
	}
	defer clear(data)
	return c.TestWithCredential(ctx, data)
}

// TestWithCredential checks a candidate without writing it to the vault.
func (c *Client) TestWithCredential(ctx context.Context, data []byte) Result {
	if c.App.Auth.Type == "none" {
		check := c.App.Test
		if check.Path == "" {
			check = config.Check{Method: http.MethodGet, Path: "/", Status: 200}
		}
		req, err := http.NewRequestWithContext(ctx, check.Method, c.Endpoint(check.Path).String(), nil)
		if err != nil {
			return Result{Err: "invalid test request"}
		}
		if name := c.App.Auth.ForwardUserHeader; name != "" {
			user := "admin"
			if len(c.App.AllowedUsers) > 0 {
				user = c.App.AllowedUsers[0]
			}
			req.Header.Set(name, user)
		}
		return c.do(req, nil, check)
	}
	if c.App.Auth.Type == "api_login" {
		_, result := c.Login(ctx, data)
		return result
	}
	check := c.App.Test
	if check.Path == "" {
		check = config.Check{Method: http.MethodGet, Path: "/", Status: 200}
	}
	req, err := http.NewRequestWithContext(ctx, check.Method, c.Endpoint(check.Path).String(), nil)
	if err != nil {
		return Result{Err: "request: " + err.Error()}
	}
	if !Inject(req, c.App.Auth, data) {
		return Result{Err: "inject: invalid credential format"}
	}
	return c.do(req, nil, check)
}

func (c *Client) exchange(ctx context.Context, s *State, check config.Check, body io.Reader, contentType string) Result {
	req, err := http.NewRequestWithContext(ctx, check.Method, c.Endpoint(check.Path).String(), body)
	if err != nil {
		return Result{}
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	s.AddCookies(req)
	return c.do(req, s, check)
}

func (c *Client) do(req *http.Request, s *State, check config.Check) Result {
	if c.App.UpstreamHost != "" {
		req.Host = c.App.UpstreamHost
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return Result{Err: "http: " + err.Error()}
	}
	defer res.Body.Close()
	c.Logger.Info("response", "method", req.Method, "path", req.URL.Path, "mode", "sso", "status", res.StatusCode)
	result := Result{Status: res.StatusCode, ContentType: mediaType(res), OK: res.StatusCode == check.Status}
	if result.OK && len(check.JSONEquals) != 0 {
		data, err := io.ReadAll(io.LimitReader(res.Body, maxAuthJSON+1))
		fields := decode(data)
		result.OK = err == nil && matches(fields, check.JSONEquals)
	} else {
		io.Copy(io.Discard, io.LimitReader(res.Body, maxAuthJSON))
	}
	if result.OK && s != nil {
		s.Capture(res, req.URL, c.App.Auth.CaptureCookies)
	}
	return result
}

func Inject(req *http.Request, cfg config.Auth, data []byte) bool {
	switch cfg.Type {
	case "bearer", "header":
		for _, b := range data {
			if b < 0x20 || b >= 0x7f {
				return false
			}
		}
		if cfg.Type == "bearer" {
			req.Header.Set("Authorization", "Bearer "+string(data))
		} else {
			req.Header.Set(cfg.Header, string(data))
		}
	case "cookie":
		cookie := &http.Cookie{Name: cfg.Cookie, Value: string(data)}
		if cookie.Valid() != nil {
			return false
		}
		req.AddCookie(cookie)
	case "basic":
		var fields map[string]string
		if json.Unmarshal(data, &fields) != nil || fields["username"] == "" || fields["password"] == "" ||
			strings.Contains(fields["username"], ":") {
			return false
		}
		req.SetBasicAuth(fields["username"], fields["password"])
	default:
		return false
	}
	return true
}

func (c *Client) Rejected(res *http.Response, req *http.Request) bool {
	if res.StatusCode == http.StatusUnauthorized {
		return true
	}
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		location, err := res.Location()
		if err == nil && MatchesPath(c.App.Auth.Invalidation.RedirectPaths, location.Path) {
			return true
		}
	}
	if res.StatusCode == 403 || res.StatusCode == http.StatusSwitchingProtocols || req.Method == http.MethodHead ||
		res.ContentLength > maxAuthJSON || req.Header.Get("Range") != "" || res.Header.Get("Content-Disposition") != "" ||
		strings.Contains(strings.ToLower(req.Header.Get("Accept")), "text/event-stream") {
		return false
	}
	invalidation := c.App.Auth.Invalidation.JSONEquals
	verify := c.App.Auth.Verify
	isVerify := req.URL.Path == verify.Path
	if len(invalidation) == 0 && !isVerify {
		return false
	}
	media := mediaType(res)
	if media != "application/json" && !strings.HasSuffix(media, "+json") {
		return false
	}
	// Restore inspected bytes and preserve the upstream response for writes.
	body := res.Body
	raw, err := io.ReadAll(io.LimitReader(body, maxAuthJSON+1))
	res.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(raw), body), body}
	if err != nil {
		return false
	}
	fields := decode(raw)
	if len(invalidation) != 0 && matches(fields, invalidation) {
		return true
	}
	return isVerify && fields != nil && !matches(fields, verify.JSONEquals)
}

func MatchesPath(paths []string, path string) bool {
	for _, p := range paths {
		if strings.TrimSuffix(p, "/") == strings.TrimSuffix(path, "/") {
			return true
		}
	}
	return false
}

func mediaType(res *http.Response) string {
	value, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	return value
}

func decode(data []byte) map[string]any {
	var fields map[string]any
	if len(data) > maxAuthJSON || json.Unmarshal(data, &fields) != nil {
		return nil
	}
	return fields
}

func matches(fields map[string]any, conditions map[string]any) bool {
	for key, expected := range conditions {
		var actual any = fields
		for _, part := range strings.Split(key, ".") {
			object, ok := actual.(map[string]any)
			if !ok {
				return false
			}
			actual = object[part]
		}
		if n, ok := expected.(int); ok {
			expected = float64(n)
		}
		switch actual.(type) {
		case string, bool, float64:
			if actual == expected {
				continue
			}
		}
		return false
	}
	return true
}
