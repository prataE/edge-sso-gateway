package proxy

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prataE/edge-sso-gateway/internal/config"
	"github.com/prataE/edge-sso-gateway/internal/vault"
)

func testStore(t *testing.T) *vault.Store {
	t.Helper()
	key := make([]byte, 32)
	rand.Read(key)
	t.Setenv(vault.MasterKeyEnv, base64.StdEncoding.EncodeToString(key))
	store, err := vault.Open(filepath.Join(t.TempDir(), "vault"))
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func testLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

func TestIdentityAndCookieBoundaries(t *testing.T) {
	store := testStore(t)
	if err := store.Set("key", []byte("invalid-test-value")); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		for _, name := range []string{"Remote-User", "Remote_User", "Remote-Groups", "X-Test-User", "X_Forwarded_Proto", "X-Edge-User"} {
			if r.Header.Get(name) != "" {
				t.Errorf("private header forwarded: %s", name)
			}
		}
		for _, name := range []string{"authelia_session", pauseCookie} {
			if _, err := r.Cookie(name); err == nil {
				t.Errorf("private cookie forwarded: %s", name)
			}
		}
		if cookie, err := r.Cookie("kept"); err != nil || cookie.Value != "test" {
			t.Error("ordinary browser cookie dropped")
		}
		got, err := r.Cookie("gateway_auth")
		if r.URL.Path == "/admin" && (err != nil || got.Value != "invalid-test-value") {
			t.Error("SSO cookie not replaced")
		}
		if r.URL.Path != "/admin" && err == nil {
			t.Error("managed cookie forwarded without SSO")
		}
		if r.URL.Query().Has("k") || r.URL.Query().Get("page") != "1" {
			t.Error("query was not filtered")
		}
		http.SetCookie(w, &http.Cookie{Name: "gateway_auth", Value: "bad"})
		http.SetCookie(w, &http.Cookie{Name: "allowed", Value: "test"})
		w.WriteHeader(200)
	}))
	defer up.Close()
	origin, _ := url.Parse(up.URL)
	cfg := &config.Config{
		Identity: config.Identity{Header: "X-Edge-User", AllowedUsers: []string{"admin"}},
		Applications: []config.App{{ID: "test", Domain: "test.example.test", Origin: origin, StripQuery: []string{"k"},
			Auth:   config.Auth{Type: "cookie", CredentialRef: "key", Cookie: "gateway_auth", BrowserCookieAllowlist: []string{"allowed"}},
			Routes: []config.Route{{Path: "/admin", Mode: "sso"}, {Path: "/public", Mode: "public"}, {Path: "/api", Mode: "passthrough"}},
		}},
	}
	g := New(cfg, store, testLogger(), up.Client().Transport)
	for _, tt := range []struct {
		host, path, remote string
		users              []string
		want               int
	}{
		{"unknown.test", "/admin", "127.0.0.1", []string{"admin"}, 403},
		{"test.example.test", "/else", "127.0.0.1", []string{"admin"}, 403},
		{"test.example.test", "/%2fadmin", "127.0.0.1", []string{"admin"}, 403},
		{"test.example.test", "/admin", "198.51.100.1", []string{"admin"}, 401},
		{"test.example.test", "/admin", "127.0.0.1", []string{"removed"}, 401},
		{"test.example.test", "/admin", "127.0.0.1", []string{"admin", "removed"}, 401},
		{"test.example.test", "/admin", "127.0.0.1", nil, 401},
		{"test.example.test", "/admin", "127.0.0.1", []string{"admin"}, 200},
		{"test.example.test", "/public", "198.51.100.1", []string{"admin"}, 200},
		{"test.example.test", "/api", "198.51.100.1", nil, 200},
	} {
		r := httptest.NewRequest(http.MethodGet, "http://"+tt.host+tt.path+"?page=1&k=invalid-test-value", nil)
		r.RemoteAddr = tt.remote + ":1234"
		for _, user := range tt.users {
			r.Header.Add("X-Edge-User", user)
		}
		for _, name := range []string{"Remote-User", "Remote_User", "Remote-Groups", "X-Test-User", "X_Forwarded_Proto"} {
			r.Header.Set(name, "invalid-test-value")
		}
		r.Header.Set("Cookie", "authelia_session=fake; sso_gateway_pause=fake; gateway_auth=fake; kept=test")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != tt.want {
			t.Errorf("%s %s from %s = %d, want %d", tt.host, tt.path, tt.remote, w.Code, tt.want)
		}
		if w.Code == 200 {
			cookies := w.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Name != "allowed" {
				t.Error("response cookie filtering failed")
			}
		}
	}
	if requests.Load() != 3 {
		t.Fatal("unexpected upstream requests")
	}
}

func sessionFixture(t *testing.T, business http.HandlerFunc) (*Gateway, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	var logins, logouts atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			if r.ParseForm() != nil || r.PostForm.Get("username") != "admin" || r.PostForm.Get("password") != "invalid-test-value" {
				t.Error("expected referenced form credentials")
				w.WriteHeader(401)
				return
			}
			login := logins.Add(1)
			http.SetCookie(w, &http.Cookie{Name: "access", Value: strconv.Itoa(int(login)), Path: "/", Secure: true})
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"success":true}`)
		case "/verify":
			_, err := r.Cookie("access")
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"authenticated":%t}`, err == nil)
		case "/logout":
			logouts.Add(1)
		default:
			business(w, r)
		}
	}))
	t.Cleanup(up.Close)
	store := testStore(t)
	if err := store.Set("account", []byte(`{"username":"admin","password":"invalid-test-value"}`)); err != nil {
		t.Fatal(err)
	}
	origin, _ := url.Parse(up.URL)
	app := config.App{
		ID: "fixture", Domain: "fixture.test", Origin: origin,
		Auth: config.Auth{
			Type: "api_login", CredentialRef: "account", CaptureCookies: []string{"access"}, LogoutPaths: []string{"/logout"},
			Login: &config.Login{Check: config.Check{Method: "POST", Path: "/login", Status: 200, JSONEquals: map[string]any{"success": true}},
				BodyType: "form", Body: map[string]string{"username": "username", "password": "password"}},
			Verify: &config.Check{Method: "GET", Path: "/verify", Status: 200, JSONEquals: map[string]any{"authenticated": true}},
		},
		Routes: []config.Route{{Path: "/**", Mode: "sso"}},
	}
	cfg := &config.Config{Identity: config.Identity{Header: "Remote-User", AllowedUsers: []string{"admin"}}, Applications: []config.App{app}}
	return New(cfg, store, testLogger(), up.Client().Transport), &logins, &logouts
}

func gatewayRequest(g *Gateway, method, path string, headers map[string]string, body io.Reader) *httptest.ResponseRecorder {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r := httptest.NewRequestWithContext(ctx, method, "http://fixture.test"+path, body)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("Remote-User", "admin")
	for name, value := range headers {
		r.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	return w
}

func TestConcurrentRecovery(t *testing.T) {
	const count = 50
	var stale, recovered atomic.Int32
	arrived := make(chan struct{})
	g, logins, _ := sessionFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/warm" {
			w.WriteHeader(200)
			return
		}
		cookie, err := r.Cookie("access")
		if err != nil {
			t.Error("missing access cookie")
			w.WriteHeader(401)
			return
		}
		if cookie.Value == "1" {
			if stale.Add(1) == count {
				close(arrived)
			}
			select {
			case <-arrived:
			case <-r.Context().Done():
			}
			w.WriteHeader(401)
			return
		}
		recovered.Add(1)
		w.WriteHeader(200)
	})
	if w := gatewayRequest(g, "GET", "/warm", nil, nil); w.Code != 200 {
		t.Fatalf("warmup = %d", w.Code)
	}
	var clients sync.WaitGroup
	for i := 0; i < count; i++ {
		clients.Go(func() {
			if w := gatewayRequest(g, "GET", "/stale", nil, nil); w.Code != 200 {
				t.Errorf("recovery = %d", w.Code)
			}
		})
	}
	clients.Wait()
	if stale.Load() != count || recovered.Load() != count || logins.Load() != 2 {
		t.Fatalf("initial=%d replay=%d logins=%d", stale.Load(), recovered.Load(), logins.Load())
	}
}

func TestReplayLimits(t *testing.T) {
	for _, tt := range []struct {
		name, method string
		headers      map[string]string
		body         string
		want         int
	}{
		{"get", "GET", nil, "", 2}, {"head", "HEAD", nil, "", 2},
		{"post", "POST", nil, "write", 1}, {"put", "PUT", nil, "write", 1}, {"patch", "PATCH", nil, "write", 1}, {"delete", "DELETE", nil, "", 1},
		{"SSE", "GET", map[string]string{"Accept": "text/event-stream"}, "", 1},
		{"websocket", "GET", map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"}, "", 1},
		{"upload", "GET", nil, "upload", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var hits atomic.Int32
			const original = `{"error":"original upstream 401"}`
			g, logins, _ := sessionFixture(t, func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(401)
				io.WriteString(w, original)
			})
			var body io.Reader
			if tt.body != "" {
				body = strings.NewReader(tt.body)
			}
			w := gatewayRequest(g, tt.method, "/reject", tt.headers, body)
			if w.Code != 401 || int(hits.Load()) != tt.want || logins.Load() != 2 {
				t.Fatalf("status=%d requests=%d logins=%d", w.Code, hits.Load(), logins.Load())
			}
			if tt.method != "HEAD" && w.Body.String() != original {
				t.Error("upstream write response changed")
			}
		})
	}
}

func TestLogoutPause(t *testing.T) {
	g, logins, logouts := sessionFixture(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	if w := gatewayRequest(g, "GET", "/admin", nil, nil); w.Code != 200 {
		t.Fatalf("warmup = %d", w.Code)
	}
	w := gatewayRequest(g, "POST", "/logout", map[string]string{"X-Forwarded-Proto": "https"}, nil)
	cookies := w.Result().Cookies()
	if w.Code != 200 || len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure {
		t.Fatal("pause cookie missing")
	}
	headers := map[string]string{"Cookie": cookies[0].Name + "=" + cookies[0].Value}
	if w := gatewayRequest(g, "GET", "/admin", headers, nil); w.Code != 401 {
		t.Fatalf("paused status = %d", w.Code)
	}
	if w := gatewayRequest(g, "GET", "/admin", nil, nil); w.Code != 200 {
		t.Fatalf("other client status = %d", w.Code)
	}
	if w := gatewayRequest(g, "GET", resumePath, headers, nil); w.Code != 303 || w.Result().Cookies()[0].MaxAge != -1 {
		t.Fatal("resume did not clear pause")
	}
	if logins.Load() != 1 || logouts.Load() != 0 {
		t.Fatal("shared upstream session changed")
	}
}

func TestApplicationSessionIsolation(t *testing.T) {
	var logins atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/login":
			id := strconv.Itoa(int(logins.Add(1)))
			http.SetCookie(w, &http.Cookie{Name: "access", Value: id, Path: "/"})
			io.WriteString(w, `{"success":true}`)
		case "/status":
			_, err := r.Cookie("access")
			fmt.Fprintf(w, `{"authenticated":%t}`, err == nil)
		case "/forbidden":
			w.WriteHeader(403)
		default:
			cookie, err := r.Cookie("access")
			if err != nil {
				w.WriteHeader(401)
				return
			}
			io.WriteString(w, cookie.Value)
		}
	}))
	defer up.Close()
	origin, _ := url.Parse(up.URL)
	store := testStore(t)
	if err := store.Set("account", []byte(`{"field":"invalid-test-value"}`)); err != nil {
		t.Fatal(err)
	}
	authConfig := config.Auth{
		Type: "api_login", CredentialRef: "account", CaptureCookies: []string{"access"},
		Login:  &config.Login{Check: config.Check{Method: "POST", Path: "/login", Status: 200}, BodyType: "json", Body: map[string]string{"name": "field"}},
		Verify: &config.Check{Method: "GET", Path: "/status", Status: 200, JSONEquals: map[string]any{"authenticated": true}},
	}
	cfg := &config.Config{Identity: config.Identity{Header: "Remote-User", AllowedUsers: []string{"admin"}}}
	for _, id := range []string{"first", "second"} {
		cfg.Applications = append(cfg.Applications, config.App{ID: id, Domain: id + ".test", Origin: origin,
			Auth: authConfig, Routes: []config.Route{{Path: "/**", Mode: "sso"}},
		})
	}
	g := New(cfg, store, testLogger(), up.Client().Transport)
	probe := func(host, path string, status int, body string) {
		r := httptest.NewRequest("GET", "http://"+host+".test"+path, nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Remote-User", "admin")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != status || w.Body.String() != body {
			t.Errorf("%s %s returned status %d or incorrect session", host, path, w.Code)
		}
	}
	probe("first", "/resource", 200, "1")
	probe("first", "/forbidden", 403, "")
	probe("first", "/resource", 200, "1")
	probe("second", "/resource", 200, "2")
	g.Session("first", true)
	probe("second", "/resource", 200, "2")
	probe("first", "/resource", 200, "3")
}

func TestClientTokenMode(t *testing.T) {
	const firstToken = "device-token-1"
	const secondToken = "device-token-2"
	type seen struct {
		auth    string
		cookies map[string]string
		body    string
	}
	newDevice := func(t *testing.T, token, cookieName string, secure bool) (*httptest.Server, *atomic.Int32, *seen) {
		t.Helper()
		var hits atomic.Int32
		record := &seen{cookies: map[string]string{}}
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			record.auth = r.Header.Get("Authorization")
			record.cookies = map[string]string{}
			for _, c := range r.Cookies() {
				record.cookies[c.Name] = c.Value
			}
			if r.Header.Get("X-Set-Token-Cookie") != "" {
				http.SetCookie(w, &http.Cookie{Name: "__Host-codexhost_token", Value: "upstream-value", Path: "/", Secure: true, HttpOnly: true})
			}
			presented := ""
			if strings.HasPrefix(record.auth, "Bearer ") {
				presented = strings.TrimPrefix(record.auth, "Bearer ")
			} else if v, ok := record.cookies[cookieName]; ok {
				// The real device only reads the cookie name matching the
				// security of its own connection.
				presented = v
			}
			switch r.URL.Path {
			case "/api/auth/login":
				raw, _ := io.ReadAll(r.Body)
				record.body = string(raw)
				var payload struct {
					Token string `json:"token"`
				}
				if json.Unmarshal(raw, &payload) != nil || payload.Token != token {
					w.WriteHeader(401)
					return
				}
				http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: "/", Secure: true, HttpOnly: true})
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, `{"ok":true}`)
			case "/api/auth/logout":
				http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: 0})
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, `{"ok":true}`)
			default:
				if presented != token {
					w.WriteHeader(401)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, `{"authenticated":true}`)
			}
		})
		var up *httptest.Server
		if secure {
			up = httptest.NewTLSServer(handler)
		} else {
			up = httptest.NewServer(handler)
		}
		t.Cleanup(up.Close)
		return up, &hits, record
	}
	up1, hits1, seen1 := newDevice(t, firstToken, "codexhost_token", false)
	up2, hits2, _ := newDevice(t, secondToken, "codexhost_token", false)
	up3, _, seen3 := newDevice(t, "device-token-3", "__Host-codexhost_token", true)
	origin1, _ := url.Parse(up1.URL)
	origin2, _ := url.Parse(up2.URL)
	origin3, _ := url.Parse(up3.URL)
	store := testStore(t)
	if err := store.Set("first-key", []byte(firstToken)); err != nil {
		t.Fatal(err)
	}
	if err := store.Set("second-key", []byte(secondToken)); err != nil {
		t.Fatal(err)
	}
	if err := store.Set("third-key", []byte("device-token-3")); err != nil {
		t.Fatal(err)
	}
	mkApp := func(id, domain string, origin *url.URL, ref string) config.App {
		return config.App{ID: id, Domain: domain, Origin: origin,
			Auth:                  config.Auth{Type: "bearer", CredentialRef: ref},
			LoginURL:              "https://auth.example.test/",
			TokenPassthroughPaths: []string{"/api/auth/login", "/api/auth/logout"},
			Routes:                []config.Route{{Path: "/**", Mode: "client_token"}},
		}
	}
	cfg := &config.Config{Identity: config.Identity{Header: "Remote-User", AllowedUsers: []string{"admin"}},
		Applications: []config.App{mkApp("first", "first.test", origin1, "first-key"), mkApp("second", "second.test", origin2, "second-key"), mkApp("third", "third.test", origin3, "third-key")}}
	transport := up1.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	g := New(cfg, store, testLogger(), transport)
	call := func(host, method, path string, headers map[string]string, body io.Reader) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://"+host+path, body)
		r.RemoteAddr = "127.0.0.1:1234"
		for name, value := range headers {
			r.Header.Set(name, value)
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w
	}
	bearer := func(token string) map[string]string {
		return map[string]string{"Authorization": "Bearer " + token}
	}
	loginRedirect := "https://auth.example.test/?rd=http%3A%2F%2Ffirst.test%2Fapi%2Fauth%2Fstatus&rm=GET"

	// 1. Valid Bearer token passes through with the caller's credential intact.
	if w := call("first.test", "GET", "/api/auth/status", bearer(firstToken), nil); w.Code != 200 ||
		seen1.auth != "Bearer "+firstToken {
		t.Fatalf("bearer passthrough = %d, upstream auth %q", w.Code, seen1.auth)
	}
	// 2. Valid token cookies reach a plain-HTTP upstream as a Bearer token:
	// the device only reads the plain cookie name over HTTP, and the caller
	// presents the __Host- name, so the gateway translates the credential.
	for _, name := range []string{"__Host-codexhost_token", "codexhost_token"} {
		if w := call("first.test", "GET", "/api/auth/status",
			map[string]string{"Cookie": name + "=" + firstToken}, nil); w.Code != 200 ||
			seen1.auth != "Bearer "+firstToken || len(seen1.cookies) != 0 {
			t.Fatalf("cookie %s translation = %d auth %q cookies %v", name, w.Code, seen1.auth, seen1.cookies)
		}
	}
	// 3. Wrong token, no token, and ?token= are all treated as no token:
	// redirect to the login portal, never a plain 401, upstream untouched.
	before := hits1.Load()
	for _, tc := range []struct {
		name    string
		headers map[string]string
		path    string
	}{
		{"wrong bearer", bearer("wrong-token"), "/api/auth/status"},
		{"no token", nil, "/api/auth/status"},
		{"query token", nil, "/api/auth/status?token=" + firstToken},
	} {
		if w := call("first.test", "GET", tc.path, tc.headers, nil); w.Code != 302 ||
			w.Header().Get("Location") != loginRedirect {
			t.Fatalf("%s = %d Location %q", tc.name, w.Code, w.Header().Get("Location"))
		}
	}
	if hits1.Load() != before {
		t.Fatal("invalid-token request reached upstream")
	}
	// 4. Cross-device isolation: first device's token on the second device.
	if w := call("second.test", "GET", "/api/auth/status", bearer(firstToken), nil); w.Code != 302 || hits2.Load() != 0 {
		t.Fatalf("cross-device = %d upstream hits %d", w.Code, hits2.Load())
	}
	// 5. Trusted identity falls back to SSO injection.
	if w := call("first.test", "GET", "/api/auth/status",
		map[string]string{"Remote-User": "admin"}, nil); w.Code != 200 ||
		seen1.auth != "Bearer "+firstToken {
		t.Fatalf("sso fallback = %d, upstream auth %q", w.Code, seen1.auth)
	}
	// 6. Gateway-internal cookies never reach upstream in client mode.
	if w := call("first.test", "GET", "/api/auth/status",
		map[string]string{"Authorization": "Bearer " + firstToken, "Cookie": "authelia_session=fake; kept=test"}, nil); w.Code != 200 ||
		seen1.cookies["authelia_session"] != "" || seen1.cookies["kept"] != "test" {
		t.Fatalf("cookie filtering = %d, upstream cookies %v", w.Code, seen1.cookies)
	}
	// 7. Login exchanges the token for a cookie: Set-Cookie passes through.
	// (A plain-HTTP upstream sets the plain cookie name.)
	loginBody := strings.NewReader(`{"token":"` + firstToken + `"}`)
	if w := call("first.test", "POST", "/api/auth/login",
		map[string]string{"Content-Type": "application/json", "Origin": "http://first.test"}, loginBody); w.Code != 200 ||
		seen1.body != `{"token":"`+firstToken+`"}` {
		t.Fatalf("login passthrough = %d body %q", w.Code, seen1.body)
	} else {
		var found bool
		for _, c := range w.Result().Cookies() {
			if c.Name == "codexhost_token" && c.Value == firstToken {
				found = true
			}
		}
		if !found {
			t.Fatal("login Set-Cookie was not passed through")
		}
	}
	// 8. A wrong token in the login body is the device's decision, passed through.
	if w := call("first.test", "POST", "/api/auth/login",
		map[string]string{"Content-Type": "application/json", "Origin": "http://first.test"},
		strings.NewReader(`{"token":"wrong-token"}`)); w.Code != 401 {
		t.Fatalf("bad login = %d", w.Code)
	}
	// 9. Logout passes through and its clearing cookie reaches the caller.
	if w := call("first.test", "POST", "/api/auth/logout",
		map[string]string{"Cookie": "__Host-codexhost_token=" + firstToken}, nil); w.Code != 200 {
		t.Fatalf("logout = %d", w.Code)
	} else {
		var cleared bool
		for _, c := range w.Result().Cookies() {
			if c.Name == "codexhost_token" && c.MaxAge == 0 {
				cleared = true
			}
		}
		if !cleared {
			t.Fatal("logout clearing cookie was not passed through")
		}
	}
	// 10. Upstream token cookies are withheld in SSO mode but allowed in client mode.
	if w := call("first.test", "GET", "/api/auth/status",
		map[string]string{"Remote-User": "admin", "X-Set-Token-Cookie": "1"}, nil); w.Code != 200 ||
		len(w.Result().Cookies()) != 0 {
		t.Fatalf("sso response cookies = %v", w.Result().Cookies())
	}
	if w := call("first.test", "GET", "/api/auth/status",
		map[string]string{"Authorization": "Bearer " + firstToken, "X-Set-Token-Cookie": "1"}, nil); w.Code != 200 ||
		len(w.Result().Cookies()) != 1 {
		t.Fatalf("client response cookies = %v", w.Result().Cookies())
	}
	// 11. An HTTPS upstream keeps cookies as cookies: the __Host- name passes
	// through untouched, and a plain cookie is renamed to the __Host- name.
	if w := call("third.test", "GET", "/api/auth/status",
		map[string]string{"Cookie": "__Host-codexhost_token=device-token-3"}, nil); w.Code != 200 ||
		seen3.auth != "" || seen3.cookies["__Host-codexhost_token"] != "device-token-3" {
		t.Fatalf("tls cookie passthrough = %d auth %q cookies %v", w.Code, seen3.auth, seen3.cookies)
	}
	if w := call("third.test", "GET", "/api/auth/status",
		map[string]string{"Cookie": "codexhost_token=device-token-3"}, nil); w.Code != 200 ||
		seen3.cookies["__Host-codexhost_token"] != "device-token-3" || seen3.cookies["codexhost_token"] != "" {
		t.Fatalf("tls plain cookie rename = %d cookies %v", w.Code, seen3.cookies)
	}
}

func TestStripQueryPreservesComboURL(t *testing.T) {
	for _, tc := range []struct {
		name, raw, want string
	}{
		{"combo", "?@scope/pkg-a/client.js,@scope/pkg-b/client.js&rev=abc123", "?@scope/pkg-a/client.js,@scope/pkg-b/client.js&rev=abc123"},
		{"remove credentials", "?@scope/pkg/client.js&token=secret&rev=abc123&%74oken=secret", "?@scope/pkg/client.js&rev=abc123"},
		{"empty after filtering", "token=secret", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := &url.URL{Path: "/plugins/", RawQuery: tc.raw, ForceQuery: true}
			stripQuery(target, []string{"token"})
			if target.RawQuery != tc.want || target.ForceQuery {
				t.Fatalf("query = %q, ForceQuery = %t; want %q, false", target.RawQuery, target.ForceQuery, tc.want)
			}
		})
	}
}

func TestCredentiallessAuthAndConcurrentReload(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Auth-User") != "admin" || r.Header.Get("Remote-User") != "" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected upstream identity headers")
		}
		if r.URL.Path == "/hold" {
			close(entered)
			<-release
		}
		w.WriteHeader(200)
	}))
	defer upstream.Close()
	base := &config.Config{AppsFile: t.TempDir(), UnknownHostStatus: 404, Identity: config.Identity{Header: "Remote-User", AllowedUsers: []string{"admin"}}}
	app := config.App{ID: "app", Domain: "app.example.test", Upstream: upstream.URL, Auth: config.Auth{Type: "none", ForwardUserHeader: "X-Auth-User"}, Routes: []config.Route{{Path: "/**", Mode: "sso"}}}
	initial, err := config.CompileDynamic(base, []config.App{app}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := config.CompileDynamic(base, nil, []string{app.Domain})
	if err != nil {
		t.Fatal(err)
	}
	g := New(initial, nil, testLogger(), Transport())
	req := func(path, peer string) int {
		r := httptest.NewRequest("GET", "http://"+app.Domain+path, nil)
		r.RemoteAddr = peer
		r.Header.Set("Remote-User", "admin")
		r.Header.Set("X-Auth-User", "spoof")
		r.Header.Set("Authorization", "Bearer untrusted")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w.Code
	}
	if got := req("/", "192.0.2.2:1234"); got != 401 {
		t.Fatalf("untrusted identity got %d", got)
	}
	done := make(chan int, 1)
	go func() { done <- req("/hold", "127.0.0.1:1234") }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("proxy never entered upstream")
	}
	if err = g.Reload(pending); err != nil {
		close(release)
		t.Fatal(err)
	}
	got := req("/", "127.0.0.1:1234")
	close(release)
	if got != 503 || <-done != 200 {
		t.Fatal("reload interrupted existing request or did not switch route")
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 0; i < 20; i++ {
			r := req("/", "127.0.0.1:1234")
			if r != 200 && r != 503 {
				t.Errorf("unexpected status %d", r)
			}
		}
	})
	for i := 0; i < 20; i++ {
		if err = g.Reload(initial); err != nil {
			t.Error(err)
		}
		if err = g.Reload(pending); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
}
