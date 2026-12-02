package proxy

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/prataE/edge-sso-gateway/internal/config"
	"github.com/prataE/edge-sso-gateway/internal/oidc"
	"github.com/prataE/edge-sso-gateway/internal/revocation"
)

const browserCookie = "__Host-gz_login_nonce"
const flowCookie = "__Host-gz_oidc_flow"

type oidcGateway struct {
	cfg                   *config.OIDCConfig
	client                *oidc.Client
	keys                  *oidc.JWKS
	rev                   *revocation.Client
	sessions              *oidc.Sessions
	start, flow, complete oidc.Tickets
	refreshLocks          [64]sync.Mutex
}

func (g *Gateway) StartOIDC(ctx context.Context, cfg *config.OIDCConfig, logger *slog.Logger) error {
	if cfg == nil {
		return nil
	}
	c, err := oidc.NewClient(*cfg)
	if err != nil {
		return err
	}
	rev, err := revocation.NewClient(cfg.RevocationSnapshot)
	if err != nil {
		return err
	}
	sessions, err := oidc.OpenSessions(cfg.Session, g.store)
	if err != nil {
		logger.Warn("previous browser sessions unavailable; login required")
	}
	o := &oidcGateway{cfg: cfg, client: c, keys: oidc.NewJWKS(*cfg), rev: rev, sessions: sessions}
	g.oidc = o
	go c.Run(ctx)
	go o.keys.Run(ctx)
	go rev.Run(ctx)
	return nil
}

func authCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, MaxAge: maxAge, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}
func cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}
func bound(secret string, expected [32]byte) bool {
	if len(secret) != 43 {
		return false
	}
	hash := oidc.Binding(secret)
	return subtle.ConstantTimeCompare(hash[:], expected[:]) == 1
}
func redirectOIDC(w http.ResponseWriter, target string) {
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusFound)
}
func (g *Gateway) allowed(s oidc.Session, app *appProxy) bool {
	users := app.config.AllowedUsers
	if len(users) == 0 && len(app.config.AllowedGroups) == 0 {
		users = g.identity.AllowedUsers
	}
	return g.oidc.rev.Allows(time.Now(), s.Domain, s.User, s.Subject, s.Kid, s.Created, users, app.config.AllowedGroups)
}

func (g *Gateway) handleCallback(w http.ResponseWriter, r *http.Request, host string) {
	o := g.oidc
	if r.Method != http.MethodGet || !safePath(r.URL) {
		reject(w, 404)
		return
	}
	q := r.URL.Query()
	switch r.URL.Path {
	case "/_sso/start":
		if !o.cfg.SharedCallback {
			reject(w, 404)
			return
		}
		v, ok := o.start.Take(q.Get("ticket"), nil)
		if !ok {
			reject(w, 403)
			return
		}
		g.startFlow(w, v)
	case o.cfg.CallbackPath:
		f, ok := o.flow.Take(q.Get("state"), func(v oidc.Transit) bool { return bound(cookieValue(r, flowCookie), v.FlowCookie) })
		if !ok {
			reject(w, 403)
			return
		}
		authCookie(w, flowCookie, "", -1)
		app := g.routes.Load().hosts[f.Domain]
		code := q.Get("code")
		if app == nil || app.config.ID != f.App || code == "" || len(code) > 4096 || (!o.cfg.SharedCallback && (host != f.Domain || !bound(cookieValue(r, browserCookie), f.Browser))) {
			reject(w, 403)
			return
		}
		before := time.Now()
		t, err := o.client.Exchange(r.Context(), code, f.Verifier)
		if err != nil {
			reject(w, 502)
			return
		}
		claims, err := o.keys.Verify(r.Context(), t.ID, f.Nonce, o.rev.Banned)
		if err != nil {
			reject(w, 403)
			return
		}
		name := claims.Username
		if name == "" {
			name, err = o.client.Username(r.Context(), t.Access, claims.Subject)
			if err != nil {
				reject(w, 403)
				return
			}
		}
		created := claims.IssuedAt.Time
		if created.After(before) {
			created = before
		}
		s := oidc.Session{App: f.App, Domain: f.Domain, User: name, Subject: claims.Subject, Kid: claims.Kid, Created: created, Seen: time.Now(), AccessExpires: claims.ExpiresAt.Time, RefreshToken: t.Refresh}
		if !g.allowed(s, app) {
			reject(w, 403)
			return
		}
		id, err := o.sessions.Add(s)
		if err != nil {
			reject(w, 503)
			return
		}
		f.Session = id
		if !o.cfg.SharedCallback {
			g.finishLogin(w, f)
			return
		}
		ticket, ok := o.complete.Issue(f, time.Minute)
		if !ok {
			_ = o.sessions.Delete(id, f.App, f.Domain)
			reject(w, 503)
			return
		}
		redirectOIDC(w, "https://"+f.Domain+"/_sso/complete?code="+ticket)
	default:
		reject(w, 404)
	}
}

func (g *Gateway) startFlow(w http.ResponseWriter, v oidc.Transit) {
	secret := oidc.Random()
	v.FlowCookie = oidc.Binding(secret)
	v.Nonce, v.Verifier = oidc.Random(), oidc.Random()
	state, ok := g.oidc.flow.Issue(v, 10*time.Minute)
	if !ok {
		reject(w, 503)
		return
	}
	authCookie(w, flowCookie, secret, 600)
	redirectOIDC(w, g.oidc.client.AuthURL(state, v.Nonce, v.Verifier)+"#")
}

func (g *Gateway) finishLogin(w http.ResponseWriter, f oidc.Transit) {
	authCookie(w, browserCookie, "", -1)
	authCookie(w, g.oidc.cfg.Session.CookieName, f.Session, 0)
	redirectOIDC(w, f.Return+"#")
}

func (g *Gateway) oidcRequest(w http.ResponseWriter, r *http.Request, app *appProxy, scheme, mode string) {
	o := g.oidc
	if scheme != "https" {
		reject(w, 403)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	id := cookieValue(r, o.cfg.Session.CookieName)
	switch r.URL.Path {
	case o.cfg.CallbackPath:
		if o.cfg.SharedCallback {
			reject(w, 404)
			return
		}
		g.handleCallback(w, r, app.config.Domain)
		return
	case "/_sso/complete":
		if !o.cfg.SharedCallback || r.Method != http.MethodGet {
			reject(w, 404)
			return
		}
		v, ok := o.complete.Take(r.URL.Query().Get("code"), func(v oidc.Transit) bool {
			return v.App == app.config.ID && v.Domain == app.config.Domain && bound(cookieValue(r, browserCookie), v.Browser)
		})
		if !ok {
			reject(w, 403)
			return
		}
		s, ok := o.sessions.Get(v.Session, v.App, v.Domain)
		if !ok || !g.allowed(s, app) {
			reject(w, 403)
			return
		}
		g.finishLogin(w, v)
		return
	case "/_sso/logout":
		if r.Method != http.MethodPost || r.Header.Get("Sec-Fetch-Site") == "cross-site" || (r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "https://"+r.Host) {
			reject(w, 403)
			return
		}
		if err := o.sessions.Delete(id, app.config.ID, app.config.Domain); err != nil {
			reject(w, 503)
			return
		}
		authCookie(w, o.cfg.Session.CookieName, "", -1)
		w.WriteHeader(204)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/_sso/") {
		reject(w, 404)
		return
	}
	if mode == "client_token" && r.Method == http.MethodPost && (r.URL.Path == "/api/auth/login" || r.URL.Path == "/api/auth/logout") {
		g.forwardClientToken(r, app, scheme)
		app.clientProxy.ServeHTTP(w, r)
		return
	}
	if mode != "oidc_sso" {
		reject(w, 403)
		return
	}
	if app.config.OIDCDeviceTokenCompat && (r.Header.Get("Authorization") != "" || cookieValue(r, tokenCookieNames[0]) != "" || cookieValue(r, tokenCookieNames[1]) != "") {
		if !g.validClientToken(app, r) {
			reject(w, 401)
			return
		}
		g.forwardClientToken(r, app, scheme)
		app.clientProxy.ServeHTTP(w, r)
		return
	}
	if s, ok := o.sessions.Get(id, app.config.ID, app.config.Domain); ok && g.allowed(s, app) && g.refreshSession(r.Context(), id, app) {
		o.sessions.Touch(id)
		g.forwardClientToken(r, app, scheme)
		app.sso.ServeHTTP(w, withUser(r, s.User))
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		reject(w, 401)
		return
	}
	if !o.rev.Current().Fresh(time.Now()) {
		reject(w, 503)
		return
	}
	if strings.HasPrefix(r.URL.EscapedPath(), "//") {
		reject(w, 400)
		return
	}
	target := *r.URL
	stripQuery(&target, app.config.StripQuery)
	nonce := oidc.Random()
	authCookie(w, browserCookie, nonce, 900)
	v := oidc.Transit{App: app.config.ID, Domain: app.config.Domain, Return: target.RequestURI(), Browser: oidc.Binding(nonce)}
	if !o.cfg.SharedCallback {
		g.startFlow(w, v)
		return
	}
	t, ok := o.start.Issue(v, 5*time.Minute)
	if !ok {
		reject(w, 503)
		return
	}
	redirectOIDC(w, "https://"+o.cfg.CallbackHost+"/_sso/start?ticket="+t+"#")
}

// Serialize rotating refresh tokens for a session without unbounded locks.
func (g *Gateway) refreshSession(ctx context.Context, id string, app *appProxy) bool {
	o := g.oidc
	s, ok := o.sessions.Get(id, app.config.ID, app.config.Domain)
	if !ok || !g.allowed(s, app) {
		return false
	}
	if time.Until(s.AccessExpires) > o.cfg.Session.RefreshBeforeExpiry || s.RefreshToken == "" {
		return time.Now().Before(s.AccessExpires)
	}
	h := oidc.Binding(id)
	lock := &o.refreshLocks[h[0]%64]
	lock.Lock()
	defer lock.Unlock()
	s, ok = o.sessions.Get(id, app.config.ID, app.config.Domain)
	if !ok || !g.allowed(s, app) {
		return false
	}
	if time.Until(s.AccessExpires) > o.cfg.Session.RefreshBeforeExpiry {
		return true
	}
	tokens, err := o.client.Refresh(ctx, s.RefreshToken)
	if errors.Is(err, oidc.ErrInvalidGrant) {
		_ = o.sessions.Delete(id, s.App, s.Domain)
		return false
	}
	if err != nil {
		return time.Now().Before(s.AccessExpires) && g.allowed(s, app)
	}
	claims, err := o.keys.Verify(ctx, tokens.ID, "", o.rev.Banned)
	if err != nil || claims.Subject != s.Subject || (claims.Username != "" && claims.Username != s.User) {
		return false
	}
	next := s
	next.AccessExpires = claims.ExpiresAt.Time
	next.Kid = claims.Kid
	next.Seen = time.Now()
	if tokens.Refresh != "" {
		next.RefreshToken = tokens.Refresh
	}
	return time.Now().Before(next.AccessExpires) && g.allowed(next, app) && o.sessions.Update(id, s, next)
}

func (g *Gateway) RevokeAll() error {
	if g.oidc == nil {
		return errors.New("OIDC unavailable")
	}
	g.oidc.rev.RevokeAll()
	return g.oidc.sessions.ClearAll()
}
func (g *Gateway) BanKid(kid string) error {
	if g.oidc == nil {
		return errors.New("OIDC unavailable")
	}
	if err := g.oidc.rev.BanKid(kid); err != nil {
		return err
	}
	return g.oidc.sessions.DeleteByKid(kid)
}
