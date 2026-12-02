package admin

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prataE/edge-sso-gateway/internal/auth"
	"github.com/prataE/edge-sso-gateway/internal/config"
	"github.com/prataE/edge-sso-gateway/internal/proxy"
	"github.com/prataE/edge-sso-gateway/internal/statefile"
	"github.com/prataE/edge-sso-gateway/internal/vault"
)

const maxBody = 1 << 20

type Server struct {
	cfg     *config.Config
	apps    []config.App
	pending []string
	gw      *proxy.Gateway
	store   *vault.Store
	rt      http.RoundTripper
	token   []byte
	logger  *slog.Logger
	mu      sync.Mutex
}

type upsertReq struct {
	State      string      `json:"state"`
	Domain     string      `json:"domain"`
	App        *config.App `json:"app"`
	Credential string      `json:"credential"`
	Probe      bool        `json:"probe"`
}

type credReq struct {
	Credential string `json:"credential"`
}
type kidReq struct {
	Kid string `json:"kid"`
}

type testView struct {
	Status        int    `json:"status"`
	ContentType   string `json:"content_type,omitempty"`
	Authenticated bool   `json:"authenticated"`
	LatencyMS     int64  `json:"latency_ms"`
	Err           string `json:"err,omitempty"`
}

type appView struct {
	config.App
	HasCredential bool `json:"has_credential"`
}

func New(cfg *config.Config, gw *proxy.Gateway, store *vault.Store, rt http.RoundTripper, logger *slog.Logger) (*Server, error) {
	if cfg == nil || cfg.Admin == nil {
		return nil, errors.New("admin interface disabled")
	}
	raw, err := statefile.ReadPrivate(cfg.Admin.TokenFile, 4096)
	if err != nil {
		return nil, errors.New("cannot read admin token")
	}
	token := bytes.TrimSpace(raw)
	if len(token) < 32 {
		clear(raw)
		return nil, errors.New("admin token too short")
	}
	out := append([]byte(nil), token...)
	clear(raw)
	return &Server{cfg: cfg, apps: slices.Clone(cfg.Applications), pending: slices.Clone(cfg.PendingDomains), gw: gw, store: store, rt: rt, token: out, logger: logger}, nil
}

func (s *Server) Start(ctx context.Context) (func(), error) {
	ctx, stop := context.WithCancel(ctx)
	ln, err := net.Listen("tcp", s.cfg.Admin.Listen)
	if err != nil {
		stop()
		return nil, errors.New("cannot bind admin listener")
	}
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 30 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Error("admin_stopped")
		}
	}()
	s.logger.Info("admin_listening", "address", s.cfg.Admin.Listen, "node", s.cfg.Admin.NodeID)
	return func() { stop(); <-done; _ = srv.Close() }, nil
}

func (s *Server) callbackHost() string {
	if s.cfg.Identity.OIDC != nil {
		return s.cfg.Identity.OIDC.CallbackHost
	}
	return ""
}
func (s *Server) oidcMode() bool { return s.cfg.Identity.OIDC != nil }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func writeErr(w http.ResponseWriter, status int, msg string, test *testView) {
	m := map[string]any{"error": msg}
	if test != nil {
		m["test"] = test
	}
	writeJSON(w, status, m)
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func (s *Server) audit(r *http.Request, action, target string, ok bool, status int, detail string) {
	remote, _, _ := net.SplitHostPort(r.RemoteAddr)
	s.logger.Info("admin_audit", "action", action, "target", target, "ok", ok, "status", status, "remote", remote, "detail", detail)
	if s.cfg.Admin.AuditLog == "" {
		return
	}
	line, err := json.Marshal(map[string]any{"ts": time.Now().UTC().Format(time.RFC3339), "action": action, "target": target, "ok": ok, "status": status, "remote": remote, "detail": detail})
	if err != nil {
		return
	}
	f, err := os.OpenFile(s.cfg.Admin.AuditLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}

func (s *Server) authorized(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	if len(h) <= len("Bearer ") || !strings.EqualFold(h[:len("Bearer ")], "Bearer ") {
		return false
	}
	got := []byte(h[len("Bearer "):])
	return subtle.ConstantTimeCompare(got, s.token) == 1
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.authorized(r) {
		writeErr(w, http.StatusUnauthorized, "unauthorized", nil)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && path == "/api/v1/info":
		s.handleInfo(w)
	case r.Method == http.MethodGet && path == "/api/v1/apps":
		s.handleList(w)
	case r.Method == http.MethodPost && path == "/api/v1/apps/preview":
		s.handlePreview(w, r)
	case r.Method == http.MethodPost && path == "/api/v1/revocation/revoke-all":
		s.handleRevokeAll(w, r)
	case r.Method == http.MethodPost && path == "/api/v1/revocation/ban-kid":
		s.handleBanKid(w, r)
	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/api/v1/pending/"):
		s.handleDeletePending(w, r, strings.TrimPrefix(path, "/api/v1/pending/"))
	case strings.HasPrefix(path, "/api/v1/apps/"):
		s.routeApp(w, r, strings.TrimPrefix(path, "/api/v1/apps/"))
	default:
		writeErr(w, http.StatusNotFound, "not found", nil)
	}
}

func (s *Server) routeApp(w http.ResponseWriter, r *http.Request, tail string) {
	id, sub, hasSub := strings.Cut(tail, "/")
	if !config.ValidRef(id) {
		writeErr(w, http.StatusBadRequest, "invalid application ID", nil)
		return
	}
	switch {
	case !hasSub && r.Method == http.MethodPut:
		s.handleUpsert(w, r, id)
	case !hasSub && r.Method == http.MethodDelete:
		s.handleDelete(w, r, id)
	case hasSub && sub == "credential" && r.Method == http.MethodPost:
		s.handleRotate(w, r, id)
	case hasSub && sub == "test" && r.Method == http.MethodPost:
		s.handleTest(w, r, id)
	default:
		writeErr(w, http.StatusNotFound, "not found", nil)
	}
}

func (s *Server) handleInfo(w http.ResponseWriter) {
	s.mu.Lock()
	apps, pending := len(s.apps), len(s.pending)
	s.mu.Unlock()
	mode := "header"
	scope, suffix := "", s.cfg.Admin.AllowedDomainSuffix
	if o := s.cfg.Identity.OIDC; o != nil {
		mode, scope, suffix = "oidc", o.RevocationSnapshot.Scope, o.RevocationSnapshot.DomainSuffix
	}
	fresh, ver := s.gw.OIDCStatus()
	writeJSON(w, 200, map[string]any{"node_id": s.cfg.Admin.NodeID, "mode": mode, "callback_host": s.callbackHost(), "snapshot_scope": scope, "domain_suffix": suffix, "app_count": apps, "pending_count": pending, "snapshot_fresh": fresh, "snapshot_version": ver})
}

func (s *Server) handleList(w http.ResponseWriter) {
	s.mu.Lock()
	apps := slices.Clone(s.apps)
	pending := slices.Clone(s.pending)
	s.mu.Unlock()
	views := make([]appView, len(apps))
	for i, a := range apps {
		has := a.Auth.Type != "none" && s.store.Has(a.Auth.CredentialRef)
		views[i] = appView{App: a, HasCredential: has}
	}
	if pending == nil {
		pending = []string{}
	}
	writeJSON(w, 200, map[string]any{"applications": views, "pending_domains": pending})
}

func bindingChanged(oldApp, nextApp config.App) bool {
	return !strings.EqualFold(oldApp.Domain, nextApp.Domain) || oldApp.Upstream != nextApp.Upstream ||
		!strings.EqualFold(oldApp.UpstreamHost, nextApp.UpstreamHost) || !strings.EqualFold(oldApp.UpstreamTLSServerName, nextApp.UpstreamTLSServerName) ||
		!reflect.DeepEqual(oldApp.Auth, nextApp.Auth)
}

func (s *Server) validateCandidate(id string, req upsertReq) (*config.Config, *config.App, *config.App, []config.App, []string, error) {
	if req.State == "pending" {
		d := strings.ToLower(strings.TrimSpace(req.Domain))
		if req.App != nil || req.Credential != "" || s.cfg.Admin.CheckDomain(d, s.callbackHost()) != nil {
			return nil, nil, nil, nil, nil, errors.New("invalid pending domain request")
		}
		pending := slices.Clone(s.pending)
		if !slices.Contains(pending, d) {
			pending = append(pending, d)
		}
		compiled, err := config.CompileDynamic(s.cfg, s.apps, pending)
		return compiled, nil, nil, slices.Clone(s.apps), pending, err
	}
	if req.State != "" && req.State != "active" || req.App == nil || req.App.ID != id {
		return nil, nil, nil, nil, nil, errors.New("invalid application payload")
	}
	nextApps := slices.Clone(s.apps)
	var oldApp *config.App
	idx := -1
	for i := range nextApps {
		if nextApps[i].ID == id {
			cp := nextApps[i]
			oldApp = &cp
			idx = i
			break
		}
	}
	app := *req.App
	if idx >= 0 {
		nextApps[idx] = app
	} else {
		nextApps = append(nextApps, app)
	}
	nextPending := slices.DeleteFunc(slices.Clone(s.pending), func(d string) bool { return strings.EqualFold(d, app.Domain) })
	compiled, err := config.CompileDynamic(s.cfg, nextApps, nextPending)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	var compiledApp *config.App
	for i := range compiled.Applications {
		if compiled.Applications[i].ID == id {
			compiledApp = &compiled.Applications[i]
			break
		}
	}
	if compiledApp == nil {
		return nil, nil, nil, nil, nil, errors.New("compiled application missing")
	}
	if err := s.cfg.Admin.CheckAppPolicy(*compiledApp, s.callbackHost(), s.cfg.Listen, s.oidcMode()); err != nil {
		return nil, nil, nil, nil, nil, err
	}
	if compiledApp.Auth.Type != "none" {
		ref := compiledApp.Auth.CredentialRef
		if oldApp == nil {
			if req.Credential == "" {
				return nil, nil, nil, nil, nil, errors.New("new application requires a credential")
			}
			if s.store.Has(ref) {
				return nil, nil, nil, nil, nil, errors.New("credential reference already exists in vault")
			}
		} else if bindingChanged(*oldApp, *compiledApp) {
			if req.Credential == "" || strings.EqualFold(ref, oldApp.Auth.CredentialRef) || s.store.Has(ref) {
				return nil, nil, nil, nil, nil, errors.New("upstream or auth change requires a fresh unused credential reference and new credential")
			}
		}
	} else if req.Credential != "" {
		return nil, nil, nil, nil, nil, errors.New("none auth does not accept a credential")
	}
	return compiled, compiledApp, oldApp, nextApps, nextPending, nil
}

func (s *Server) probeApp(ctx context.Context, app *config.App, cred []byte, useStore bool) testView {
	start := time.Now()
	client := auth.NewClient(app, slog.New(slog.DiscardHandler), s.rt)
	var res auth.Result
	for attempt := 0; attempt < 3; attempt++ {
		c, cancel := context.WithTimeout(ctx, 12*time.Second)
		if useStore {
			res = client.Test(c, s.store)
		} else {
			res = client.TestWithCredential(c, cred)
		}
		cancel()
		if res.OK || res.Status != 0 {
			break
		}
		if attempt < 2 {
			select {
			case <-ctx.Done():
				break
			case <-time.After(2 * time.Second):
			}
		}
	}
	result := testView{Status: res.Status, Authenticated: res.OK, LatencyMS: time.Since(start).Milliseconds()}
	switch res.ContentType {
	case "application/json", "text/plain", "text/html":
		result.ContentType = res.ContentType
	}
	if res.Err != "" {
		result.Err = "backend request or credential check failed"
	}
	return result
}

func (s *Server) handlePreview(w http.ResponseWriter, r *http.Request) {
	var req upsertReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid JSON", nil)
		return
	}
	id := "pending"
	if req.App != nil {
		id = req.App.ID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, compiledApp, _, apps, pending, err := s.validateCandidate(id, req)
	if err != nil {
		writeErr(w, 400, err.Error(), nil)
		return
	}
	out := map[string]any{"valid": true, "app_count": len(apps), "pending_count": len(pending)}
	if compiledApp != nil && req.Probe {
		var cred []byte
		useStore := req.Credential == "" && compiledApp.Auth.Type != "none"
		if req.Credential != "" {
			cred = []byte(req.Credential)
			defer clear(cred)
		}
		tv := s.probeApp(r.Context(), compiledApp, cred, useStore)
		out["test"] = tv
		if !tv.Authenticated {
			writeErr(w, 422, "probe failed", &tv)
			return
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleUpsert(w http.ResponseWriter, r *http.Request, id string) {
	var req upsertReq
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, 400, "invalid JSON", nil)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	compiled, compiledApp, oldApp, _, _, err := s.validateCandidate(id, req)
	if err != nil {
		s.audit(r, "upsert", id, false, 400, err.Error())
		writeErr(w, 400, err.Error(), nil)
		return
	}
	var cred []byte
	if req.Credential != "" {
		cred = []byte(req.Credential)
		defer clear(cred)
	}
	var tv *testView
	if compiledApp != nil {
		res := s.probeApp(r.Context(), compiledApp, cred, len(cred) == 0 && compiledApp.Auth.Type != "none")
		tv = &res
		if !res.Authenticated {
			s.audit(r, "upsert", id, false, 422, "verification failed")
			writeErr(w, 422, "backend verification failed", tv)
			return
		}
	}
	prevAppsJSON, err := config.MarshalApps(s.apps, s.pending)
	if err != nil {
		writeErr(w, 500, "cannot snapshot registry", nil)
		return
	}
	nextAppsJSON, err := config.MarshalApps(compiled.Applications, compiled.PendingDomains)
	if err != nil {
		writeErr(w, 500, "cannot encode registry", nil)
		return
	}
	var prevRaw []byte
	hadPrev, wroteCred := false, false
	ref := ""
	if compiledApp != nil && len(cred) > 0 {
		ref = compiledApp.Auth.CredentialRef
		prevRaw, hadPrev, err = s.store.BackupRaw(ref)
		if err != nil {
			s.audit(r, "upsert", id, false, 500, "vault backup failed")
			writeErr(w, 500, "vault backup failed", nil)
			return
		}
		if err = s.store.Set(ref, cred); err != nil {
			s.audit(r, "upsert", id, false, 500, "vault write failed")
			writeErr(w, 500, "vault write failed", nil)
			return
		}
		wroteCred = true
	}
	rollback := func() {
		if wroteCred {
			if hadPrev {
				_ = s.store.RestoreRaw(ref, prevRaw)
			} else {
				_ = s.store.Delete(ref)
			}
		}
		_ = statefile.Write(s.cfg.AppsFile, prevAppsJSON, 0600)
	}
	if err = statefile.Write(s.cfg.AppsFile, nextAppsJSON, 0600); err != nil {
		rollback()
		s.audit(r, "upsert", id, false, 500, "persist failed")
		writeErr(w, 500, "persist failed", nil)
		return
	}
	if err = s.gw.Reload(compiled); err != nil {
		rollback()
		s.audit(r, "upsert", id, false, 500, "reload failed")
		writeErr(w, 500, "reload failed", nil)
		return
	}
	s.apps, s.pending = compiled.Applications, compiled.PendingDomains
	target := id
	if req.State == "pending" {
		target = strings.ToLower(strings.TrimSpace(req.Domain))
	} else if oldApp != nil && oldApp.Auth.Type != "none" && !strings.EqualFold(oldApp.Auth.CredentialRef, compiledApp.Auth.CredentialRef) {
		_ = s.store.Delete(oldApp.Auth.CredentialRef)
	}
	s.audit(r, "upsert", target, true, 200, "applied")
	out := map[string]any{"status": "applied", "id": id}
	if tv != nil {
		out["test"] = tv
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleRotate(w http.ResponseWriter, r *http.Request, id string) {
	var req credReq
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Credential) == "" {
		writeErr(w, 400, "credential required", nil)
		return
	}
	cred := []byte(req.Credential)
	defer clear(cred)
	s.mu.Lock()
	defer s.mu.Unlock()
	var target *config.App
	for i := range s.apps {
		if s.apps[i].ID == id {
			cp := s.apps[i]
			target = &cp
			break
		}
	}
	if target == nil {
		writeErr(w, 404, "unknown application", nil)
		return
	}
	if target.Auth.Type == "none" {
		writeErr(w, 400, "application uses no backend credential", nil)
		return
	}
	tv := s.probeApp(r.Context(), target, cred, false)
	if !tv.Authenticated {
		s.audit(r, "rotate_credential", id, false, 422, "verification failed")
		writeErr(w, 422, "credential verification failed", &tv)
		return
	}
	if err := s.store.Set(target.Auth.CredentialRef, cred); err != nil {
		s.audit(r, "rotate_credential", id, false, 500, "vault write failed")
		writeErr(w, 500, "vault write failed", nil)
		return
	}
	s.audit(r, "rotate_credential", id, true, 200, "rotated")
	writeJSON(w, 200, map[string]any{"status": "rotated", "id": id, "test": tv})
}

func (s *Server) handleTest(w http.ResponseWriter, r *http.Request, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var target *config.App
	for i := range s.apps {
		if s.apps[i].ID == id {
			cp := s.apps[i]
			target = &cp
			break
		}
	}
	if target == nil {
		writeErr(w, 404, "unknown application", nil)
		return
	}
	tv := s.probeApp(r.Context(), target, nil, target.Auth.Type != "none")
	status := 200
	if !tv.Authenticated {
		status = 502
	}
	writeJSON(w, status, tv)
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request, id string) {
	mode := r.URL.Query().Get("mode")
	if mode == "" {
		mode = "remove"
	}
	if mode != "remove" && mode != "pending" {
		writeErr(w, 400, "invalid delete mode", nil)
		return
	}
	delCred := r.URL.Query().Get("delete_credential") == "true"
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i := range s.apps {
		if s.apps[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeErr(w, 404, "unknown application", nil)
		return
	}
	removed := s.apps[idx]
	nextApps := append(slices.Clone(s.apps[:idx]), s.apps[idx+1:]...)
	nextPending := slices.Clone(s.pending)
	if mode == "pending" && !slices.Contains(nextPending, removed.Domain) {
		nextPending = append(nextPending, removed.Domain)
	}
	compiled, err := config.CompileDynamic(s.cfg, nextApps, nextPending)
	if err != nil {
		s.audit(r, "delete", id, false, 400, err.Error())
		writeErr(w, 400, err.Error(), nil)
		return
	}
	nextJSON, err := config.MarshalApps(nextApps, nextPending)
	if err != nil {
		writeErr(w, 500, "cannot encode registry", nil)
		return
	}
	prevJSON, err := config.MarshalApps(s.apps, s.pending)
	if err != nil {
		writeErr(w, 500, "cannot snapshot registry", nil)
		return
	}
	if err = statefile.Write(s.cfg.AppsFile, nextJSON, 0600); err != nil {
		writeErr(w, 500, "persist failed", nil)
		return
	}
	if err = s.gw.Reload(compiled); err != nil {
		_ = statefile.Write(s.cfg.AppsFile, prevJSON, 0600)
		writeErr(w, 500, "reload failed", nil)
		return
	}
	s.apps, s.pending = compiled.Applications, compiled.PendingDomains
	if delCred && removed.Auth.Type != "none" {
		_ = s.store.Delete(removed.Auth.CredentialRef)
	}
	s.audit(r, "delete", id, true, 200, mode)
	writeJSON(w, 200, map[string]any{"status": "deleted", "id": id, "mode": mode})
}

func (s *Server) handleDeletePending(w http.ResponseWriter, r *http.Request, domain string) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.pending, domain) {
		writeErr(w, 404, "unknown pending domain", nil)
		return
	}
	nextPending := slices.DeleteFunc(slices.Clone(s.pending), func(d string) bool { return d == domain })
	compiled, err := config.CompileDynamic(s.cfg, s.apps, nextPending)
	if err != nil {
		writeErr(w, 400, err.Error(), nil)
		return
	}
	nextJSON, err := config.MarshalApps(s.apps, nextPending)
	if err != nil {
		writeErr(w, 500, "cannot encode registry", nil)
		return
	}
	prevJSON, err := config.MarshalApps(s.apps, s.pending)
	if err != nil {
		writeErr(w, 500, "cannot snapshot registry", nil)
		return
	}
	if err = statefile.Write(s.cfg.AppsFile, nextJSON, 0600); err != nil {
		writeErr(w, 500, "persist failed", nil)
		return
	}
	if err = s.gw.Reload(compiled); err != nil {
		_ = statefile.Write(s.cfg.AppsFile, prevJSON, 0600)
		writeErr(w, 500, "reload failed", nil)
		return
	}
	s.pending = compiled.PendingDomains
	s.audit(r, "delete_pending", domain, true, 200, "removed")
	writeJSON(w, 200, map[string]any{"status": "deleted", "domain": domain})
}

func (s *Server) handleRevokeAll(w http.ResponseWriter, r *http.Request) {
	if err := s.gw.RevokeAll(); err != nil {
		s.audit(r, "revoke_all", "*", false, 400, err.Error())
		writeErr(w, 400, err.Error(), nil)
		return
	}
	s.audit(r, "revoke_all", "*", true, 204, "ok")
	w.WriteHeader(204)
}

func (s *Server) handleBanKid(w http.ResponseWriter, r *http.Request) {
	var req kidReq
	if err := decodeJSON(r, &req); err != nil || req.Kid == "" {
		writeErr(w, 400, "kid required", nil)
		return
	}
	if err := s.gw.BanKid(req.Kid); err != nil {
		s.audit(r, "ban_kid", req.Kid, false, 400, err.Error())
		writeErr(w, 400, err.Error(), nil)
		return
	}
	s.audit(r, "ban_kid", req.Kid, true, 204, "ok")
	w.WriteHeader(204)
}
