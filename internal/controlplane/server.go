package controlplane

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/prataE/edge-sso-gateway/internal/config"
)

const maxRequest = 1 << 20

type managedNode struct {
	cfg    NodeConfig
	client *NodeClient
}
type Server struct {
	cfg       *Config
	nodes     map[string]managedNode
	publisher *PublisherClient
	auditMu   sync.Mutex
}

func New(cfg *Config) (*Server, error) {
	if cfg == nil {
		return nil, errors.New("control plane configuration required")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, nodes: make(map[string]managedNode, len(cfg.Nodes))}
	for _, n := range cfg.Nodes {
		s.nodes[n.ID] = managedNode{n, NewNodeClient(n)}
	}
	if cfg.SnapshotPublisher != nil {
		s.publisher = NewPublisherClient(*cfg.SnapshotPublisher)
	}
	return s, nil
}

func reply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func reject(w http.ResponseWriter, status int, message string) {
	reply(w, status, map[string]string{"error": message})
}
func readBody(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequest)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func baseHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func (s *Server) UIHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		baseHeaders(w)
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		w.Header().Set("X-Frame-Options", "DENY")
		peer, _, _ := net.SplitHostPort(r.RemoteAddr)
		values := r.Header.Values(s.cfg.UserHeader)
		allowed := false
		if net.ParseIP(peer).IsLoopback() && len(values) == 1 {
			for _, user := range s.cfg.AllowedUsers {
				if user == values[0] {
					allowed = true
					break
				}
			}
		}
		if !allowed {
			reject(w, 401, "authentication required")
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			csrf := r.Header.Values("X-SSO-Admin-CSRF")
			if len(csrf) != 1 || csrf[0] != "1" || strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
				reject(w, 403, "CSRF protection rejected request")
				return
			}
		}
		if r.URL.Path == "/healthz" && r.Method == "GET" {
			reply(w, 200, map[string]any{"ok": true, "user": values[0]})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/") {
			s.serveREST(w, r, "ui", values[0])
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			reject(w, 405, "method not allowed")
			return
		}
		serveUI(w, r)
	})
}

func (s *Server) APIHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		baseHeaders(w)
		values := r.Header.Values("Authorization")
		if len(s.cfg.apiToken) == 0 || len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") || subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(values[0], "Bearer ")), s.cfg.apiToken) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			reject(w, 401, "authentication required")
			return
		}
		if r.URL.Path == "/mcp" {
			if len(r.Header.Values("Origin")) != 0 {
				reject(w, 403, "browser origins are not permitted on this private MCP endpoint")
				return
			}
			s.serveMCP(w, r)
			return
		}
		if r.URL.Path == "/healthz" && r.Method == "GET" {
			reply(w, 200, map[string]bool{"ok": true})
			return
		}
		s.serveREST(w, r, "api", "bearer")
	})
}

type nodeView struct {
	ID              string `json:"id"`
	DisplayName     string `json:"display_name"`
	Online          bool   `json:"online"`
	Mode            string `json:"mode,omitempty"`
	DomainSuffix    string `json:"domain_suffix"`
	AppCount        int    `json:"app_count"`
	PendingCount    int    `json:"pending_count"`
	SnapshotFresh   bool   `json:"snapshot_fresh"`
	SnapshotVersion int64  `json:"snapshot_version"`
}

func (s *Server) overview(ctx context.Context) []nodeView {
	views := make([]nodeView, len(s.cfg.Nodes))
	var wg sync.WaitGroup
	for i, n := range s.cfg.Nodes {
		wg.Go(func() {
			view := nodeView{ID: n.ID, DisplayName: n.DisplayName, DomainSuffix: n.DomainSuffix}
			code, data, err := s.nodes[n.ID].client.Do(ctx, "GET", "/api/v1/info", nil)
			var info struct {
				NodeID          string `json:"node_id"`
				Mode            string `json:"mode"`
				AppCount        int    `json:"app_count"`
				PendingCount    int    `json:"pending_count"`
				SnapshotFresh   bool   `json:"snapshot_fresh"`
				SnapshotVersion int64  `json:"snapshot_version"`
			}
			if err == nil && code == 200 && json.Unmarshal(data, &info) == nil && info.NodeID == n.ID && (info.Mode == "header" || info.Mode == "oidc") {
				view.Online, view.Mode, view.AppCount, view.PendingCount, view.SnapshotFresh, view.SnapshotVersion = true, info.Mode, info.AppCount, info.PendingCount, info.SnapshotFresh, info.SnapshotVersion
			}
			views[i] = view
		})
	}
	wg.Wait()
	return views
}

func (s *Server) audit(channel, actor, action, node, target string, code int) {
	if s.cfg.AuditLog == "" {
		return
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	f, err := os.OpenFile(s.cfg.AuditLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_ = json.NewEncoder(f).Encode(map[string]any{"ts": time.Now().UTC(), "channel": channel, "actor": actor, "action": action, "node": node, "target": target, "ok": code >= 200 && code < 300, "status": code})
}

func (s *Server) serveREST(w http.ResponseWriter, r *http.Request, channel, actor string) {
	if r.URL.Path == "/api/v1/overview" && r.Method == "GET" {
		reply(w, 200, map[string]any{"nodes": s.overview(r.Context())})
		return
	}
	if r.URL.Path == "/api/v1/presets" && r.Method == "GET" {
		reply(w, 200, map[string]any{"presets": presets})
		return
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/api/v1/")
	if !ok {
		reject(w, 404, "not found")
		return
	}
	p := strings.Split(path, "/")
	if len(p) == 2 && p[0] == "revocation" && r.Method == "POST" {
		s.revoke(w, r, channel, actor, p[1])
		return
	}
	if len(p) < 3 || len(p) > 5 || p[0] != "nodes" {
		reject(w, 404, "not found")
		return
	}
	n, ok := s.nodes[p[1]]
	if !ok {
		reject(w, 404, "node not found")
		return
	}
	var action, target, upstream string
	var body any
	const apps = "/api/v1/apps"
	switch {
	case len(p) == 3 && p[2] == "apps" && r.Method == "GET":
		upstream = apps
		action = "list"
	case len(p) == 4 && p[2] == "apps" && ((p[3] == "preview" && r.Method == "POST") || (config.ValidRef(p[3]) && r.Method == "PUT")):
		var req ManageAppRequest
		if readBody(w, r, &req) != nil {
			reject(w, 400, "invalid application JSON")
			return
		}
		if r.Method == "PUT" {
			if req.ID != "" && req.ID != p[3] {
				reject(w, 400, "application ID does not match path")
				return
			}
			req.ID = p[3]
			upstream, action = apps+"/"+p[3], "upsert"
		} else {
			upstream, action = apps+"/preview", "preview"
		}
		id, payload, err := CompileRequest(n.cfg, req)
		if err != nil {
			reject(w, 400, err.Error())
			return
		}
		target, body = id, payload
	case len(p) == 4 && p[2] == "apps" && config.ValidRef(p[3]) && r.Method == "DELETE":
		target, upstream, action = p[3], apps+"/"+p[3], "delete_app"
	case len(p) == 4 && p[2] == "pending" && domainOK(p[3]) && r.Method == "DELETE":
		target, upstream, action = p[3], "/api/v1/pending/"+p[3], "delete_pending"
	case len(p) == 5 && p[2] == "apps" && config.ValidRef(p[3]) && r.Method == "POST" && (p[4] == "credential" || p[4] == "test"):
		target, action = p[3], p[4]
		upstream = apps + "/" + target + "/" + action
		if action == "credential" {
			var cred struct {
				Credential string `json:"credential"`
			}
			if readBody(w, r, &cred) != nil || strings.TrimSpace(cred.Credential) == "" {
				reject(w, 400, "valid credential required")
				return
			}
			body = cred
		}
	default:
		reject(w, 404, "not found")
		return
	}
	code, data, err := n.client.Do(r.Context(), r.Method, upstream, body)
	if err != nil || code < 200 || code >= 600 || !json.Valid(data) {
		code = 502
		data = []byte(`{"error":"node admin unavailable or invalid response"}`)
	}
	s.audit(channel, actor, action, n.cfg.ID, target, code)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(data)
}

type changeResult struct {
	Target string `json:"target"`
	OK     bool   `json:"ok"`
	Status int    `json:"status"`
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request, channel, actor, action string) {
	var key, value string
	switch action {
	case "revoke-all":
	case "ban-kid":
		key = "kid"
	case "revoke-user":
		key = "user"
	default:
		reject(w, 404, "not found")
		return
	}
	if key != "" {
		var input map[string]string
		if readBody(w, r, &input) != nil || len(input) != 1 || strings.TrimSpace(input[key]) != input[key] || !config.ValidRef(input[key]) {
			reject(w, 400, "invalid revocation target")
			return
		}
		value = input[key]
	}
	results := []changeResult{}
	if s.publisher != nil {
		code := 204
		if s.publisher.Change(r.Context(), action, value) != nil {
			code = 502
		}
		results = append(results, changeResult{"publisher:" + s.cfg.SnapshotPublisher.Scope, code == 204, code})
		s.audit(channel, actor, action, "publisher", value, code)
	}
	if action != "revoke-user" {
		var ids []string
		for id, node := range s.nodes {
			if node.cfg.DefaultRouteMode == "oidc_sso" {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		for _, id := range ids {
			var body any
			if key != "" {
				body = map[string]string{key: value}
			}
			code, _, err := s.nodes[id].client.Do(r.Context(), "POST", "/api/v1/revocation/"+action, body)
			if err != nil {
				code = 502
			}
			good := code >= 200 && code < 300
			results = append(results, changeResult{id, good, code})
			s.audit(channel, actor, action, id, value, code)
		}
	}
	status := 200
	if len(results) == 0 {
		reject(w, 503, "no revocation targets configured")
		return
	}
	for _, result := range results {
		if !result.OK {
			status = 502
			break
		}
	}
	reply(w, status, map[string]any{"results": results})
}
