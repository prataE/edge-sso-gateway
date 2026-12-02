package controlplane

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/prataE/edge-sso-gateway/internal/config"
)

const mcpLimit = 1 << 20
const mcpLatestVersion = "2025-11-25"

func mcpVersionSupported(v string) bool {
	switch v {
	case mcpLatestVersion, "2025-06-18", "2025-03-26", "2024-11-05":
		return true
	}
	return false
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpError       `json:"error,omitempty"`
}

func mcpFailure(id json.RawMessage, code int, message string) *mcpResponse {
	return &mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpError{code, message}}
}

func mcpSuccess(id json.RawMessage, result any) *mcpResponse {
	return &mcpResponse{JSONRPC: "2.0", ID: id, Result: result}
}

func (s *Server) serveMCP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if versions := r.Header.Values("MCP-Protocol-Version"); len(versions) > 1 || (len(versions) == 1 && !mcpVersionSupported(versions[0])) {
		http.Error(w, "unsupported MCP protocol version", http.StatusBadRequest)
		return
	}
	contentType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if contentType != "application/json" {
		http.Error(w, "expected application/json", http.StatusUnsupportedMediaType)
		return
	}
	if !mcpAcceptsJSON(strings.Join(r.Header.Values("Accept"), ",")) {
		http.Error(w, "expected application/json in Accept", http.StatusNotAcceptable)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mcpLimit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "MCP request exceeds size limit", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "cannot read MCP request", http.StatusBadRequest)
		}
		return
	}
	defer clear(body)
	response := s.handleMCP(r.Context(), body)
	if response == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

func mcpAcceptsJSON(header string) bool {
	if header == "" {
		return true
	}
	for _, part := range strings.Split(header, ",") {
		media, params, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err == nil && (media == "application/json" || media == "application/*" || media == "*/*") {
			var quality json.Number = json.Number(params["q"])
			q, err := quality.Float64()
			if quality == "" || (err == nil && q > 0 && q <= 1) {
				return true
			}
		}
	}
	return false
}

// ServeStdio serves one JSON-RPC message per line. The operator grants access
// by starting the process; diagnostics must not be written to w.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), mcpLimit+2)
	encoder := json.NewEncoder(w)
	for ctx.Err() == nil && scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := scanner.Bytes()
		if len(line) > mcpLimit {
			return errors.New("MCP stdio message exceeds size limit")
		}
		response := s.handleMCP(ctx, line)
		clear(line)
		if response != nil {
			if err := encoder.Encode(response); err != nil {
				return err
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return scanner.Err()
}

func (s *Server) handleMCP(ctx context.Context, body []byte) *mcpResponse {
	if !json.Valid(body) {
		return mcpFailure(nil, -32700, "Parse error")
	}
	var req map[string]json.RawMessage
	if json.Unmarshal(body, &req) != nil || req == nil {
		return mcpFailure(nil, -32600, "Invalid request")
	}
	var rpc, method string
	if json.Unmarshal(req["jsonrpc"], &rpc) != nil || rpc != "2.0" || json.Unmarshal(req["method"], &method) != nil || method == "" {
		return mcpFailure(nil, -32600, "Invalid request")
	}
	id, hasID := req["id"]
	if !hasID {
		return nil
	} // Notifications never invoke tools or produce output.
	// MCP request IDs must be strings or integers, not null.
	if len(id) == 0 || (id[0] != '"' && (id[0] < '0' || id[0] > '9') && id[0] != '-') || (id[0] != '"' && bytes.ContainsAny(id, ".eE")) {
		return mcpFailure(nil, -32600, "Invalid request")
	}
	var params map[string]json.RawMessage
	if p, ok := req["params"]; ok && (json.Unmarshal(p, &params) != nil || params == nil) {
		return mcpFailure(id, -32602, "Invalid params")
	}
	switch method {
	case "initialize":
		var version string
		if json.Unmarshal(params["protocolVersion"], &version) != nil || version == "" {
			return mcpFailure(id, -32602, "protocolVersion is required")
		}
		if !mcpVersionSupported(version) {
			version = mcpLatestVersion
		}
		return mcpSuccess(id, map[string]any{
			"protocolVersion": version, "capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]string{"name": "edge-sso-gateway", "version": "1.0.0"},
		})
	case "ping":
		return mcpSuccess(id, map[string]any{})
	case "tools/list":
		if _, ok := params["cursor"]; ok {
			return mcpFailure(id, -32602, "Invalid cursor")
		}
		return mcpSuccess(id, map[string]any{"tools": mcpTools})
	case "tools/call":
		var name string
		if json.Unmarshal(params["name"], &name) != nil || name == "" {
			return mcpFailure(id, -32602, "Tool name is required")
		}
		for _, tool := range mcpTools {
			if tool.Name != name {
				continue
			}
			args := make(map[string]json.RawMessage)
			if raw, ok := params["arguments"]; ok && (json.Unmarshal(raw, &args) != nil || args == nil) {
				return mcpFailure(id, -32602, "Tool arguments must be an object")
			}
			if !tool.InputSchema.validObject(args) {
				return mcpSuccess(id, mcpToolText("Arguments do not match the tool schema", true))
			}
			verb, path, payload, message := mcpRESTRequest(name, args)
			if message != "" {
				return mcpSuccess(id, mcpToolText(message, true))
			}
			return mcpSuccess(id, s.callMCPREST(ctx, verb, path, payload))
		}
		return mcpFailure(id, -32602, "Unknown tool")
	default:
		return mcpFailure(id, -32601, "Method not found")
	}
}

// mcpSchema describes and validates the JSON types accepted by tools. Domain
// rules and access checks continue to be enforced by the REST/node handlers.
type mcpSchema struct {
	Type       string               `json:"type,omitempty"`
	Properties map[string]mcpSchema `json:"properties,omitempty"`
	Required   []string             `json:"required,omitempty"`
	Additional any                  `json:"additionalProperties,omitempty"`
	Items      *mcpSchema           `json:"items,omitempty"`
	Enum       []string             `json:"enum,omitempty"`
	Pattern    string               `json:"pattern,omitempty"`
}

func mcpObject(props map[string]mcpSchema, required ...string) mcpSchema {
	return mcpSchema{Type: "object", Properties: props, Required: required, Additional: false}
}

func (s mcpSchema) validObject(fields map[string]json.RawMessage) bool {
	for _, key := range s.Required {
		if _, ok := fields[key]; !ok {
			return false
		}
	}
	for key, value := range fields {
		property, known := s.Properties[key]
		if !known {
			switch extra := s.Additional.(type) {
			case bool:
				if !extra {
					return false
				}
			case mcpSchema:
				property = extra
			}
		}
		if !property.valid(value) {
			return false
		}
	}
	return true
}

func (s mcpSchema) valid(raw json.RawMessage) bool {
	if s.Type == "" {
		return true
	}
	if bytes.Equal(raw, []byte("null")) {
		return false
	}
	switch s.Type {
	case "string":
		var value string
		if json.Unmarshal(raw, &value) != nil {
			return false
		}
		if s.Pattern != "" && !config.ValidRef(value) {
			return false
		}
		if len(s.Enum) == 0 {
			return true
		}
		for _, choice := range s.Enum {
			if value == choice {
				return true
			}
		}
	case "boolean":
		var value bool
		return json.Unmarshal(raw, &value) == nil
	case "integer":
		var value int
		return json.Unmarshal(raw, &value) == nil
	case "array":
		var value []json.RawMessage
		if json.Unmarshal(raw, &value) != nil {
			return false
		}
		for _, element := range value {
			if !s.Items.valid(element) {
				return false
			}
		}
		return true
	case "object":
		var value map[string]json.RawMessage
		return json.Unmarshal(raw, &value) == nil && s.validObject(value)
	}
	return false
}

type mcpTool struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	InputSchema mcpSchema `json:"inputSchema"`
}

var mcpTools = buildMCPTools()

func buildMCPTools() []mcpTool {
	str := mcpSchema{Type: "string"}
	segment := mcpSchema{Type: "string", Pattern: `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`}
	boolean := mcpSchema{Type: "boolean"}
	integer := mcpSchema{Type: "integer"}
	strings := mcpSchema{Type: "array", Items: &str}
	jsonObject := mcpSchema{Type: "object"}
	check := mcpObject(map[string]mcpSchema{"method": str, "path": str, "status": integer, "json_equals": jsonObject})
	login := mcpObject(map[string]mcpSchema{
		"method": str, "path": str, "status": integer, "json_equals": jsonObject,
		"body_type": str, "body": {Type: "object", Additional: str}, "mode": str,
	})
	invalidation := mcpObject(map[string]mcpSchema{"json_equals": jsonObject, "redirect_paths": strings})
	auth := mcpObject(map[string]mcpSchema{
		"type": str, "forward_user_header": str, "credential_ref": str, "cookie": str, "header": str,
		"capture_cookies": strings, "browser_cookie_allowlist": strings, "login": login, "verify": check,
		"refresh": check, "invalidation": invalidation, "logout_paths": strings,
	})
	route := mcpObject(map[string]mcpSchema{"path": str, "path_regex": str, "methods": strings, "mode": str})
	app := mcpObject(map[string]mcpSchema{
		"id": segment, "domain": str, "upstream": str, "upstream_host": str, "upstream_tls_server_name": str,
		"allowed_users": strings, "allowed_groups": strings, "oidc_device_token_compat": boolean,
		"auth": auth, "strip_query": strings, "strip_sso_headers": strings, "login_url": str,
		"token_passthrough_paths": strings, "test": check, "routes": {Type: "array", Items: &route},
	})
	preset := mcpSchema{Type: "string", Enum: []string{"codexhost_relay", "bearer_service", "cookie_service", "api_login_service", "trusted_header_service", "pending", "raw"}}
	manage := map[string]mcpSchema{
		"node": segment, "id": segment, "preset": preset, "domain": str, "upstream": str, "credential_ref": str,
		"credential": str, "cookie": str, "forward_user_header": str, "test_path": str, "test_status": integer,
		"strip_query": strings, "auth": auth, "app": app, "probe": boolean,
	}
	byID := mcpObject(map[string]mcpSchema{"node": segment, "id": segment}, "node", "id")
	return []mcpTool{
		{"sso_list_nodes", "List configured gateway nodes and their status.", mcpObject(nil)},
		{"sso_list_apps", "List apps and pending domains on a gateway node.", mcpObject(map[string]mcpSchema{"node": segment}, "node")},
		{"sso_list_presets", "List application enrollment presets.", mcpObject(nil)},
		{"sso_preview_app", "Preview configuration without publishing. The ID may be inferred from the domain if omitted.", mcpObject(manage, "node", "preset")},
		{"sso_upsert_app", "Create or update an application or declare a pending domain.", mcpObject(manage, "node", "id", "preset")},
		{"sso_rotate_credential", "Rotate an application's credential.", mcpObject(map[string]mcpSchema{"node": segment, "id": segment, "credential": str}, "node", "id", "credential")},
		{"sso_test_app", "Run the configured test for an application.", byID},
		{"sso_delete_app", "Delete an application by ID or a pending domain; supply exactly one selector.", mcpObject(map[string]mcpSchema{"node": segment, "id": segment, "pending_domain": str}, "node")},
		{"sso_revoke_sessions", "Revoke all sessions, ban a signing key, or revoke a user's sessions. Supply only the value required by the action.", mcpObject(map[string]mcpSchema{"action": {Type: "string", Enum: []string{"revoke-all", "ban-kid", "revoke-user"}}, "kid": segment, "user": segment}, "action")},
	}
}

func mcpRESTRequest(name string, args map[string]json.RawMessage) (verb, path string, payload map[string]json.RawMessage, message string) {
	const api = "/api/v1/"
	str := func(key string) string {
		var value string
		_ = json.Unmarshal(args[key], &value) // Already validated against the schema.
		return value
	}
	node, id := str("node"), str("id")
	apps := api + "nodes/" + node + "/apps"
	app := apps + "/" + id
	switch name {
	case "sso_list_nodes":
		return http.MethodGet, api + "overview", nil, ""
	case "sso_list_apps":
		return http.MethodGet, apps, nil, ""
	case "sso_list_presets":
		return http.MethodGet, api + "presets", nil, ""
	case "sso_preview_app", "sso_upsert_app":
		delete(args, "node")
		if name == "sso_preview_app" {
			return http.MethodPost, apps + "/preview", args, ""
		}
		return http.MethodPut, app, args, ""
	case "sso_rotate_credential":
		if strings.TrimSpace(str("credential")) == "" {
			return "", "", nil, "Credential is required"
		}
		return http.MethodPost, app + "/credential", map[string]json.RawMessage{"credential": args["credential"]}, ""
	case "sso_test_app":
		return http.MethodPost, app + "/test", nil, ""
	case "sso_delete_app":
		domain := str("pending_domain")
		if id != "" && args["pending_domain"] == nil {
			return http.MethodDelete, app, nil, ""
		}
		if id == "" && domainOK(domain) {
			return http.MethodDelete, api + "nodes/" + node + "/pending/" + domain, nil, ""
		}
		return "", "", nil, "Provide exactly one application ID or valid pending domain"
	case "sso_revoke_sessions":
		action := str("action")
		var field string
		switch action {
		case "revoke-all":
			if args["user"] == nil && args["kid"] == nil {
				return http.MethodPost, api + "revocation/" + action, map[string]json.RawMessage{}, ""
			}
		case "ban-kid":
			if args["user"] == nil {
				field = "kid"
			}
		case "revoke-user":
			if args["kid"] == nil {
				field = "user"
			}
		}
		if field != "" && len(str(field)) <= 256 && strings.TrimSpace(str(field)) != "" {
			return http.MethodPost, api + "revocation/" + action, map[string]json.RawMessage{field: args[field]}, ""
		}
		return "", "", nil, "Invalid revocation arguments"
	}
	return "", "", nil, "Unknown tool"
}

type mcpContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpToolResult struct {
	Content []mcpContent `json:"content"`
	IsError bool         `json:"isError,omitempty"`
}

func mcpToolText(text string, failed bool) mcpToolResult {
	return mcpToolResult{Content: []mcpContent{{"text", text}}, IsError: failed}
}

func (s *Server) callMCPREST(ctx context.Context, method, path string, payload map[string]json.RawMessage) mcpToolResult {
	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil || len(body) > mcpLimit {
			return mcpToolText("Cannot encode REST request", true)
		}
		defer clear(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, path, bytes.NewReader(body))
	if err != nil {
		return mcpToolText("Cannot build REST request", true)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	recorder := &mcpRecorder{header: make(http.Header)}
	s.serveREST(recorder, req, "mcp", "mcp")
	if recorder.overflow {
		return mcpToolText("REST result exceeds size limit", true)
	}
	text := strings.TrimSpace(recorder.body.String())
	if text == "" {
		if recorder.status == 0 {
			recorder.status = http.StatusOK
		}
		text = http.StatusText(recorder.status)
	}
	return mcpToolText(text, recorder.status >= 300)
}

// mcpRecorder retains the REST response without allowing unbounded buffering.
type mcpRecorder struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	overflow bool
}

func (r *mcpRecorder) Header() http.Header { return r.header }
func (r *mcpRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}
func (r *mcpRecorder) Write(data []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	if r.overflow || len(data) > mcpLimit-r.body.Len() {
		r.overflow = true
		return 0, errors.New("REST result exceeds size limit")
	}
	return r.body.Write(data)
}
