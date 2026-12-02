package controlplane

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prataE/edge-sso-gateway/internal/config"
	"github.com/prataE/edge-sso-gateway/internal/statefile"
	"gopkg.in/yaml.v3"
)

const maxConfigBytes = 1 << 20

type Config struct {
	Version           int              `yaml:"version"`
	UIListen          string           `yaml:"ui_listen"`
	APIListen         string           `yaml:"api_listen"`
	TokenFile         string           `yaml:"token_file"`
	AllowedUsers      []string         `yaml:"allowed_users"`
	UserHeader        string           `yaml:"user_header"`
	AuditLog          string           `yaml:"audit_log"`
	SnapshotPublisher *PublisherConfig `yaml:"snapshot_publisher"`
	Nodes             []NodeConfig     `yaml:"nodes"`

	apiToken []byte
}

type NodeConfig struct {
	ID               string `yaml:"id"`
	DisplayName      string `yaml:"display_name"`
	DomainSuffix     string `yaml:"domain_suffix"`
	URL              string `yaml:"url"`
	TokenFile        string `yaml:"token_file"`
	DefaultRouteMode string `yaml:"default_route_mode"`
	RelayUpstream    string `yaml:"relay_upstream"`

	token []byte
}

type PublisherConfig struct {
	Socket string `yaml:"socket"`
	Scope  string `yaml:"scope"`
}

func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open control plane configuration")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil || len(raw) > maxConfigBytes {
		return nil, errors.New("cannot read control plane configuration")
	}
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid control plane configuration YAML")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) Validate() error {
	if c == nil {
		return errors.New("missing control plane configuration")
	}
	// A failed revalidation must not leave usable credentials in the config.
	clear(c.apiToken)
	c.apiToken = nil
	for i := range c.Nodes {
		clear(c.Nodes[i].token)
		c.Nodes[i].token = nil
	}
	if c.Version != 1 {
		return errors.New("control plane requires configuration version 1")
	}
	if c.UIListen == "" && c.APIListen == "" {
		return errors.New("at least one listener is required")
	}
	var ui netip.AddrPort
	if c.UIListen != "" {
		addr, ok := privateEndpoint(c.UIListen)
		if !ok || !addr.Addr().IsLoopback() {
			return errors.New("ui_listen requires a loopback literal IP and port")
		}
		ui = addr
	}
	if c.APIListen != "" {
		api, ok := privateEndpoint(c.APIListen)
		if !ok || ui == api {
			return errors.New("api_listen requires a separate private literal IP and port")
		}
	}
	if c.UserHeader == "" {
		c.UserHeader = "Remote-User"
	}
	switch strings.ToLower(c.UserHeader) {
	case "remote-user", "x-auth-user", "x-forwarded-user":
		c.UserHeader = http.CanonicalHeaderKey(c.UserHeader)
	default:
		return errors.New("unsupported user_header")
	}
	if c.UIListen != "" && len(c.AllowedUsers) == 0 {
		return errors.New("allowed_users must not be empty")
	}
	users := make(map[string]bool, len(c.AllowedUsers))
	for _, user := range c.AllowedUsers {
		if !validIdentity(user) || users[user] {
			return errors.New("invalid or duplicate allowed_users entry")
		}
		users[user] = true
	}
	if ((c.APIListen != "" || c.TokenFile != "") && !privateFilePath(c.TokenFile)) || (c.AuditLog != "" && !privateFilePath(c.AuditLog)) {
		return errors.New("token_file and configured audit_log must be absolute paths")
	}
	if c.SnapshotPublisher != nil && !validPublisher(*c.SnapshotPublisher) {
		return errors.New("snapshot_publisher requires an absolute socket and valid scope")
	}
	if len(c.Nodes) == 0 {
		return errors.New("at least one node is required")
	}
	nodes := make(map[string]bool, len(c.Nodes))
	for i := range c.Nodes {
		node := &c.Nodes[i]
		node.DomainSuffix = strings.ToLower(node.DomainSuffix)
		suffix, dotted := strings.CutPrefix(node.DomainSuffix, ".")
		if !config.ValidRef(node.ID) || nodes[node.ID] || !dotted || !domainOK(suffix) || net.ParseIP(suffix) != nil {
			return fmt.Errorf("node %d has an invalid or duplicate ID or invalid domain suffix", i+1)
		}
		nodes[node.ID] = true
		if node.DisplayName == "" {
			node.DisplayName = node.ID
		}
		if len(node.DisplayName) > 256 || !utf8.ValidString(node.DisplayName) || strings.TrimSpace(node.DisplayName) == "" || strings.ContainsFunc(node.DisplayName, unicode.IsControl) {
			return fmt.Errorf("node %d has an invalid display name", i+1)
		}
		if _, ok := privateOrigin(node.URL); !ok || !privateFilePath(node.TokenFile) {
			return fmt.Errorf("node %d requires a private literal URL and an absolute token_file", i+1)
		}
		if node.DefaultRouteMode != "sso" && node.DefaultRouteMode != "oidc_sso" {
			return fmt.Errorf("node %d requires a protected default_route_mode", i+1)
		}
		if node.RelayUpstream != "" {
			if _, ok := privateOrigin(node.RelayUpstream); !ok {
				return fmt.Errorf("node %d requires a private literal relay_upstream", i+1)
			}
		}
	}
	var apiToken []byte
	var err error
	if c.TokenFile != "" {
		apiToken, err = readToken(c.TokenFile)
		if err != nil {
			return errors.New("invalid control plane API token file")
		}
	}
	nodeTokens := make([][]byte, len(c.Nodes))
	for i := range c.Nodes {
		nodeTokens[i], err = readToken(c.Nodes[i].TokenFile)
		if err != nil {
			clear(apiToken)
			for _, token := range nodeTokens {
				clear(token)
			}
			return fmt.Errorf("node %d has an invalid token file", i+1)
		}
	}
	c.apiToken = apiToken
	for i := range c.Nodes {
		c.Nodes[i].token = nodeTokens[i]
	}
	return nil
}

func validIdentity(user string) bool {
	return user != "" && len(user) <= 256 && utf8.ValidString(user) && !strings.ContainsRune(user, ',') &&
		!strings.ContainsFunc(user, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

func privateFilePath(path string) bool {
	return filepath.IsAbs(path) && !strings.ContainsRune(path, 0)
}

func validPublisher(cfg PublisherConfig) bool {
	return privateFilePath(cfg.Socket) && config.ValidRef(cfg.Scope)
}

var carrierPrivate = netip.MustParsePrefix("100.64.0.0/10")

func privateEndpoint(endpoint string) (netip.AddrPort, bool) {
	host, portText, err := net.SplitHostPort(endpoint)
	if err != nil || portText == "" || strings.ContainsFunc(portText, func(r rune) bool { return r < '0' || r > '9' }) {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return netip.AddrPort{}, false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" {
		return netip.AddrPort{}, false
	}
	ip = ip.Unmap()
	if !ip.IsLoopback() && !ip.IsPrivate() && !carrierPrivate.Contains(ip) {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip, uint16(port)), true
}

func privateOrigin(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawPath != "" || u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") {
		return nil, false
	}
	// Require the actual URL to contain a literal IP with an explicit port.
	if _, ok := privateEndpoint(u.Host); !ok {
		return nil, false
	}
	return u, true
}

func readToken(path string) ([]byte, error) {
	raw, err := statefile.ReadPrivate(path, 4096)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	token := bytes.TrimSpace(raw)
	if len(token) < 32 || bytes.IndexFunc(token, func(r rune) bool { return r < 0x21 || r > 0x7e }) >= 0 {
		return nil, errors.New("invalid bearer token")
	}
	return bytes.Clone(token), nil
}
