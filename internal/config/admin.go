package config

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

type UpstreamRule struct {
	Scheme                 string       `yaml:"scheme"`
	CIDR                   string       `yaml:"cidr"`
	Ports                  []int        `yaml:"ports"`
	RequireMatchingSNIHost bool         `yaml:"require_matching_sni_host"`
	Prefix                 netip.Prefix `yaml:"-"`
}

type AdminConfig struct {
	Listen              string         `yaml:"listen"`
	TokenFile           string         `yaml:"token_file"`
	NodeID              string         `yaml:"node_id"`
	AllowedDomainSuffix string         `yaml:"allowed_domain_suffix"`
	ReservedDomains     []string       `yaml:"reserved_domains"`
	AllowedUpstreams    []UpstreamRule `yaml:"allowed_upstreams"`
	AllowPublicRoutes   bool           `yaml:"allow_public_routes"`
	AuditLog            string         `yaml:"audit_log"`
}

var carrierPrivate = netip.MustParsePrefix("100.64.0.0/10")
var linkLocal4 = netip.MustParsePrefix("169.254.0.0/16")
var linkLocal6 = netip.MustParsePrefix("fe80::/10")

func endpoint(s string) (netip.Addr, int) {
	host, p, e := net.SplitHostPort(s)
	if e != nil {
		return netip.Addr{}, 0
	}
	ip, _ := netip.ParseAddr(host)
	port, _ := strconv.Atoi(p)
	return ip.Unmap(), port
}

func usableIP(ip netip.Addr) bool {
	return ip.IsValid() && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsLinkLocalUnicast() && !ip.IsMulticast()
}

func (a *AdminConfig) compile(appsFile, gatewayListen string, oidc *OIDCConfig) error {
	if a.NodeID == "" {
		a.NodeID = "default"
	}
	if appsFile == "" || !ValidRef(a.NodeID) || !filepath.IsAbs(a.TokenFile) || (a.AuditLog != "" && !filepath.IsAbs(a.AuditLog)) {
		return errors.New("invalid admin storage or node ID")
	}
	ip, port := endpoint(a.Listen)
	if !usableIP(ip) || !(ip.IsLoopback() || ip.IsPrivate() || carrierPrivate.Contains(ip)) || port < 1 || port > 65535 {
		return errors.New("admin listener requires a private literal IP and port")
	}
	gwIP, gwPort := endpoint(gatewayListen)
	if port == gwPort && (ip == gwIP || (ip.IsLoopback() && gwIP.IsLoopback())) {
		return errors.New("admin listener conflicts with gateway")
	}
	if oidc != nil && a.AllowedDomainSuffix == "" {
		a.AllowedDomainSuffix = oidc.RevocationSnapshot.DomainSuffix
	}
	a.AllowedDomainSuffix = strings.ToLower(a.AllowedDomainSuffix)
	if !strings.HasPrefix(a.AllowedDomainSuffix, ".") || !validHost(a.AllowedDomainSuffix[1:]) {
		return errors.New("invalid admin domain suffix")
	}
	if oidc != nil {
		scope := oidc.RevocationSnapshot.DomainSuffix
		if scope == "" || !strings.HasSuffix(a.AllowedDomainSuffix, scope) {
			return errors.New("admin suffix outside identity scope")
		}
	}
	for i, d := range a.ReservedDomains {
		d = strings.ToLower(d)
		if !validHost(d) {
			return errors.New("invalid reserved domain")
		}
		a.ReservedDomains[i] = d
	}
	for i := range a.AllowedUpstreams {
		rule := &a.AllowedUpstreams[i]
		prefix, e := netip.ParsePrefix(rule.CIDR)
		if e != nil {
			addr, e := netip.ParseAddr(rule.CIDR)
			if e != nil || !usableIP(addr.Unmap()) {
				return errors.New("invalid upstream rule address")
			}
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		prefix = prefix.Masked()
		if prefix.Bits() < 1 || prefix.Addr().Is4In6() || !usableIP(prefix.Addr()) || prefix.Overlaps(linkLocal4) || prefix.Overlaps(linkLocal6) || len(rule.Ports) == 0 || (rule.Scheme != "http" && rule.Scheme != "https") || (rule.RequireMatchingSNIHost && rule.Scheme != "https") {
			return errors.New("invalid upstream rule")
		}
		for _, port := range rule.Ports {
			if port < 1 || port > 65535 {
				return errors.New("invalid upstream rule port")
			}
		}
		rule.Prefix = prefix
	}
	return nil
}

func (a *AdminConfig) CheckDomain(domain, callbackHost string) error {
	domain = strings.ToLower(domain)
	if !validHost(domain) || a.AllowedDomainSuffix == "" || !strings.HasSuffix(domain, a.AllowedDomainSuffix) || !validHost(strings.TrimSuffix(domain, a.AllowedDomainSuffix)) || strings.EqualFold(domain, callbackHost) || slices.Contains(a.ReservedDomains, domain) {
		return errors.New("domain outside enrollment policy or reserved")
	}
	return nil
}

func (a *AdminConfig) CheckAppPolicy(app App, callbackHost, gatewayListen string, oidcMode bool) error {
	if err := a.CheckDomain(app.Domain, callbackHost); err != nil {
		return err
	}
	u, err := url.Parse(app.Upstream)
	if err != nil {
		return errors.New("upstream not allowed")
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	ip = ip.Unmap()
	if !usableIP(ip) {
		return errors.New("upstream must use an allowed literal IP")
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if u.Port() != "" {
		port, _ = strconv.Atoi(u.Port())
	}
	for _, listen := range []string{gatewayListen, a.Listen} {
		local, localPort := endpoint(listen)
		if port == localPort && (local == ip || (local.IsLoopback() && ip.IsLoopback())) {
			return errors.New("upstream cannot target node listeners")
		}
	}
	matched, bound := false, false
	for _, rule := range a.AllowedUpstreams {
		if rule.Scheme == u.Scheme && rule.Prefix.Contains(ip) && slices.Contains(rule.Ports, port) {
			matched = true
			bound = bound || rule.RequireMatchingSNIHost
		}
	}
	if !matched {
		return errors.New("upstream not allowed")
	}
	if bound && (!strings.EqualFold(app.UpstreamHost, app.Domain) || !strings.EqualFold(app.UpstreamTLSServerName, app.Domain)) {
		return errors.New("upstream host and TLS name must match application domain")
	}
	mode := "sso"
	if oidcMode {
		mode = "oidc_sso"
	}
	hasDefault := false
	for _, r := range app.Routes {
		switch r.Mode {
		case mode:
			hasDefault = hasDefault || (r.Path == "/**" && len(r.Methods) == 0)
		case "deny":
		case "client_token":
			if !app.OIDCDeviceTokenCompat || app.Auth.Type != "bearer" || (r.Path != "/api/auth/login" && r.Path != "/api/auth/logout") || len(r.Methods) != 1 || r.Methods[0] != "POST" {
				return errors.New("invalid managed client token route")
			}
		case "public", "passthrough":
			if !a.AllowPublicRoutes {
				return errors.New("public routes disabled")
			}
		default:
			return errors.New("invalid managed route mode")
		}
	}
	if !hasDefault {
		return errors.New("managed application requires a protected default route")
	}
	return nil
}
