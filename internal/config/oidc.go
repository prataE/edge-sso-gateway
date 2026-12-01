package config

import (
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"time"
)

type OIDCConfig struct {
	Issuer             string                   `yaml:"issuer"`
	ClientID           string                   `yaml:"client_id"`
	ClientSecretFile   string                   `yaml:"client_secret_file"`
	RedirectURI        string                   `yaml:"redirect_uri"`
	JWKSURL            string                   `yaml:"jwks_url"`
	JWKSCache          JWKSCacheConfig          `yaml:"jwks_cache"`
	Session            OIDCSessionConfig        `yaml:"session"`
	RevocationSnapshot RevocationSnapshotConfig `yaml:"revocation_snapshot"`
	RedirectURL        *url.URL                 `yaml:"-"`
	CallbackHost       string                   `yaml:"-"`
	CallbackPath       string                   `yaml:"-"`
	SharedCallback     bool                     `yaml:"-"`
}

type JWKSCacheConfig struct {
	File               string        `yaml:"file"`
	StartupTimeout     time.Duration `yaml:"startup_timeout"`
	RefreshInterval    time.Duration `yaml:"refresh_interval"`
	TTL                time.Duration `yaml:"ttl"`
	UnknownKidCooldown time.Duration `yaml:"unknown_kid_cooldown"`
}

type OIDCSessionConfig struct {
	File                string        `yaml:"file"`
	CookieName          string        `yaml:"cookie_name"`
	AbsoluteTTL         time.Duration `yaml:"absolute_ttl"`
	IdleTTL             time.Duration `yaml:"idle_ttl"`
	RefreshBeforeExpiry time.Duration `yaml:"refresh_before_expiry"`
}

type RevocationSnapshotConfig struct {
	URL          string `yaml:"url"`
	KeyFile      string `yaml:"key_file"`
	File         string `yaml:"file"`
	Scope        string `yaml:"scope"`
	DomainSuffix string `yaml:"domain_suffix"`
}

func httpsEndpoint(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	return u, err == nil && u.Scheme == "https" && u.User == nil && validHost(u.Hostname()) && u.Host == u.Hostname() && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.RawPath == ""
}

func (a *App) UsesOIDC() bool {
	for _, r := range a.Routes {
		if r.Mode == "oidc_sso" {
			return true
		}
	}
	return false
}

func (a *App) UpstreamOrigin() string {
	host := a.UpstreamHost
	if host == "" {
		host = a.Origin.Host
	}
	return a.Origin.Scheme + "://" + host
}

func (c *Config) compileOIDC() error {
	o := c.Identity.OIDC
	var apps []*App
	for i := range c.Applications {
		a := &c.Applications[i]
		if a.UsesOIDC() {
			apps = append(apps, a)
		}
		if a.OIDCDeviceTokenCompat {
			if _, ok := httpsEndpoint(a.LoginURL); !ok || !a.UsesOIDC() || a.Auth.Type != "bearer" {
				return errors.New("invalid OIDC device token compatibility")
			}
		}
	}
	if o == nil {
		if len(apps) != 0 {
			return errors.New("OIDC routes require identity.oidc")
		}
		return nil
	}
	if len(apps) == 0 {
		return errors.New("OIDC configuration requires an OIDC application")
	}
	issuer, ok := httpsEndpoint(o.Issuer)
	if !ok || issuer.Path != "" || !ValidRef(o.ClientID) {
		return errors.New("invalid OIDC issuer or client")
	}
	for _, endpoint := range []string{o.JWKSURL, o.RevocationSnapshot.URL} {
		u, valid := httpsEndpoint(endpoint)
		if !valid || u.Host != issuer.Host || !validPath(u.Path) {
			return errors.New("OIDC metadata endpoints must use the configured issuer host")
		}
	}
	redirect, ok := httpsEndpoint(o.RedirectURI)
	if !ok || redirect.Path != "/_sso/callback" {
		return errors.New("invalid OIDC redirect_uri")
	}
	o.RedirectURL, o.CallbackHost, o.CallbackPath, o.SharedCallback = redirect, redirect.Host, redirect.Path, true
	suffix := o.RevocationSnapshot.DomainSuffix
	if !strings.HasPrefix(suffix, ".") || !validHost(suffix[1:]) || !ValidRef(o.RevocationSnapshot.Scope) {
		return errors.New("invalid deployment snapshot scope")
	}
	withinScope := func(host string) bool {
		return strings.HasSuffix(host, suffix) && validHost(strings.TrimSuffix(host, suffix))
	}
	if !withinScope(o.CallbackHost) {
		return errors.New("OIDC callback outside the deployment scope")
	}
	for _, a := range c.Applications {
		if a.Domain == o.CallbackHost {
			if len(apps) != 1 || !a.UsesOIDC() {
				return errors.New("shared callback must not match a registered application")
			}
			o.SharedCallback = false
		}
	}
	for _, a := range apps {
		if !withinScope(a.Domain) {
			return errors.New("OIDC application outside the deployment scope")
		}
		for _, v := range append(append([]string(nil), a.AllowedUsers...), a.AllowedGroups...) {
			if v == "" || strings.ContainsAny(v, "\x00\r\n") {
				return errors.New("invalid application authorization policy")
			}
		}
	}
	for _, f := range []string{o.ClientSecretFile, o.JWKSCache.File, o.Session.File, o.RevocationSnapshot.KeyFile, o.RevocationSnapshot.File} {
		if !filepath.IsAbs(f) {
			return errors.New("OIDC secret and state files must be absolute")
		}
	}
	if !tokenPattern.MatchString(o.Session.CookieName) || !strings.HasPrefix(o.Session.CookieName, "__Host-") ||
		o.Session.CookieName == "__Host-gz_oidc_flow" || o.Session.CookieName == "__Host-gz_login_nonce" || o.Session.CookieName == "__Host-codexhost_token" || o.Session.CookieName == "__Host-gz_renew" ||
		o.Session.AbsoluteTTL <= 0 || o.Session.IdleTTL <= 0 || o.Session.IdleTTL > o.Session.AbsoluteTTL || o.Session.RefreshBeforeExpiry <= 0 ||
		o.JWKSCache.StartupTimeout <= 0 || o.JWKSCache.RefreshInterval <= 0 || o.JWKSCache.TTL < o.JWKSCache.RefreshInterval || o.JWKSCache.UnknownKidCooldown <= 0 {
		return errors.New("invalid OIDC cookie or timing policy")
	}
	return nil
}
