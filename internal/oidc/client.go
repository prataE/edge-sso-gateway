package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/prataE/edge-sso-gateway/internal/config"
	"github.com/prataE/edge-sso-gateway/internal/statefile"
)

var ErrInvalidGrant = errors.New("OIDC grant rejected")

type endpoints struct {
	Issuer   string `json:"issuer"`
	Auth     string `json:"authorization_endpoint"`
	Token    string `json:"token_endpoint"`
	UserInfo string `json:"userinfo_endpoint"`
}

type Client struct {
	cfg       config.OIDCConfig
	secret    string
	http      *http.Client
	endpoints atomic.Pointer[endpoints]
}

type Tokens struct {
	ID      string `json:"id_token"`
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	Error   string `json:"error"`
}

func NewClient(cfg config.OIDCConfig) (*Client, error) {
	b, err := statefile.ReadPrivate(cfg.ClientSecretFile, 4096)
	if err != nil {
		return nil, errors.New("cannot read OIDC client secret")
	}
	defer clear(b)
	secret := strings.TrimSpace(string(b))
	if secret == "" {
		return nil, errors.New("empty OIDC client secret")
	}
	c := &Client{cfg: cfg, secret: secret, http: newHTTP()}
	c.endpoints.Store(&endpoints{cfg.Issuer, cfg.Issuer + "/api/oidc/authorization", cfg.Issuer + "/api/oidc/token", cfg.Issuer + "/api/oidc/userinfo"})
	return c, nil
}

func newHTTP() *http.Client {
	return &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func readJSON(res *http.Response, out any) error {
	b, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if err != nil || len(b) > 1<<20 {
		return errors.New("invalid OIDC response")
	}
	defer clear(b)
	if json.Unmarshal(b, out) != nil {
		return errors.New("invalid OIDC response")
	}
	return nil
}

func (c *Client) Discover(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.Issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return err
	}
	res, err := c.http.Do(req)
	if err != nil {
		return errors.New("OIDC discovery unavailable")
	}
	defer res.Body.Close()
	var e endpoints
	if res.StatusCode != 200 || readJSON(res, &e) != nil || e.Issuer != c.cfg.Issuer {
		return errors.New("invalid discovery metadata")
	}
	for _, raw := range []string{e.Auth, e.Token, e.UserInfo} {
		u, err := url.Parse(raw)
		if err != nil || "https://"+u.Host != c.cfg.Issuer || u.Scheme != "https" || u.User != nil || u.Path == "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return errors.New("unexpected discovery endpoint")
		}
	}
	c.endpoints.Store(&e)
	return nil
}

func (c *Client) Run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		next := 10 * time.Minute
		if c.Discover(ctx) != nil {
			next = 15 * time.Second
		}
		timer.Reset(next)
	}
}

func (c *Client) AuthURL(state, nonce, verifier string) string {
	digest := sha256.Sum256([]byte(verifier))
	return c.endpoints.Load().Auth + "?" + url.Values{"client_id": {c.cfg.ClientID}, "redirect_uri": {c.cfg.RedirectURI}, "response_type": {"code"}, "scope": {"openid profile groups offline_access"}, "state": {state}, "nonce": {nonce}, "code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])}, "code_challenge_method": {"S256"}}.Encode()
}

func (c *Client) Exchange(ctx context.Context, code, verifier string) (Tokens, error) {
	return c.redeem(ctx, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {c.cfg.RedirectURI}})
}

func (c *Client) Refresh(ctx context.Context, token string) (Tokens, error) {
	return c.redeem(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}})
}

func (c *Client) redeem(ctx context.Context, v url.Values) (Tokens, error) {
	v.Set("client_id", c.cfg.ClientID)
	v.Set("client_secret", c.secret)
	// Do not replay a one-time grant after an ambiguous network failure.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoints.Load().Token, strings.NewReader(v.Encode()))
	if err != nil {
		return Tokens{}, errors.New("invalid token request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := c.http.Do(req)
	if err != nil {
		return Tokens{}, errors.New("token service unavailable")
	}
	defer res.Body.Close()
	var t Tokens
	err = readJSON(res, &t)
	if res.StatusCode == 400 && err == nil && t.Error == "invalid_grant" {
		return Tokens{}, ErrInvalidGrant
	}
	if res.StatusCode != 200 || err != nil || t.ID == "" || len(t.Refresh) > 4096 {
		return Tokens{}, errors.New("token exchange failed")
	}
	return t, nil
}

func (c *Client) Username(ctx context.Context, access, subject string) (string, error) {
	if access == "" || subject == "" {
		return "", errors.New("missing userinfo credential")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoints.Load().UserInfo, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+access)
	res, err := c.http.Do(req)
	if err != nil {
		return "", errors.New("userinfo unavailable")
	}
	defer res.Body.Close()
	var user struct {
		Subject string `json:"sub"`
		Name    string `json:"preferred_username"`
	}
	if res.StatusCode != 200 || readJSON(res, &user) != nil || user.Subject != subject || user.Name == "" {
		return "", errors.New("invalid userinfo response")
	}
	return user.Name, nil
}
