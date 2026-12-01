package oidc

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	jwt.RegisteredClaims
	Username        string `json:"preferred_username"`
	Nonce           string `json:"nonce"`
	AuthorizedParty string `json:"azp"`
	Kid             string `json:"-"`
}

func (j *JWKS) Verify(ctx context.Context, raw, nonce string, banned func(string) bool) (*Claims, error) {
	if len(raw) > 32768 {
		return nil, errors.New("OIDC token exceeds size limit")
	}
	c := new(Claims)
	t, err := jwt.ParseWithClaims(raw, c, func(t *jwt.Token) (any, error) {
		kid, ok := t.Header["kid"].(string)
		if !ok || kid == "" || len(kid) > 256 || banned(kid) {
			return nil, errors.New("signing key unavailable")
		}
		c.Kid = kid
		return j.Key(ctx, kid, t.Method.Alg())
	}, jwt.WithValidMethods([]string{"RS256", "ES256"}), jwt.WithIssuer(j.cfg.Issuer), jwt.WithAudience(j.cfg.ClientID), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithStrictDecoding(), jwt.WithLeeway(30*time.Second))
	if err != nil || !t.Valid || c.IssuedAt == nil || c.Subject == "" || len(c.Subject) > 256 || len(c.Username) > 256 ||
		(nonce != "" && subtle.ConstantTimeCompare([]byte(nonce), []byte(c.Nonce)) != 1) ||
		((len(c.Audience) > 1 || c.AuthorizedParty != "") && c.AuthorizedParty != j.cfg.ClientID) {
		return nil, errors.New("invalid OIDC identity token")
	}
	return c, nil
}
