package auth

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestSecureCookieJarScope(t *testing.T) {
	const name = "session"
	for _, host := range []string{"127.0.0.1", "[::1]", "example.test"} {
		t.Run(host, func(t *testing.T) {
			state := NewState()
			login, _ := url.Parse("http://" + host + "/api/auth/login")
			res := &http.Response{Header: make(http.Header)}
			res.Header.Add("Set-Cookie", (&http.Cookie{Name: name, Value: "test", Path: "/api/auth", Secure: true}).String())
			res.Header.Add("Set-Cookie", (&http.Cookie{Name: "expired", Value: "test", Path: "/", Expires: time.Now().Add(-time.Hour)}).String())
			state.Capture(res, login, []string{name, "expired"})
			refresh, _ := login.Parse("/api/auth/refresh")
			root, _ := login.Parse("/api/admin")
			if state.HasCookie(refresh, name) != (host != "example.test") || state.HasCookie(root, name) || state.HasCookie(refresh, "expired") {
				t.Fatal("incorrect Secure, path or expiration handling")
			}
			req, _ := http.NewRequest(http.MethodGet, refresh.String(), nil)
			state.AddCookies(req)
			_, err := req.Cookie(name)
			if (err == nil) != (host != "example.test") {
				t.Fatal("unexpected outbound cookie")
			}
			res.Header.Set("Set-Cookie", (&http.Cookie{Name: name, Path: "/api/auth", Secure: true, MaxAge: -1}).String())
			state.Capture(res, refresh, []string{name})
			if state.HasCookie(refresh, name) {
				t.Fatal("expired cookie remained")
			}
		})
	}
}
