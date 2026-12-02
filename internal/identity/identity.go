package identity

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/prataE/edge-sso-gateway/internal/config"
)

func Trusted(r *http.Request, settings config.Identity) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() {
		return true
	}
	for _, prefix := range settings.Networks {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// Consume accepts one assertion from the direct peer and removes identity fields
// before the request can reach any application.
func Consume(r *http.Request, settings config.Identity, trusted bool) string {
	values := r.Header.Values(settings.Header)
	strip := append(slices.Clone(settings.StripHeaders), settings.Header, "Remote-User",
		"X-Auth-User", "Remote-Groups", "Remote-Name", "Remote-Email", "X-Test-User", "X-Original-URL",
		"X-Original-Method", "X-Rewrite-URL", "X-Forwarded-User", "X-Real-IP")
	for name := range r.Header {
		normalized := strings.ReplaceAll(name, "_", "-")
		if strings.EqualFold(normalized, "Forwarded") || strings.HasPrefix(strings.ToLower(normalized), "x-forwarded-") {
			delete(r.Header, name)
			continue
		}
		for _, private := range strip {
			if strings.EqualFold(normalized, private) {
				delete(r.Header, name)
				break
			}
		}
	}
	if trusted && len(values) == 1 && slices.Contains(settings.AllowedUsers, values[0]) {
		return values[0]
	}
	return ""
}
