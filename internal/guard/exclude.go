package guard

import (
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/inspect"
)

// unprotected tells whether the operator has left this host or path out of the
// protection. The visitor writes both, so in case of doubt the answer is no.
func (s *settings) unprotected(host string, u *url.URL) bool {
	if len(s.skipHosts) > 0 && host != "" {
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.TrimSuffix(strings.ToLower(host), ".")
		if slices.ContainsFunc(s.skipHosts, func(x string) bool {
			if suffix, wild := strings.CutPrefix(x, "*"); wild {
				return len(host) > len(suffix) && strings.HasSuffix(host, suffix)
			}
			return host == x
		}) {
			return true
		}
	}
	if len(s.skipPaths) == 0 {
		return false
	}
	// Only a path that every application reads the same way: /public/../admin,
	// /public/%2e%2e/admin and /public;x/../admin stay protected.
	p := strings.ToLower(u.EscapedPath())
	if strings.ContainsAny(p, `%\;`) || inspect.CanonicalPath(p) != trimSlash(p) {
		return false
	}
	return slices.ContainsFunc(s.skipPaths, func(x string) bool { return p == x || strings.HasPrefix(p, x+"/") })
}

func trimSlash(p string) string {
	if len(p) > 1 {
		return strings.TrimSuffix(p, "/")
	}
	return p
}
