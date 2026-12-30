package guard

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

// A header that the proxy in front names is believed from that proxy only.
func TestClientIPFromANamedHeader(t *testing.T) {
	proxy := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	ask := func(peer, header, value, xff string) netip.Addr {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = peer + ":443"
		if value != "" {
			r.Header.Set("CF-Connecting-IP", value)
		}
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		ip, _ := clientIP(r, proxy, header)
		return ip
	}
	for name, c := range map[string]struct {
		peer, header, value, xff, want string
	}{
		"the header of the proxy":       {"192.0.2.7", "CF-Connecting-IP", "198.51.100.9", "203.0.113.5, 192.0.2.7", "198.51.100.9"},
		"not named, so X-Forwarded-For": {"192.0.2.7", "", "198.51.100.9", "203.0.113.5", "203.0.113.5"},
		"a visitor that sets it itself": {"203.0.113.77", "CF-Connecting-IP", "198.51.100.9", "", "203.0.113.77"},
		"an address with a port":        {"192.0.2.7", "CF-Connecting-IP", "198.51.100.9:5555", "", "198.51.100.9"},
		"a list is not believed":        {"192.0.2.7", "CF-Connecting-IP", "198.51.100.9, 198.51.100.10", "203.0.113.5", "203.0.113.5"},
		"nonsense falls back":           {"192.0.2.7", "CF-Connecting-IP", "not an address", "203.0.113.5", "203.0.113.5"},
		"the header is missing":         {"192.0.2.7", "CF-Connecting-IP", "", "203.0.113.5", "203.0.113.5"},
	} {
		if got := ask(c.peer, c.header, c.value, c.xff); got != netip.MustParseAddr(c.want) {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}
