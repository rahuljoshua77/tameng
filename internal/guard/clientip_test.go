package guard

import (
	"net/http/httptest"
	"net/netip"
	"strings"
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

// The table in step 2 of docs/integration.md says what to list in trusted_proxies
// for each proxy or cloud in front of Tameng, and what goes wrong without it.
func TestClientIPBehindCloudProxies(t *testing.T) {
	const google = "130.211.0.0/22 35.191.0.0/16"
	for _, c := range []struct{ name, trusted, peer, xff, want string }{
		{"Kong, listed", "172.18.0.5/32", "172.18.0.5", "203.0.113.9", "203.0.113.9"},
		{"Kong, not listed: all visitors look like Kong", "", "172.18.0.5", "203.0.113.9", "172.18.0.5"},
		{"AWS load balancer, its subnet listed", "10.0.1.0/24", "10.0.1.25", "203.0.113.9", "203.0.113.9"},
		{"AWS load balancer, a forged address first", "10.0.1.0/24", "10.0.1.25", "198.51.100.1, 203.0.113.9", "203.0.113.9"},
		{"CloudFront and a load balancer, both listed", "10.0.1.0/24 192.0.2.0/24", "10.0.1.25", "203.0.113.9, 192.0.2.200", "203.0.113.9"},
		{"CloudFront not listed: its edge is taken for the visitor", "10.0.1.0/24", "10.0.1.25", "203.0.113.9, 192.0.2.200", "192.0.2.200"},
		{"Google, ranges and own address listed", google + " 192.0.2.80/32", "130.211.1.5", "203.0.113.9, 192.0.2.80", "203.0.113.9"},
		{"Google, own address not listed: it is taken for the visitor", google, "130.211.1.5", "203.0.113.9, 192.0.2.80", "192.0.2.80"},
		{"Azure Application Gateway writes a port", "10.1.0.0/24", "10.1.0.4", "203.0.113.9:51234", "203.0.113.9"},
	} {
		var trusted []netip.Prefix
		for _, p := range strings.Fields(c.trusted) {
			trusted = append(trusted, netip.MustParsePrefix(p))
		}
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.peer + ":443"
		r.Header.Set("X-Forwarded-For", c.xff)
		if got, _ := clientIP(r, trusted, ""); got != netip.MustParseAddr(c.want) {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}
