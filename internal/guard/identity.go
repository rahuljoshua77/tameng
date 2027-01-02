package guard

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
)

func inAny(a netip.Addr, list []netip.Prefix) bool {
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// clientIP walks X-Forwarded-For from the right and stops at the first address
// that is not one of our proxies. Anything further left was typed by the client.
// When the proxy in front writes the address of the visitor into a header of its
// own, such as CF-Connecting-IP, and the operator names it, that header is read
// instead, but only from a peer that is one of our proxies.
func clientIP(r *http.Request, trusted []netip.Prefix, header string) (ip netip.Addr, peerTrusted bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, err = netip.ParseAddr(host)
	if err != nil {
		return netip.IPv4Unspecified(), false
	}
	ip = ip.Unmap()
	if !inAny(ip, trusted) {
		return ip, false
	}
	if header != "" {
		// A second line is a list as well: a proxy that appends would leave the
		// visitor's own in front.
		if v := r.Header.Values(header); len(v) == 1 && !strings.Contains(v[0], ",") {
			if a, ok := forwarded(v[0]); ok {
				return a, true
			}
		}
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, ok := forwarded(hops[i])
		if !ok {
			break
		}
		ip = a
		if !inAny(ip, trusted) {
			break
		}
	}
	return ip, true
}

// forwarded reads one entry of X-Forwarded-For. Some proxies add the port, and
// some write IPv6 in brackets.
func forwarded(s string) (ip netip.Addr, ok bool) {
	s = strings.Trim(strings.TrimSpace(s), `"`)
	if a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")); err == nil {
		return a.Unmap().WithZone(""), true
	}
	if a, err := netip.ParseAddrPort(s); err == nil {
		return a.Addr().Unmap().WithZone(""), true
	}
	return ip, false
}

// scheme tells whether the visitor came over HTTPS. A trusted proxy knows, and
// an application that believes in plain HTTP would redirect to HTTPS for ever.
// Read it from the incoming request: ReverseProxy removes it from the outgoing.
func scheme(r *http.Request, peerTrusted bool) string {
	if peerTrusted {
		first, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
		if p := strings.ToLower(strings.TrimSpace(first)); p == "https" || p == "http" {
			return p
		}
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

// fingerprint separates people who share an address. It is not an identity: a
// client that changes it on every request is counted under the address instead.
func fingerprint(h http.Header) string {
	return strings.Join([]string{h.Get("User-Agent"), h.Get("Accept-Language"), h.Get("Sec-Ch-Ua-Platform")}, "|")
}

// session returns the pseudonym of what a visitor is logged in with. token says
// that it stands in a header, where some apps send the same key for everybody.
func (g *Guard) session(r *http.Request, names []string) (id string, token bool) {
	if a := r.Header.Get("Authorization"); a != "" {
		return g.priv.Pseudonym("s", a), true
	}
	for _, n := range names {
		if c, err := r.Cookie(n); err == nil && c.Value != "" {
			return g.priv.Pseudonym("s", c.Value), false
		}
	}
	return "", false
}

// personal reports whether the session of a request belongs to one person, so
// that it can be blocked. The key that an app sends for all its users would lock
// everybody out.
func (g *Guard) personal(st *state, v *behaviour.Visit) bool {
	if st.who.Session == "" || g.brain.Track.SharedSession(st.who.Session) {
		return false
	}
	return !st.token || v.Account != "" || g.brain.Track.AccountOf(st.who.Session) != ""
}

// short is a hash that separates a few values from each other. It is no
// pseudonym and is never stored.
func short(s string) uint32 {
	h := uint32(2166136261)
	for i := 0; i < len(s); i++ {
		h = (h ^ uint32(s[i])) * 16777619
	}
	return h
}

// network is the hash of the network of an address: people who travel change it
// a few times a day, while their address can change with every connection.
func network(ip netip.Addr) uint32 {
	bits := 24
	if ip = ip.Unmap(); ip.Is6() {
		bits = 48
	}
	p, err := ip.Prefix(bits)
	if err != nil {
		return 0
	}
	return short(p.String())
}

// AccountHeader lets the application say whose session it just served. It never
// reaches the visitor.
const AccountHeader = "X-Tameng-Account"

// RefusedHeader lets the application say that its own safeguard has refused what
// was asked, for example an assistant that will not answer. It never reaches the
// visitor.
const RefusedHeader = "X-Tameng-Refused"

// subject reads the "sub" claim of a token. The signature is not checked here:
// the application does that, and a request it refuses teaches us nothing. A
// request with two credentials is ambiguous and gets no subject, or a made-up
// token could claim to be the owner next to a real cookie.
func (g *Guard) subject(r *http.Request, names []string) string {
	var found []string
	if t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		found = append(found, t)
	}
	for _, n := range names {
		if c, err := r.Cookie(n); err == nil && c.Value != "" {
			found = append(found, c.Value)
		}
	}
	if len(found) != 1 {
		return ""
	}
	parts := strings.Split(found[0], ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		Sub any `json:"sub"`
	}
	if err != nil || json.Unmarshal(raw, &claims) != nil || claims.Sub == nil || claims.Sub == "" {
		return ""
	}
	return g.priv.Pseudonym("u", fmt.Sprint(claims.Sub))
}

// subscriber maps an address to what one customer usually holds: a single IPv4
// address or an IPv6 /64.
func subscriber(ip netip.Addr) netip.Addr {
	ip = ip.Unmap()
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.Addr()
	}
	return ip
}

// AddressKey is the pseudonym an address has in logs and on the dashboard.
func AddressKey(p *core.Privacy, ip netip.Addr) string {
	return p.Pseudonym("a", subscriber(ip).String())
}

// AccountKey is the pseudonym of an account id as the application reports it.
func AccountKey(p *core.Privacy, account string) string { return p.Pseudonym("u", account) }

// Keys gives the pseudonyms of an address or account that an operator names.
func (g *Guard) Keys() *core.Privacy { return g.priv }

// identify works out the pseudonyms of a visitor.
func (g *Guard) identify(r *http.Request, st *state, ip netip.Addr) {
	st.host = r.Host
	st.ip, st.listed = ip.String(), g.suspects.Load().has(ip) && st.set.on.On("intel.listed", "scanner-tooling")
	print := fingerprint(r.Header)
	st.print, st.net = short(print), network(ip)
	st.who = decide.Who{Client: g.priv.Pseudonym("c", subscriber(ip).String()+"|"+print), Address: AddressKey(g.priv, ip)}
	st.who.Session, st.token = g.session(r, st.set.sessions)
	st.crawler = g.crawlers.check(r.UserAgent(), ip, g.now())
	g.takePass(r, st)
	if st.passed {
		g.Count.Solved.Add(1)
	}
}
