package guard

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// weakAnswer looks at what the application says about itself in the headers of an
// answer. Nothing is wrong with the visitor, so nothing is refused: the operator
// is told, once for each kind.
func (g *Guard) weakAnswer(resp *http.Response, st *state) {
	h := resp.Header
	if allowed := h.Get("Access-Control-Allow-Origin"); allowed != "" && strings.EqualFold(h.Get("Access-Control-Allow-Credentials"), "true") {
		if origin := resp.Request.Header.Get("Origin"); origin != "" && allowed == origin && g.foreign(origin, st) {
			g.Expose("cors with credentials", st.path, "The application lets a page of another site read its answers with the login of the visitor: it repeats the Origin that it is sent and allows credentials. Unless that site is a partner of yours, compare the Origin with a fixed list.")
		}
	}
	for _, c := range resp.Cookies() {
		if c.Value == "" || c.MaxAge < 0 || !slices.Contains(st.set.sessions, c.Name) {
			continue
		}
		if !c.HttpOnly {
			g.Expose("cookie "+c.Name+" httponly", "cookie "+c.Name, "The session cookie can be read by scripts, so one injected script steals every login. Set HttpOnly.")
		}
		if !c.Secure && scheme(resp.Request, st.peerTrusted) == "https" {
			g.Expose("cookie "+c.Name+" secure", "cookie "+c.Name, "The session cookie is also sent without encryption. Set Secure.")
		}
	}
}

// foreign tells whether an Origin belongs to somebody else. "null" is what a page
// in a sandbox sends, and anybody can make one.
func (g *Guard) foreign(origin string, st *state) bool {
	if origin == "null" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	own := func(name string) bool {
		name = strings.ToLower(strings.TrimPrefix(name, "*."))
		return host == name || site(host) == site(name)
	}
	name, _, _ := strings.Cut(st.host, ":")
	return host != "localhost" && !own(name) && !slices.ContainsFunc(st.set.app.OwnHosts, own)
}

// site is the part of a name that one owner has: example.com, example.co.id.
func site(host string) string {
	p := strings.Split(host, ".")
	n := 2
	if len(p) >= 3 && len(p[len(p)-1]) == 2 && len(p[len(p)-2]) <= 3 {
		n = 3
	}
	return strings.Join(p[max(0, len(p)-n):], ".")
}
