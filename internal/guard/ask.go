package guard

import (
	"cmp"
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
)

// Ask answers a web server that wants to know whether a request may pass: nginx
// with auth_request, Traefik with forwardAuth, Caddy with forward_auth, Envoy with
// ext_authz. It sees the address, the headers and the cookies, and the body if the
// web server hands it over, but not the answer of the application. 200 means yes,
// 403 means no.
func (g *Guard) Ask() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header
		var uri, method string
		var others, methods []string
		// Envoy repeats the request itself, below a path that its operator has set.
		// Whatever the visitor writes into the headers of the others is only a header.
		envoy := strings.HasPrefix(r.URL.Path, envoyPath)
		if envoy {
			uri, method = strings.TrimPrefix(r.RequestURI, strings.TrimSuffix(envoyPath, "/")), r.Method
		} else {
			uri, others = asked(h, "X-Forwarded-Uri", "X-Original-Uri", "X-Original-Url")
			method, methods = asked(h, "X-Forwarded-Method", "X-Original-Method")
		}
		if uri == "" {
			http.Error(w, "The web server must send the address of the request in X-Original-URI or X-Forwarded-Uri. See docs/integration.md.", http.StatusBadRequest)
			return
		}
		target, err := url.ParseRequestURI(uri)
		if err != nil {
			// What Go cannot read is still a path to somebody.
			path, query, _ := strings.Cut(uri, "?")
			target = &url.URL{Path: path, RawQuery: query}
		}
		host := cmp.Or(h.Get("X-Forwarded-Host"), r.Host)
		if envoy {
			host = r.Host
		}
		s := g.set.Load()
		st := &state{ref: core.NewRef(), set: s, peerTrusted: true}
		// nginx hands on the X-Forwarded-Host of the visitor; its own Host header is
		// the one to believe. An address that is disputed is never left out.
		named := host
		if h.Get("X-Forwarded-Uri") == "" {
			named = r.Host
		}
		if len(others)+len(methods) == 0 && s.unprotected(named, target) {
			g.tally(&g.Count.Requests, All)
			w.WriteHeader(http.StatusOK)
			return
		}
		in := &http.Request{Method: strings.ToUpper(cmp.Or(method, http.MethodGet)),
			URL: target, RequestURI: uri, Host: host, Header: h.Clone(), Body: http.NoBody, RemoteAddr: r.RemoteAddr, Proto: r.Proto}
		ip := visitorOf(r, s.trusted)
		st.exempt = inAny(ip, s.allow)
		// Without a body there is nothing to wait for. One that the web server has cut
		// off is inspected as far as it goes.
		body, truncated, err := peek(r, s.inspectN)
		if err != nil {
			http.Error(w, "The body could not be read.", http.StatusBadRequest)
			return
		}
		truncated = truncated || h.Get("X-Envoy-Auth-Partial-Body") == "true"
		in.Header.Del("X-Envoy-Auth-Partial-Body")
		for _, name := range []string{"X-Forwarded-Uri", "X-Original-Uri", "X-Original-Url", "X-Forwarded-Method", "X-Original-Method", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Forwarded-Server", "X-Real-Ip", "Content-Length"} {
			if !envoy || strings.HasPrefix(name, "X-Forwarded-P") || name == "X-Real-Ip" || name == "Content-Length" {
				in.Header.Del(name)
			}
		}
		// A web server sets one of these headers and passes on the others as the
		// visitor sent them. Nobody can say which is which, so whoever sends another
		// address than the real one is not believed at all.
		if others = append(others, methods...); len(others) > 0 {
			st.disputed = others[0]
			in.Header["X-Original-Url"] = others // inspected like every other header
		}
		g.tally(&g.Count.Requests, All)
		g.identify(in, st, ip)
		in = in.WithContext(context.WithValue(r.Context(), ctxKey{}, st))
		if g.stopped(w, in, st) {
			return
		}
		j := g.judge(in, st, body, truncated, st.exempt)
		refuse := false
		// nginx throws the page away that comes with a refusal, so nobody could
		// solve a puzzle there. Traefik and Caddy pass it on.
		if (envoy || h.Get("X-Forwarded-Uri") != "") && g.challenge(w, in, st, j) {
			g.finish(st, j, false)
			return
		}
		g.outcome(j.decision.Action)
		switch j.decision.Action {
		case decide.Slow:
			if s.enforce {
				g.delay(r.Context(), j.decision.Score)
			}
		case decide.Deny, decide.Block:
			refuse = s.enforce
		}
		w.Header().Set("X-Tameng-Ref", st.ref)
		if refuse {
			st.status = refusalCode(w.Header(), j.signals)
			g.page(w, in, st.status, st.ref)
		} else {
			w.WriteHeader(http.StatusOK)
		}
		g.finish(st, j, refuse)
	})
}

// envoyPath is the path_prefix in the configuration of Envoy.
const envoyPath = "/envoy/"

// asked returns what the web server says about the request, and every other value
// that contradicts it.
func asked(h http.Header, names ...string) (value string, others []string) {
	for _, name := range names {
		for _, v := range h.Values(name) {
			if u, err := url.Parse(v); err == nil && u.IsAbs() {
				v = u.RequestURI()
			}
			switch {
			case v == "" || v == value:
			case value == "":
				value = v
			default:
				others = append(others, v)
			}
		}
	}
	return value, others
}

// visitorOf believes the machine that asks: only our own web server can reach
// this port.
func visitorOf(r *http.Request, trusted []netip.Prefix) netip.Addr {
	if r.Header.Get("X-Forwarded-For") != "" {
		peer, _ := clientIP(r, nil, "")
		ip, _ := clientIP(r, append([]netip.Prefix{netip.PrefixFrom(peer, peer.BitLen())}, trusted...), "")
		return ip
	}
	if a, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-Ip"))); err == nil {
		return a.Unmap()
	}
	ip, _ := clientIP(r, nil, "")
	return ip
}
