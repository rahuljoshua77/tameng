package guard

import (
	"net/http"
	"regexp"
	"strings"
)

// An address that names itself internal is not meant for the visitors of the
// internet. When it hands out data to somebody who sent no credential at all,
// the application has no check, or a check that a public value passes: a
// constant that identifies the client program is not a credential.
var (
	reInternalPath = regexp.MustCompile(`(?i)(?:^|/)(?:internal|_internal|private|backoffice|back-office|admin|management|console|debug|actuator|ops)(?:/|$)`)
	reOpenByDesign = regexp.MustCompile(`(?i)(?:^|/)(?:login|logout|signin|sign-in|auth|oauth2?|token|callback|webhooks?|health|healthz|livez|readyz?|ping|status|version|metrics|favicon\.ico|robots\.txt)(?:/|\.|$)`)
	reCredential   = regexp.MustCompile(`(?i)token|key|secret|auth|session|signature|credential|jwt|bearer|sign|password|passwd`)
)

// carriesCredential tells whether a request sends anything that could prove who
// the visitor is. Any cookie counts, because most applications keep their
// session in one.
func carriesCredential(h http.Header) bool {
	if h.Get("Authorization") != "" || h.Get("Cookie") != "" {
		return true
	}
	for name := range h {
		if reCredential.MatchString(name) {
			return true
		}
	}
	return false
}

// openInternal reports an address that looks internal and answered a visitor
// without a credential. It speaks once for each route, as advice and never as
// a refusal, because it cannot know what the application means to be public.
func (g *Guard) openInternal(st *state, j judgement, refused bool) {
	q := j.visit.Req
	if q == nil || refused || st.exempt || st.hearsay || st.baited || st.html || st.withheld || st.leaked {
		return
	}
	if st.status < 200 || st.status > 299 || q.Method == http.MethodOptions || q.Method == http.MethodHead {
		return
	}
	if !reInternalPath.MatchString(q.Path) || reOpenByDesign.MatchString(q.Path) || carriesCredential(q.Header) || j.visit.Session != "" || j.visit.User != "" || st.user != "" {
		return
	}
	for _, p := range st.set.app.AnonymousPaths {
		if p != "" && strings.HasPrefix(q.Path, p) {
			return
		}
	}
	g.Expose("anonymous internal "+j.pre.Route, j.pre.Route, "An address that names itself internal answered a visitor from outside your allowed networks who sent no credential at all. If it is not meant for the public, put it behind a login or a network rule, and look at what it returned. If it is, name it in app.anonymous_paths.")
}
