package guard

import (
	"fmt"
	"net/http"
	"net/textproto"
	"slices"
	"sort"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
)

// capture is the setting of config.Capture in a form that is quick to use.
type capture struct {
	on      bool
	plain   bool     // not encrypted
	devices []string // canonical header names
	bodyN   int
}

func newCapture(c config.Capture) capture {
	out := capture{on: c.Enabled, plain: c.Plaintext, bodyN: min(max(c.BodyBytes, 0), config.MaxCaptureBody)}
	for _, h := range c.DeviceHeaders {
		out.devices = append(out.devices, textproto.CanonicalMIMEHeaderKey(h))
	}
	return out
}

// Headers whose value says who somebody is to the application. Their names stay,
// their values do not.
var secretHeaders = map[string]bool{"Authorization": true, "Proxy-Authorization": true, "Cookie": true, "Set-Cookie": true, "X-Api-Key": true, "X-Auth-Token": true, "X-Csrf-Token": true, "X-Xsrf-Token": true}

func secretHeader(name string) bool {
	if secretHeaders[name] {
		return true
	}
	n := strings.ToLower(name)
	return slices.ContainsFunc(secretWords, func(w string) bool { return strings.Contains(n, w) })
}

var secretWords = []string{"token", "secret", "password", "api-key", "apikey", "api_key", "session", "authorization", "credential", "signature"}

// captured describes a suspicious request for somebody who follows it up: the
// address that Tameng acted on, the one that really connected (a forged
// X-Forwarded-For shows up as a difference), the device, and the request with
// its secrets masked. The text is sealed before it reaches the disk.
func (g *Guard) captured(st *state) string {
	c := st.set.capture
	r := st.req
	if !c.on || r == nil {
		return ""
	}
	var b strings.Builder
	line := func(k, v string) { fmt.Fprintf(&b, "%s: %s\n", k, clean(v)) }
	line("address", st.ip)
	line("connected from", r.RemoteAddr)
	if x := strings.Join(r.Header.Values("X-Forwarded-For"), ", "); x != "" {
		line("x-forwarded-for", x)
	}
	for _, h := range c.devices {
		if v := r.Header.Get(h); v != "" {
			line("device ("+h+")", v)
		}
	}
	line("browser", fingerprint(r.Header))
	line("host", st.host)
	uri := r.RequestURI
	if uri == "" && r.URL != nil {
		uri = r.URL.RequestURI()
	}
	line("request", r.Method+" "+core.Redact(uri)+" "+r.Proto)
	names := make([]string, 0, len(r.Header))
	for n := range r.Header {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		switch v := strings.Join(r.Header[n], ", "); {
		case n == "Cookie":
			line("header Cookie", "names only: "+cookieNames(r))
		case secretHeader(n):
			line("header "+n, "[MASKED]")
		default:
			line("header "+n, core.Redact(v))
		}
	}
	if c.bodyN > 0 && len(st.prefix) > 0 {
		body := st.prefix[:min(len(st.prefix), c.bodyN)]
		more := ""
		if len(body) < len(st.prefix) || st.partial {
			more = " (only the beginning)"
		}
		line("body"+more, core.Redact(strings.ToValidUTF8(string(body), "?")))
	}
	return b.String()
}

func cookieNames(r *http.Request) string {
	var names []string
	for _, c := range r.Cookies() {
		names = append(names, c.Name)
	}
	return strings.Join(names, ", ")
}

// clean keeps a value on one line, so that a visitor cannot write lines of their
// own into the record.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' && r != '\t' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}
