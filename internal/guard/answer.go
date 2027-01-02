package guard

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
	"github.com/rahuljoshua77/tameng/internal/inspect"
)

// leaks looks for data in a response that should not leave the application.
func (g *Guard) leaks(st *state, body []byte, encoding string) (severe bool) {
	defer func(begin time.Time) { g.Answers.Observe(time.Since(begin)) }(time.Now())
	page := gunzip(body, encoding)
	on := st.set.on
	st.respSignals = on.Keep(st.set.app.Except(st.path, inspect.Response(page, st.set.pii)))
	severe = inspect.Severe(st.respSignals)
	if st.visit == nil || st.visit.Req == nil {
		st.leaked = len(st.respSignals) > 0
		return severe
	}
	if st.html {
		if s, ok := reflected(st.visit.Req, st.found, page); ok && on.On(s.Rule, s.Method) {
			st.respSignals, severe = append(st.respSignals, s), true
		}
	}
	if s, ok := delayed(st.visit.Req, st.found, st.took); ok && on.On(s.Rule, s.Method) {
		st.respSignals = append(st.respSignals, s)
	}
	st.leaked = len(st.respSignals) > 0
	return severe
}

// --- responses

type teeBody struct {
	io.ReadCloser
	buf    bytes.Buffer
	limit  int
	refuse func(head []byte) bool // asked until 4 KB have been seen
	// refused is called when an answer is cut off that has already begun.
	refused func()
	closed  func(body []byte, whole bool)
	ended   bool
}

func (t *teeBody) Close() error {
	if f := t.closed; f != nil {
		t.closed = nil
		defer func() { f(t.buf.Bytes(), t.ended) }()
	}
	return t.ReadCloser.Close()
}

var errBroken = errors.New("an answer that nobody should get")

func (t *teeBody) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	t.ended = t.ended || err == io.EOF
	if room := t.limit - t.buf.Len(); room > 0 && n > 0 {
		t.buf.Write(p[:min(n, room)])
	}
	if t.refuse != nil && n > 0 {
		if t.refuse(t.buf.Bytes()) {
			t.refused()
			return 0, errBroken
		}
		if t.buf.Len() >= 4096 {
			t.refuse = nil
		}
	}
	return n, err
}

func inspectable(h http.Header) bool {
	ct := strings.ToLower(h.Get("Content-Type"))
	if strings.HasPrefix(ct, "text/event-stream") || strings.HasPrefix(ct, "text/css") {
		return false
	}
	return ct == "" || strings.HasPrefix(ct, "text/") || strings.Contains(ct, "json") || strings.Contains(ct, "xml")
}

func (g *Guard) response(resp *http.Response) error {
	g.Upstream.OK()
	st := stateOf(resp.Request.Context())
	st.status = resp.StatusCode
	if st.excluded { // what the application says to Tameng still stays with Tameng
		resp.Header.Del(RefusedHeader)
		resp.Header.Del(AccountHeader)
		return nil
	}
	if !st.sent.IsZero() {
		st.took = time.Since(st.sent)
	}
	st.html = strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/html")
	g.weakAnswer(resp, st)
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if u, err := resp.Location(); err == nil {
			st.location = u.RequestURI()
		}
	}
	if resp.Header.Get(RefusedHeader) != "" {
		resp.Header.Del(RefusedHeader)
		st.declined = true
	}
	if a := resp.Header.Get(AccountHeader); a != "" {
		resp.Header.Del(AccountHeader)
		g.brain.Track.Link(st.who.Session, AccountKey(g.priv, a))
		if st.visit != nil && !st.exempt && resp.StatusCode < 300 {
			if n := g.brain.Track.Reveals(st.visit); n >= 2 && st.set.on.On("bola.revealed", "bola") {
				st.respSignals = []core.Signal{{Rule: "bola.revealed", Method: "bola", Family: core.FamBehaviour, Confidence: .78, Where: "response", Evidence: fmt.Sprintf("the application named the account: records of other accounts: %d", n)}}
				if st.set.enforce {
					g.withhold(resp, st, http.StatusForbidden)
					return nil
				}
			}
		}
	}
	if resp.StatusCode >= 500 {
		g.tally(&g.Count.Upstream5xx, Errors)
	}
	if resp.StatusCode == http.StatusSwitchingProtocols || resp.Request.Method == http.MethodHead {
		return nil
	}
	if st.secret && st.set.enforce {
		return g.secretResponse(resp, st)
	}
	if !st.hold && isScript(resp) {
		g.script(resp)
		return nil
	}
	if !inspectable(resp.Header) {
		return nil
	}
	enc := resp.Header.Get("Content-Encoding")
	failed := resp.StatusCode >= 500
	if !st.hold && !failed {
		// Ordinary traffic streams through and is checked afterwards.
		st.tee, st.encoding = &teeBody{ReadCloser: resp.Body, limit: st.set.inspectN}, enc
		if st.set.enforce && len(st.set.app.Except(st.path, broken)) > 0 {
			counts := func(rule string) bool { return st.set.on.On(rule, "info-leak") }
			st.tee.refuse = func(head []byte) bool { return inspect.Broken(gunzip(head, enc), counts) != "" }
			st.tee.refused = func() { st.withheld = true; g.Count.Withheld.Add(1) }
		}
		if n := resp.ContentLength; st.tee.refuse != nil && n > 0 && n <= smallAnswer {
			head, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			st.tee.ReadCloser = io.NopCloser(io.MultiReader(bytes.NewReader(head), failing{err}))
			if st.tee.refuse(head) {
				g.withhold(resp, st, http.StatusForbidden)
				g.leaks(st, head, enc)
				st.tee = nil
				return nil
			}
			st.tee.refuse = nil
		}
		resp.Body = st.tee
		return nil
	}
	buf, err := io.ReadAll(io.LimitReader(resp.Body, int64(st.set.inspectN)))
	if err != nil {
		return err
	}
	st.answer, st.encoding = buf, enc
	severe := g.leaks(st, buf, enc)
	switch {
	case !st.set.enforce:
	case severe && st.hold:
		g.withhold(resp, st, http.StatusForbidden)
		return nil
	case failed && st.leaked:
		// The visitor learns that something went wrong, but not what the
		// application is made of.
		st.cleaned = true
		g.withhold(resp, st, resp.StatusCode)
		return nil
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(buf), resp.Body), resp.Body}
	return nil
}

// smallAnswer is the size up to which an answer is read before it is sent on.
const smallAnswer = 64 << 10

// broken stands for the answers that nobody should get, to look up exceptions.
var broken = []core.Signal{{Method: "info-leak", Family: core.FamResponse, Where: "response"}}

type failing struct{ err error }

func (f failing) Read([]byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	return 0, io.EOF
}

// withhold sends a neutral answer instead of the one the application gave.
func (g *Guard) withhold(resp *http.Response, st *state, code int) {
	st.withheld = !st.cleaned
	g.Count.Withheld.Add(1)
	_ = resp.Body.Close()
	replace(resp, code, "application/json; charset=utf-8", errorJSON(code, st.ref))
}

func gunzip(b []byte, enc string) []byte {
	if !strings.EqualFold(enc, "gzip") {
		return b
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	out, _ := io.ReadAll(io.LimitReader(zr, 1<<20))
	return out
}

func replace(resp *http.Response, code int, ctype string, body []byte) {
	resp.StatusCode, resp.Status = code, fmt.Sprintf("%d %s", code, http.StatusText(code))
	resp.Header = http.Header{"Content-Type": {ctype}, "Cache-Control": {"no-store"}, "X-Content-Type-Options": {"nosniff"}, "Content-Length": {fmt.Sprint(len(body))}}
	resp.ContentLength = int64(len(body))
	resp.TransferEncoding = nil
	resp.Body = io.NopCloser(bytes.NewReader(body))
}

func errorJSON(code int, ref string) []byte {
	return fmt.Appendf(nil, `{"error":%q,"ref":%q}`, message(code), ref)
}

func message(code int) string {
	switch code {
	case http.StatusForbidden:
		return "This request could not be processed. If you think this is a mistake, contact support and mention the code below."
	case http.StatusRequestEntityTooLarge:
		return "The data is too large."
	case http.StatusTooManyRequests:
		return "Too many requests. Please wait a moment and try again."
	case http.StatusBadRequest, http.StatusRequestTimeout:
		return "The request could not be read."
	}
	return "The service is temporarily unavailable. Please try again shortly."
}

// tooMany returns the seconds to wait when nothing speaks against a request but
// the limit of a rule, and 0 otherwise.
func tooMany(sigs []core.Signal) (retry int) {
	for _, s := range sigs {
		switch {
		case s.Confidence < decide.ObserveAt:
		case s.Retry > 0:
			retry = max(retry, s.Retry)
		case s.Rule != "rate.burst":
			return 0
		}
	}
	return retry
}

// refusalCode is 429 with a Retry-After when the visitor was refused only for
// sending too many requests, and 403 for any other reason.
func refusalCode(h http.Header, sigs []core.Signal) int {
	retry := tooMany(sigs)
	if retry == 0 {
		return http.StatusForbidden
	}
	h.Set("Retry-After", strconv.Itoa(retry))
	return http.StatusTooManyRequests
}

// dropCookies asks the browser to forget the cookies that caused a refusal.
// A browser repeats a cookie with every request, so an unlucky value would
// otherwise lock a real visitor out until the cookie expires.
func dropCookies(h http.Header, host string, sigs []core.Signal) {
	if n, _, err := net.SplitHostPort(host); err == nil {
		host = n
	}
	host = strings.ToLower(host)
	seen := map[string]bool{}
	for _, s := range sigs {
		name, ok := strings.CutPrefix(s.Where, "cookie:")
		name, _, _ = strings.Cut(name, " (")
		if !ok || seen[name] || s.Confidence < .5 || len(seen) == 8 {
			continue
		}
		seen[name] = true
		c := http.Cookie{Name: name, Path: "/", MaxAge: -1, Secure: strings.HasPrefix(name, "__")}
		if c.Valid() != nil {
			continue
		}
		h.Add("Set-Cookie", c.String())
		if _, err := netip.ParseAddr(host); err == nil || strings.HasPrefix(name, "__Host-") {
			continue
		}
		// It may also have been set for the whole domain.
		for d, n := host, 0; strings.Contains(d, ".") && n < 5; n++ {
			if c.Domain = d; c.Valid() == nil {
				h.Add("Set-Cookie", c.String())
			}
			_, d, _ = strings.Cut(d, ".")
		}
	}
}

// page answers in the client's format. It never explains which rule matched.
func (g *Guard) page(w http.ResponseWriter, r *http.Request, code int, ref string) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Request-Id", ref)
	if !strings.Contains(r.Header.Get("Accept"), "text/html") {
		h.Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(code)
		_, _ = w.Write(errorJSON(code, ref))
		return
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.WriteHeader(code)
	fmt.Fprintf(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Request not processed</title><style>body{font:16px/1.6 system-ui,sans-serif;max-width:32rem;margin:18vh auto;padding:0 1.25rem;color:#1c2420}code{font-size:1.1rem}</style><p>%s</p><p>Code: <code>%s</code></p></html>`, message(code), html.EscapeString(ref)) // a shared block brings its own
}
