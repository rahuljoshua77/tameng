package guard

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
	"github.com/rahuljoshua77/tameng/internal/logs"
)

// Witness judges something that has already happened elsewhere: a request that
// another web server has answered, a failed login over SSH, a connection that
// the firewall refused. It cannot be undone, but whoever did it is blocked here
// as well, and in every place that reads the block list. Only a refused
// connection blocks nobody: anybody can write any sender on its first packet.
func (g *Guard) Witness(e logs.Event) {
	s := g.set.Load()
	r, body := asRequest(e)
	if r == nil || !e.IP.IsValid() || e.IP.IsLoopback() || inAny(e.IP, s.trusted) {
		return // the web server in front of us is not a visitor
	}
	st := &state{ref: core.NewRef(), set: s, status: e.Status, exempt: inAny(e.IP, s.allow)}
	g.identify(r, st, e.IP)
	st.who.Seen = true
	if e.Kind != logs.Request {
		// Nothing but the address is known, and it belongs to a machine rather
		// than to a browser among others.
		st.who.Client = st.who.Address
	}
	switch {
	case e.Kind == logs.Knock:
		st.status, st.hearsay = http.StatusNotFound, true
	case e.Kind == logs.Login && e.Failed:
		st.login, st.status = true, http.StatusUnauthorized
	case e.Kind == logs.Login:
		st.login, st.status = true, http.StatusOK
	}
	g.tally(&g.Count.Witnessed, All)
	j := g.judge(r, st, body, false, st.exempt)
	if j.failed {
		return
	}
	if j.decision.Action != decide.Allow {
		g.tally(&g.Count.Observed, Recorded) // nothing could be refused any more
	}
	g.finish(st, j, false)
}

var (
	blanks  = strings.NewReplacer(" ", "%20", "\r", "%0D", "\n", "%0A", "\t", "%09", "\x00", "%00")
	readers = sync.Pool{New: func() any { return bufio.NewReader(nil) }}
)

// asRequest writes an event as a request, so that one set of rules and one
// memory serve all sources. A login becomes "SSH /login", a refused connection
// "PORT /22".
func asRequest(e logs.Event) (*http.Request, []byte) {
	method, uri, head := e.Method, e.URI, ""
	var body []byte
	switch e.Kind {
	case logs.Login:
		method, uri = strings.ToUpper(e.Service), "/login"
		body, _ = json.Marshal(struct {
			Username string `json:"username"`
		}{e.User})
		head = "Content-Type: application/json\r\n"
	case logs.Knock:
		method, uri = "PORT", fmt.Sprintf("/%d", e.Port)
	}
	line := func(name, v string) {
		if v = strings.Map(func(r rune) rune {
			if r < ' ' || r == 0x7f {
				return ' '
			}
			return r
		}, v); v != "" {
			head += name + ": " + v + "\r\n"
		}
	}
	line("User-Agent", e.Agent)
	line("Referer", e.Referer)
	uri = blanks.Replace(uri)
	raw := method + " " + uri + " HTTP/1.1\r\nHost: " + hostOr(e.Host) + "\r\n" + head + "\r\n"
	// Nothing here has a body, so the request keeps no hold of the reader.
	b := readers.Get().(*bufio.Reader)
	defer readers.Put(b)
	b.Reset(io.LimitReader(strings.NewReader(raw), 128<<10))
	r, err := http.ReadRequest(b)
	if err != nil {
		return nil, nil
	}
	r.RemoteAddr = netip.AddrPortFrom(e.IP, 0).String()
	return r, body
}

func hostOr(h string) string {
	if h == "" || strings.ContainsAny(h, " \r\n\t/") {
		return "log"
	}
	return h
}
