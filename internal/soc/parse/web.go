package parse

import (
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/logs"
	"github.com/rahuljoshua77/tameng/internal/soc/event"
)

func access(in *Input) (*event.Event, bool, error) {
	x, ok := logs.Parse(in.Data)
	if !ok || x.Kind != logs.Request {
		return nil, false, nil
	}
	host := ""
	if l, ok := readSyslog(in); ok { // sent through syslog, which names the machine
		host = l.host
	}
	return webEvent(x, in.Data, host), true, nil
}

func webEvent(x logs.Event, line, host string) *event.Event {
	e := &event.Event{Time: x.Time, Host: host, Dataset: "web.access", Category: event.Web, Action: "request", Outcome: outcome(x.Status < 400), Message: line, Log: event.Log{Category: "webserver"}}
	e.Set("source.ip", x.IP.String())
	e.Set("http.request.method", x.Method)
	e.Set("http.response.status_code", strconv.Itoa(x.Status))
	e.Set("http.request.referrer", x.Referer)
	e.Set("user_agent.original", x.Agent)
	e.Set("url.domain", x.Host)
	setURL(e, x.URI)
	return e
}

// setURL stores an address in parts. The path is decoded once for reading; the
// original stays for the inspection.
func setURL(e *event.Event, uri string) {
	e.Set("url.original", uri)
	if i := strings.Index(uri, "://"); i > 0 && i < 8 {
		rest := uri[i+3:]
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			e.Set("url.domain", rest[:j])
			uri = rest[j:]
		} else {
			e.Set("url.domain", rest)
			uri = "/"
		}
	}
	path, query, _ := strings.Cut(uri, "?")
	if p, err := url.PathUnescape(path); err == nil {
		path = p
	}
	e.Set("url.path", path)
	e.Set("url.query", query)
}

var (
	reNginx  = re(`^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(\w+)\] (\d+)#\d+: (?:\*\d+ )?(.*)$`)
	reClient = re(`, client: ([0-9a-fA-F:.]+)`)
	reReq    = re(`, request: "([A-Z]+) (\S+)`)
	reServer = re(`, server: ([^,\s]+)`)
	reApache = re(`^\[(?:\w{3} )?(\w{3} \d\d \d\d:\d\d:\d\d(?:\.\d+)? \d{4})\] \[([\w-]*:?\w+)\] (?:\[pid (\d+)(?::tid \d+)?\] )?(?:\[client ([0-9a-fA-F:.\[\]]+)\] )?(.*)$`)
)

func nginxError(in *Input) (*event.Event, bool, error) {
	m := reNginx.FindStringSubmatch(in.Data)
	if m == nil {
		return nil, false, nil
	}
	e := &event.Event{Time: when(m[1], in.Zone), Dataset: "nginx.error", Category: event.Web, Action: "error", Outcome: "failure", Message: in.Data, Log: event.Log{Product: "nginx", Service: "error"}}
	e.Set("log.level", m[2])
	e.Set("process.pid", m[3])
	e.Set("error.message", m[4])
	if c := reClient.FindStringSubmatch(m[4]); c != nil {
		e.Set("source.ip", c[1])
	}
	if c := reServer.FindStringSubmatch(m[4]); c != nil {
		e.Set("url.domain", c[1])
	}
	if c := reReq.FindStringSubmatch(m[4]); c != nil {
		e.Set("http.request.method", c[1])
		setURL(e, c[2])
	}
	return e, true, nil
}

func apacheError(in *Input) (*event.Event, bool, error) {
	m := reApache.FindStringSubmatch(in.Data)
	if m == nil {
		return nil, false, nil
	}
	e := &event.Event{Dataset: "apache.error", Category: event.Web, Action: "error", Outcome: "failure", Message: in.Data, Log: event.Log{Product: "apache", Service: "error"}}
	e.Time, _ = time.ParseInLocation("Jan 02 15:04:05.999999 2006", m[1], in.Zone)
	level := m[2]
	if i := strings.IndexByte(level, ':'); i >= 0 {
		level = level[i+1:]
	}
	e.Set("log.level", level)
	e.Set("process.pid", m[3])
	e.Set("source.ip", m[4])
	e.Set("error.message", m[5])
	return e, true, nil
}

// --- databases

var (
	rePG     = re(`^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?) (?:([A-Z]{2,5}|[+-]\d\d) )?(?:\[(\d+)\] ?)?(?:\S*?@\S* ?)?(?:.{0,120}? )?(LOG|ERROR|FATAL|PANIC|WARNING|NOTICE|STATEMENT|DETAIL|HINT): +(.*)$`)
	rePGAuth = re(`^(?:password|\w+) authentication failed for user "([^"]*)"`)
	rePGNo   = re(`^no pg_hba.conf entry for host "([^"]+)", user "([^"]*)", database "([^"]*)"`)
	rePGOk   = re(`^connection authorized: user=(\S+)(?: database=(\S+))?`)
	rePGHost = re(`(?:host=|client=|@)([0-9a-fA-F:.]{7,45})\b`)
	reMy     = re(`^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+(?:Z|[+-]\d\d:\d\d)) (\d+) \[(\w+)\] (?:\[([\w-]+)\] )?(?:\[\w+\] )?(.*)$`)
	reMyAuth = re(`^Access denied for user '([^']*)'@'([^']*)'`)
)

func postgres(in *Input) (*event.Event, bool, error) {
	m := rePG.FindStringSubmatch(in.Data)
	if m == nil {
		return nil, false, nil
	}
	e := &event.Event{Time: when(m[1], in.Zone), Dataset: "postgresql.log", Category: event.Database, Action: strings.ToLower(m[4]), Message: in.Data, Log: event.Log{Category: "database", Product: "postgresql"}}
	e.Set("process.pid", m[3])
	e.Set("log.level", strings.ToLower(m[4]))
	msg := m[5]
	if m[4] == "ERROR" || m[4] == "FATAL" || m[4] == "PANIC" {
		e.Outcome = "failure"
		e.Set("error.message", msg)
	}
	if h := rePGHost.FindStringSubmatch(in.Data); h != nil {
		e.Set("source.ip", h[1])
	}
	if a := rePGAuth.FindStringSubmatch(msg); a != nil {
		e.Category, e.Action, e.Outcome, e.Log.Category = event.Authentication, "login", "failure", "authentication"
		e.Set("user.name", a[1])
	} else if a := rePGNo.FindStringSubmatch(msg); a != nil {
		e.Category, e.Action, e.Outcome, e.Log.Category = event.Authentication, "login", "failure", "authentication"
		e.Set("source.ip", a[1])
		e.Set("user.name", a[2])
		e.Set("db.name", a[3])
	} else if a := rePGOk.FindStringSubmatch(msg); a != nil {
		e.Category, e.Action, e.Outcome, e.Log.Category = event.Authentication, "login", "success", "authentication"
		e.Set("user.name", a[1])
		e.Set("db.name", a[2])
	} else if sql, ok := strings.CutPrefix(msg, "statement: "); ok || m[4] == "STATEMENT" {
		if !ok {
			sql = msg
		}
		e.Action = "query"
		e.Set("db.query.text", sql)
	}
	e.Set("network.protocol", "postgresql")
	return e, true, nil
}

func mysql(in *Input) (*event.Event, bool, error) {
	m := reMy.FindStringSubmatch(in.Data)
	if m == nil {
		return nil, false, nil
	}
	e := &event.Event{Time: when(m[1], in.Zone), Dataset: "mysql.error", Category: event.Database, Action: strings.ToLower(m[3]), Message: in.Data, Log: event.Log{Category: "database", Product: "mysql"}}
	e.Set("log.level", strings.ToLower(m[3]))
	e.Set("error.code", m[4])
	if a := reMyAuth.FindStringSubmatch(m[5]); a != nil {
		e.Category, e.Action, e.Outcome, e.Log.Category = event.Authentication, "login", "failure", "authentication"
		e.Set("user.name", a[1])
		if ip := event.Address(a[2]); ip != "" {
			e.Set("source.ip", ip)
		} else {
			e.Set("source.domain", a[2])
		}
	}
	e.Set("network.protocol", "mysql")
	return e, true, nil
}
