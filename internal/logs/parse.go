// Package logs reads what other programs have written down about their
// visitors: the access logs of web servers, and failed logins and refused
// connections in the system log.
package logs

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Kind says what an Event is about.
type Kind string

const (
	Request Kind = "request" // an HTTP request that a web server has answered
	Login   Kind = "login"   // an attempt to log in to another service
	Knock   Kind = "knock"   // a connection that a firewall refused
)

// An Event is one line of a log that says something about a visitor.
type Event struct {
	Kind Kind
	Time time.Time // zero when the line does not say it completely
	IP   netip.Addr

	Method, URI, Host, Agent, Referer string // Request
	Status                            int

	Service string // Login: ssh, mail or ftp
	User    string
	Failed  bool

	Port int // Knock
}

// Parse understands the usual formats of nginx, Apache, Caddy and Traefik, and
// the system log lines of OpenSSH, Dovecot, Postfix, vsftpd and the Linux
// firewall. It recognises the format of each line by itself.
//
// Parts of a line were chosen by the visitor. Whoever logs in as the user
// "x from 192.0.2.1 port 1" must not get that address blocked, so every
// pattern is anchored at the end of the line, where the service writes.
func Parse(line string) (Event, bool) {
	line = strings.TrimSpace(line)
	if len(line) < 16 || len(line) > 64<<10 {
		return Event{}, false
	}
	if line[0] == '{' {
		if e, ok := parseJSON(line); ok {
			return e, true
		}
		return parseCloud(line)
	}
	if e, ok := parseFirewall(line); ok {
		return e, true
	}
	// The system log says which program wrote the line, and that decides.
	if program, message, at, ok := systemLine(line); ok {
		return parseSystem(program, message, at)
	}
	if e, ok := parseAccess(line); ok {
		return e, true
	}
	return parseOther(line)
}

// --- access logs

// parseAccess reads the "combined" and "common" formats, also with the name of
// the site in front as Apache's vhost_combined writes it, and with the prefix
// of a system log.
func parseAccess(line string) (e Event, ok bool) {
	open := strings.Index(line, " [")
	if open < 0 {
		return e, false
	}
	head := strings.Fields(line[:open])
	if len(head) < 3 {
		return e, false
	}
	// Address, identity, user. The name of the user is what the visitor typed into
	// a login and may hold blanks and anything else, so the address is the first
	// one with the identity "-" behind it, not always the third word from the end.
	at := len(head) - 3
	for i := range at {
		if _, known := address(head[i]); known && head[i+1] == "-" {
			at = i
			break
		}
	}
	if e.IP, ok = address(head[at]); !ok {
		return e, false
	}
	if at > 0 {
		if host := head[at-1]; !strings.HasSuffix(host, ":") {
			e.Host, _, _ = strings.Cut(host, ":")
		}
	}
	stamp, rest, ok := strings.Cut(line[open+2:], "] \"")
	if !ok {
		return e, false
	}
	e.Time, _ = time.Parse("02/Jan/2006:15:04:05 -0700", stamp)
	request, rest, ok := quoted(rest)
	if !ok {
		return e, false
	}
	numbers := strings.Fields(rest)
	if len(numbers) < 1 {
		return e, false
	}
	if e.Status, _ = strconv.Atoi(numbers[0]); e.Status < 100 || e.Status > 599 {
		return e, false
	}
	if _, q, ok := strings.Cut(rest, ` "`); ok {
		if referer, rest, ok := quoted(q); ok {
			e.Referer = dash(referer)
			if _, q, ok := strings.Cut(rest, `"`); ok {
				agent, _, _ := quoted(q)
				e.Agent = dash(agent)
			}
		}
	}
	e.Kind = Request
	// A URI may contain blanks when the visitor is careless or hostile.
	method, uri, two := strings.Cut(request, " ")
	if !two || method == "" || len(method) > 20 {
		// Not HTTP at all, such as a TLS greeting on the plain port.
		e.Method, e.URI = "GET", "/"
		return e, request != "" && request != "-"
	}
	if i := strings.LastIndex(uri, " HTTP/"); i >= 0 {
		uri = uri[:i]
	}
	e.Method, e.URI = method, uri
	return e, true
}

// quoted reads up to the closing quote and undoes the escapes of nginx (\x22)
// and Apache (\").
func quoted(s string) (text, rest string, ok bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '"':
			return b.String(), s[i+1:], true
		case s[i] != '\\' || i+1 == len(s):
			b.WriteByte(s[i])
		case s[i+1] == 'x' && i+3 < len(s):
			if v, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
			b.WriteByte(s[i])
		default:
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			default:
				b.WriteByte(s[i])
			}
		}
	}
	return "", "", false
}

func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

func address(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		p, err := netip.ParseAddrPort(s)
		if err != nil {
			return netip.Addr{}, false
		}
		a = p.Addr()
	}
	return a.Unmap().WithZone(""), true
}

// parseJSON reads the logs of Caddy and Traefik, and an nginx log_format that
// uses the names of nginx's own variables.
func parseJSON(line string) (e Event, ok bool) {
	var x struct {
		// Caddy
		Request struct {
			Client  string              `json:"client_ip"`
			Remote  string              `json:"remote_ip"`
			Method  string              `json:"method"`
			Host    string              `json:"host"`
			URI     string              `json:"uri"`
			Headers map[string][]string `json:"headers"`
		} `json:"request"`
		TS any `json:"ts"`
		// Traefik
		ClientHost string `json:"ClientHost"`
		Method     string `json:"RequestMethod"`
		Path       string `json:"RequestPath"`
		Host       string `json:"RequestHost"`
		Down       int    `json:"DownstreamStatus"`
		Agent      string `json:"request_User-Agent"`
		Referer    string `json:"request_Referer"`
		Start      string `json:"StartUTC"`
		// nginx
		Addr    string `json:"remote_addr"`
		NMethod string `json:"request_method"`
		NURI    string `json:"request_uri"`
		NHost   string `json:"host"`
		NAgent  string `json:"http_user_agent"`
		NRef    string `json:"http_referer"`
		NTime   string `json:"time_iso8601"`
		// Caddy writes a number; nginx a number or a string.
		Status any `json:"status"`
	}
	if json.Unmarshal([]byte(line), &x) != nil {
		return e, false
	}
	switch v := x.Status.(type) {
	case float64:
		e.Status = int(v)
	case string:
		e.Status, _ = strconv.Atoi(v)
	}
	e.Kind = Request
	from := ""
	switch {
	case x.Request.URI != "":
		from = x.Request.Client
		if from == "" {
			from = x.Request.Remote
		}
		first := func(name string) string {
			if v := x.Request.Headers[name]; len(v) > 0 {
				return v[0]
			}
			return ""
		}
		e.Method, e.URI, e.Host, e.Agent, e.Referer = x.Request.Method, x.Request.URI, x.Request.Host, first("User-Agent"), first("Referer")
		switch ts := x.TS.(type) {
		case float64:
			e.Time = time.UnixMicro(int64(ts * 1e6))
		case string:
			e.Time, _ = time.Parse(time.RFC3339, ts)
		}
	case x.Path != "":
		from, e.Method, e.URI, e.Host, e.Agent, e.Referer, e.Status = x.ClientHost, x.Method, x.Path, x.Host, dash(x.Agent), dash(x.Referer), x.Down
		e.Time, _ = time.Parse(time.RFC3339, x.Start)
	case x.NURI != "":
		from, e.Method, e.URI, e.Host, e.Agent, e.Referer = x.Addr, x.NMethod, x.NURI, x.NHost, dash(x.NAgent), dash(x.NRef)
		e.Time, _ = time.Parse(time.RFC3339, x.NTime)
	default:
		return e, false
	}
	e.IP, ok = address(from)
	return e, ok && e.Method != "" && e.Status >= 100 && e.Status <= 599
}

// --- system log

type service struct {
	program *regexp.Regexp // who wrote the line
	message *regexp.Regexp // groups: user, ip, port
	kind    Kind
	name    string
	failed  bool
}

func re(s string) *regexp.Regexp { return regexp.MustCompile(s) }

var services = []service{
	{re(`^sshd(?:-session|-auth)?$`), re(`^Failed \S{3,40} for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh\d?)?(?:: .{0,200})?$`), Login, "ssh", true},
	// Servers without passwords never write "Failed".
	{re(`^sshd(?:-session|-auth)?$`), re(`^(?:Connection (?:closed|reset) by|Disconnected from) (?:invalid|authenticating) user (?P<user>.*) (?P<ip>\S+) port \d+ \[preauth\]$`), Login, "ssh", true},
	{re(`^sshd(?:-session|-auth)?$`), re(`^Accepted \S{3,40} for (?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh\d?)?(?:: .{0,200})?$`), Login, "ssh", false},
	{re(`^dovecot$`), re(`^(?:imap|pop3|submission|managesieve)-login: .*\(auth failed, \d+ attempts.*\): user=<(?P<user>[^>]*)>.*, rip=(?P<ip>[0-9a-fA-F:.]+), lip=[0-9a-fA-F:.]+.*$`), Login, "mail", true},
	{re(`^postfix/(?:\w+/)?smtpd$`), re(`^warning: \S+\[(?P<ip>[0-9a-fA-F:.]+)\]: SASL \S+ authentication failed: .{0,200}$`), Login, "mail", true},
	{re(`^vsftpd$`), re(`^.{0,40}\[(?P<user>[^\]]*)\] FAIL LOGIN: Client "(?P<ip>[0-9a-fA-F:.]+)"$`), Login, "ftp", true},
	{re(`^kernel$`), re(`^(?:\[\s*\d+\.\d+\] )?(?:\[UFW BLOCK\]|.{0,60}(?:DROP|REJECT|BLOCK|DENY)\S*) .*\bSRC=(?P<ip>[0-9a-fA-F:.]+) .*\bPROTO=TCP .*\bDPT=(?P<port>\d+) .*$`), Knock, "firewall", true},
}

// reModern finds the program behind the date and the name of the machine, as
// RFC 5424 writes them.
var (
	reModern = re(`^<\d{1,3}>1 (\S+) \S+ (\S+) \S+ \S+ (?:-|(?:\[(?:[^\]\\]|\\.)*\])+) ?(?:\x{FEFF})?(.*)$`)
)

var webServer = re(`^(?:nginx|apache2?|httpd|caddy|traefik|envoy|istio-proxy|kong)$`)

func modern(line string) []string {
	if line == "" || line[0] != '<' {
		return nil
	}
	return reModern.FindStringSubmatch(line)
}

// oldLine finds the program and its message in a line of RFC 3164.
func oldLine(line string) (program, message string, ok bool) {
	h, ok := ReadHeader(line)
	if !ok {
		return "", "", false
	}
	program, _, rest, ok := ReadProgram(h.Rest, "./()-")
	message, colon := strings.CutPrefix(rest, ": ")
	return program, message, ok && colon && strings.IndexByte(message, '\n') < 0
}

// systemLine reports whether a line comes from the system log, and which program
// wrote it.
func systemLine(line string) (program, message string, at time.Time, ok bool) {
	if m := modern(line); m != nil {
		at, _ = time.Parse(time.RFC3339, m[1])
		return m[2], m[3], at, true
	}
	program, message, ok = oldLine(line)
	return program, message, at, ok
}

func parseSystem(program, message string, at time.Time) (e Event, ok bool) {
	e.Time = at
	// A web server that writes to syslog. Other programs may repeat there what a
	// visitor typed, and that could look like an entry about somebody else.
	if webServer.MatchString(program) {
		if a, ok := parseAccess(message); ok {
			return a, true
		}
		if strings.HasPrefix(message, "{") {
			if e, ok := parseJSON(message); ok {
				return e, true
			}
			return parseCloud(message)
		}
		return parseOther(message)
	}
	if program == "haproxy" {
		return haproxy(message)
	}
	if program == "filterlog" {
		if m := rePF.FindStringSubmatch(message); m != nil {
			return knocked(m[1], m[2])
		}
		return e, false
	}
	for i := range services {
		s := &services[i]
		if !s.program.MatchString(program) {
			continue
		}
		m := s.message.FindStringSubmatch(message)
		if m == nil {
			continue
		}
		get := func(name string) string {
			if i := s.message.SubexpIndex(name); i > 0 {
				return m[i]
			}
			return ""
		}
		if e.IP, ok = address(get("ip")); !ok {
			return e, false
		}
		e.Kind, e.Service, e.User, e.Failed = s.kind, s.name, get("user"), s.failed
		e.Port, _ = strconv.Atoi(get("port"))
		return e, true
	}
	return e, false
}
