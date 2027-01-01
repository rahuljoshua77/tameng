package logs

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Load balancers, content delivery networks and other servers. Each pattern says
// where the server itself writes; what a visitor has chosen stands in quotes or
// in a column that cannot contain the separator.
var (
	// type time elb client:port target:port 3 times status status received sent "request" "agent"
	reALB = re(`^(?:https?|h2|grpcs?|wss?) (\d{4}-\d\d-\d\dT\S+Z) \S+ (\S+):\d+ \S+ -?[\d.]+ -?[\d.]+ -?[\d.]+ (\d{3}|-) \S+ \d+ \d+ "(.*?)" "(.*?)" \S+ \S+ `)
	// date time s-ip method stem query port user c-ip agent referer status substatus win32 taken
	reIIS = re(`^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \S+ ([A-Z]{3,20}) (\S+) (\S+) \d+ \S+ (\S+) (\S+) (\S+) (\d{3}) \d+ \d+ \d+$`)
	// [time] "request" status ... "forwarded for" "agent" "request id" "authority" "upstream"
	reEnvoy   = re(`^\[(\d{4}-\d\d-\d\dT[^\]]+)\] "([^"]*)" (\d+) .*?"([^"]*)" "([^"]*)" "([^"]*)" "([^"]*)" "([^"]*)"(.*)$`)
	reHAProxy = re(`^(\S+):\d+ \[(\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d\.\d+)\] \S+ \S+ [\d+/-]+ (\d{3}|-1) [\d+]+ \S+ \S+ \S{4} [\d/+]+ \d+/\d+ (?:\{.*\} )?"(.*?)"?$`)
)

// request splits "GET /path HTTP/1.1", where the address may be complete.
func (e *Event) request(s string) bool {
	method, uri, ok := strings.Cut(s, " ")
	if !ok || method == "" || len(method) > 20 {
		return false
	}
	if i := strings.LastIndex(uri, " HTTP/"); i >= 0 {
		uri = uri[:i]
	}
	if i := strings.Index(uri, "://"); i > 0 && i < 6 {
		host, path, _ := strings.Cut(uri[i+3:], "/")
		e.Host, _, _ = strings.Cut(host, ":")
		uri = "/" + path
	}
	e.Method, e.URI = method, uri
	return true
}

func (e *Event) done(from string) (Event, bool) {
	var ok bool
	e.Kind = Request
	e.IP, ok = address(from)
	return *e, ok && e.Method != "" && e.Status >= 100 && e.Status <= 599
}

func parseOther(line string) (e Event, ok bool) {
	if m := reALB.FindStringSubmatch(line); m != nil {
		e.Time, _ = time.Parse(time.RFC3339Nano, m[1])
		e.Status, _ = strconv.Atoi(m[3])
		e.Agent = dash(m[5])
		e.request(m[4])
		return e.done(m[2])
	}
	if m := reIIS.FindStringSubmatch(line); m != nil {
		e.Time, _ = time.Parse("2006-01-02 15:04:05", m[1])
		e.Method, e.URI = m[2], m[3]
		if q := dash(m[4]); q != "" {
			e.URI += "?" + q
		}
		e.Agent, e.Referer = strings.ReplaceAll(dash(m[6]), "+", " "), dash(m[7])
		e.Status, _ = strconv.Atoi(m[8])
		return e.done(m[5])
	}
	if m := reEnvoy.FindStringSubmatch(line); m != nil && line[0] == '[' {
		e.Time, _ = time.Parse(time.RFC3339Nano, m[1])
		e.Status, _ = strconv.Atoi(m[3])
		if !e.request(m[2]) {
			return e, false
		}
		e.Agent, e.Host = dash(m[5]), dash(m[7])
		from := m[4]
		if i := strings.LastIndexByte(from, ','); i >= 0 { // the proxy adds the last one, the visitor may have typed the others
			from = strings.TrimSpace(from[i+1:])
		}
		// Istio adds: cluster, own address, local and remote address of the visitor.
		if rest := strings.Fields(m[9]); len(rest) >= 4 && (from == "-" || from == "") {
			from = rest[3]
		}
		return e.done(from)
	}
	// CloudFront: columns with tabs.
	if f := strings.Split(line, "\t"); len(f) >= 15 && len(f[0]) == 10 && len(f[1]) == 8 {
		e.Time, _ = time.Parse("2006-01-02 15:04:05", f[0]+" "+f[1])
		e.Method, e.Host, e.URI = f[5], f[6], f[7]
		if q := dash(f[11]); q != "" {
			e.URI += "?" + q
		}
		e.Status, _ = strconv.Atoi(f[8])
		plain := func(s string) string {
			if p, err := url.PathUnescape(dash(s)); err == nil {
				return p
			}
			return dash(s)
		}
		e.Referer, e.Agent = plain(f[9]), plain(f[10])
		if len(f) > 15 && dash(f[15]) != "" {
			e.Host = f[15] // the name that the visitor used
		}
		return e.done(f[4])
	}
	return e, false
}

func haproxy(message string) (e Event, ok bool) {
	m := reHAProxy.FindStringSubmatch(message)
	if m == nil {
		return e, false
	}
	e.Time, _ = time.ParseInLocation("02/Jan/2006:15:04:05", m[2], time.Local)
	if e.Status, _ = strconv.Atoi(m[3]); e.Status < 100 {
		e.Status = 499 // the visitor left before there was an answer
	}
	if !e.request(m[4]) {
		e.Method, e.URI = "GET", "/" // <BADREQ>
	}
	return e.done(m[1])
}

// parseCloud reads the JSON logs of services in front of a site.
func parseCloud(line string) (e Event, ok bool) {
	var x struct {
		// Cloudflare, Logpush of HTTP requests
		ClientIP, ClientRequestMethod, ClientRequestURI, ClientRequestHost, ClientRequestUserAgent, ClientRequestReferer string
		EdgeResponseStatus                                                                                               int
		EdgeStartTimestamp                                                                                               any
		// ...and of events of its firewall
		ClientRequestPath, ClientRequestQuery, Action string
		Datetime                                      any
		// Google Cloud, load balancer
		HTTP *struct {
			Method  string `json:"requestMethod"`
			URL     string `json:"requestUrl"`
			Status  int    `json:"status"`
			Agent   string `json:"userAgent"`
			From    string `json:"remoteIp"`
			Referer string `json:"referer"`
		} `json:"httpRequest"`
		Timestamp string `json:"timestamp"`
		// Azure, Application Gateway and Front Door
		Time  string `json:"time"`
		Azure struct {
			IP, ClientIP, HTTPMethod, RequestURI, RequestQuery, UserAgent, Host, HostName, OriginalHost, Referer string
			HTTPStatus, HTTPStatusCode                                                                           any
		} `json:"properties"`
		// Akamai, DataStream 2
		CliIP, ReqMethod, ReqPath, ReqHost, QueryStr, UA string
		StatusCode, ReqTimeSec                           any
		// Kong and APISIX
		KongIP  string `json:"client_ip"`
		Request struct {
			Method, URI string
			Headers     map[string]any
		}
		Response struct{ Status int }
		Started  float64 `json:"started_at"`
		// Envoy and Istio
		Method    string `json:"method"`
		Path      string `json:"path"`
		Code      any    `json:"response_code"`
		Remote    string `json:"downstream_remote_address"`
		Forwarded string `json:"x_forwarded_for"`
		EAgent    string `json:"user_agent"`
		Authority string `json:"authority"`
		Start     string `json:"start_time"`
	}
	if json.Unmarshal([]byte(line), &x) != nil {
		return e, false
	}
	number := func(v any) (n int) {
		switch v := v.(type) {
		case float64:
			n = int(v)
		case string:
			n, _ = strconv.Atoi(v)
		}
		return n
	}
	at := func(v any) (t time.Time) {
		switch v := v.(type) {
		case string:
			if t, _ = time.Parse(time.RFC3339Nano, v); t.IsZero() {
				if f, err := strconv.ParseFloat(v, 64); err == nil {
					t = time.UnixMilli(int64(f * 1000))
				}
			}
		case float64: // seconds or nanoseconds
			if v > 1e14 {
				t = time.Unix(0, int64(v))
			} else {
				t = time.UnixMilli(int64(v * 1000))
			}
		}
		return t
	}
	a := &x.Azure
	switch {
	case x.ClientIP != "" && x.ClientRequestMethod != "":
		e.Method, e.URI, e.Host, e.Agent, e.Referer, e.Status, e.Time = x.ClientRequestMethod, x.ClientRequestURI, x.ClientRequestHost, x.ClientRequestUserAgent, x.ClientRequestReferer, x.EdgeResponseStatus, at(x.EdgeStartTimestamp)
		if e.URI == "" {
			e.URI, e.Time = x.ClientRequestPath+x.ClientRequestQuery, at(x.Datetime)
		}
		if e.Status == 0 && x.Action != "" {
			e.Status = 403
		}
		return e.done(x.ClientIP)
	case x.HTTP != nil && x.HTTP.From != "":
		e.Agent, e.Referer, e.Status, e.Time = x.HTTP.Agent, x.HTTP.Referer, x.HTTP.Status, at(x.Timestamp)
		e.request(x.HTTP.Method + " " + x.HTTP.URL)
		return e.done(x.HTTP.From)
	case a.RequestURI != "" && a.HTTPMethod != "":
		e.request(a.HTTPMethod + " " + a.RequestURI)
		if q := strings.TrimPrefix(dash(a.RequestQuery), "?"); q != "" && !strings.Contains(e.URI, "?") {
			e.URI += "?" + q
		}
		for _, h := range []string{a.OriginalHost, a.HostName, a.Host} {
			if e.Host == "" {
				e.Host = dash(h)
			}
		}
		e.Agent, e.Referer, e.Time, e.Status = dash(a.UserAgent), dash(a.Referer), at(x.Time), number(a.HTTPStatus)+number(a.HTTPStatusCode)
		if a.ClientIP == "" {
			a.ClientIP = a.IP
		}
		return e.done(a.ClientIP)
	case x.CliIP != "" && x.ReqPath != "":
		e.Method, e.URI, e.Host, e.Status, e.Time = x.ReqMethod, "/"+strings.TrimPrefix(x.ReqPath, "/"), x.ReqHost, number(x.StatusCode), at(x.ReqTimeSec)
		if q := dash(x.QueryStr); q != "" {
			e.URI += "?" + q
		}
		if e.Agent = x.UA; strings.Contains(e.Agent, "%20") {
			e.Agent, _ = url.PathUnescape(e.Agent)
		}
		return e.done(x.CliIP)
	case x.KongIP != "" && x.Request.URI != "" && x.Response.Status != 0:
		head := func(name string) string { s, _ := x.Request.Headers[name].(string); return s }
		e.Method, e.URI, e.Host, e.Agent, e.Referer, e.Status, e.Time = x.Request.Method, x.Request.URI, head("host"), head("user-agent"), head("referer"), x.Response.Status, time.UnixMilli(int64(x.Started))
		return e.done(x.KongIP)
	case x.Path != "" && x.Method != "" && x.Code != nil:
		e.Method, e.URI, e.Host, e.Agent, e.Status, e.Time = x.Method, x.Path, dash(x.Authority), dash(x.EAgent), number(x.Code), at(x.Start)
		from := x.Remote
		if f := dash(x.Forwarded); f != "" {
			from = strings.TrimSpace(f[strings.LastIndexByte(f, ',')+1:])
		}
		return e.done(from)
	}
	return e, false
}

// More services that write failed logins into the system log.
func init() {
	const ip = `(?P<ip>[0-9a-fA-F:.]+)`
	services = append(services,
		service{re(`^dropbear$`), re(`^Bad (?:password|PAM password) attempt for '(?P<user>.*)' from ` + ip + `:\d+$`), Login, "ssh", true},
		service{re(`^dropbear$`), re(`^Login attempt for nonexistent user (?:'(?P<user>.*)' )?from ` + ip + `:\d+$`), Login, "ssh", true},
		service{re(`^exim4?$`), re(`^(?:\S+ )?\w+ authenticator failed for .*?\[` + ip + `\](?::\d+)?(?: I=\S+)?: 535 Incorrect authentication data(?: \(set_id=(?P<user>.*)\))?$`), Login, "mail", true},
		service{re(`^(?:imapd|pop3d|courier\S*)(?:-ssl)?$`), re(`^LOGIN FAILED, (?:method=\w+, )?(?:user=(?P<user>.*), )?ip=\[` + ip + `\](?:, port=\[\d+\])?$`), Login, "mail", true},
		service{re(`^proftpd$`), re(`^\S+ \(\S+\[` + ip + `\]\)(?: -)? USER (?P<user>.*?)(?: \(Login failed\): .{0,80}|: no such user found.*)$`), Login, "ftp", true},
		service{re(`^pure-ftpd$`), re(`^\(\?@` + ip + `\) \[WARNING\] Authentication failed for user \[(?P<user>.*)\]$`), Login, "ftp", true},
		service{re(`^(?:ovpn-|openvpn)\S*$`), re(`^` + ip + `:\d+ TLS Auth Error: Auth Username/Password verification failed for peer$`), Login, "vpn", true},
		service{re(`^asterisk$`), re(`^(?:\[.{0,40}\] )?NOTICE\S*:? \S+: Registration from '(?P<user>.*)' failed for '` + ip + `(?::\d+)?' - (?:Wrong password|No matching peer found|Username/auth name mismatch|Device does not match ACL)$`), Login, "sip", true},
		service{re(`^(?:gitea|forgejo)$`), re(`^.{0,80}?Failed authentication attempt for (?P<user>\S*) from ` + ip + `(?::\d+)?(?:: .{0,200})?$`), Login, "git", true},
		service{re(`^(?:pvedaemon|pveproxy)$`), re(`^authentication failure; rhost=` + ip + ` user=(?P<user>.*) msg=.{0,200}$`), Login, "proxmox", true},
		service{re(`^webmin$`), re(`^(?:Invalid login as|Non-existent login as) (?P<user>.*) from ` + ip + `$`), Login, "webmin", true},
		service{re(`^phpMyAdmin$`), re(`^user denied: (?P<user>.*) \([\w-]+\) from ` + ip + `$`), Login, "phpmyadmin", true},
		service{re(`^wordpress(?:\([\w.:-]+\))?$`), re(`^(?:Authentication (?:failure|attempt) for (?:unknown user )?(?P<user>.*)|XML-RPC authentication (?:failure|attempt)(?: for .*)?) from ` + ip + `$`), Login, "wordpress", true},
		service{re(`^vaultwarden$`), re(`^.{0,120}?Username or password is incorrect\. Try again\. IP: ` + ip + `\. Username: (?P<user>.*)\.$`), Login, "vaultwarden", true},
	)
}

// Firewalls that do not write like Linux. The patterns hold only where the device
// itself begins to write: a visitor can put the same words into an address or a
// user name, and must not get somebody else blocked with them.
const deviceHead = `^(?:<\d{1,3}>)?(?:\d+: )?(?:\*?\w{3} [ \d]\d (?:\d{4} )?\d\d:\d\d:\d\d(?:\.\d+)?(?: [\w.-]+)? ?|\d{4}-\d\d-\d\dT\S+ [\w.-]+ )?`

var (
	rePF    = re(`^\d*,\d*,[^,]*,\d+,[^,]+,match,block,in,(?:4,[^,]*,[^,]*,\d+,\d+,\d+,\w+|6,[^,]*,[^,]*,\d+,\w+),(?:6,tcp|tcp,6),\d+,([0-9a-fA-F:.]+),[0-9a-fA-F:.]+,\d+,(\d+),`)
	reASA   = re(deviceHead + `:? ?%(?:ASA|FTD)-\d-106(?:023: Deny tcp src [^:]+:([0-9a-fA-F:.]+)/\d+(?:\(.*?\))? dst [^:]+:[0-9a-fA-F:.]+/(\d+)|001: Inbound TCP connection denied from ([0-9a-fA-F:.]+)/\d+ to [0-9a-fA-F:.]+/(\d+))`)
	reForti = re(deviceHead + `date=\S+ time=\S+ .*?\btype="?traffic"? .*?\bsrcip=([0-9a-fA-F:.]+) .*?\bdstport=(\d+) .*?\baction="?deny"?`)
)

func parseFirewall(line string) (e Event, ok bool) {
	from, port := "", ""
	switch {
	case strings.Contains(line, "-106"):
		if m := reASA.FindStringSubmatch(line); m != nil {
			from, port = m[1]+m[3], m[2]+m[4]
		}
	case strings.Contains(line, "srcip="):
		if m := reForti.FindStringSubmatch(line); m != nil {
			from, port = m[1], m[2]
		}
	}
	return knocked(from, port)
}

func knocked(from, port string) (e Event, ok bool) {
	if from == "" {
		return e, false
	}
	e.Kind, e.Service, e.Failed = Knock, "firewall", true
	e.Port, _ = strconv.Atoi(port)
	e.IP, ok = address(from)
	return e, ok
}
