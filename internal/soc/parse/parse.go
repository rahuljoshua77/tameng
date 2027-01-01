// Package parse turns what other programs have written into normalised events.
//
// A log line is hostile input: parts of it were chosen by whoever is being
// watched. Patterns are therefore anchored where the program itself writes, use
// RE2 only, and a line that fits nothing is kept as a plain event instead of
// being dropped, so that nobody can hide by breaking a format.
package parse

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata" // a container has no files with time zones

	"github.com/rahuljoshua77/tameng/internal/soc/event"
)

// Input is one record as it was delivered.
type Input struct {
	Format   string    // name of a decoder, or empty to recognise it
	Data     string    // a line or a JSON document
	Host     string    // the machine it was read on, when the line does not say
	File     string    // where it was read
	Received time.Time // for dates without a year
	Zone     *time.Location
	Live     bool // it was sent at the moment it was written, as syslog does

	depth int // how many wrappers were taken off, such as a container log

	parsed bool // Data was looked at as JSON
	json   object
}

// object returns Data as a JSON object. Without a named format a dozen decoders
// ask, and the record is read once for all of them.
func (in *Input) object() (object, bool) {
	if !in.parsed {
		in.parsed = true
		if o, ok := parseObject(in.Data); ok {
			in.json = o
		}
	}
	return in.json, in.json != nil
}

// within prepares the reading of a record that was found inside another one. It
// returns nothing when there is nothing in it, or when somebody has wrapped it
// more often than any real program does.
func (in *Input) within(data string) (Input, bool) {
	x := *in
	x.Data, x.depth = strings.TrimSpace(data), in.depth+1
	x.parsed, x.json = false, nil
	return x, x.Data != "" && x.depth <= 3
}

// Decoder reads one format. It returns false when the record is not of its
// kind, and an error when it is but cannot be used.
type Decoder func(in *Input) (*event.Event, bool, error)

type entry struct {
	name  string
	about string
	read  Decoder
	auto  bool // tried when no format was named
}

var decoders []entry

// The order matters for records without a named format: from the most to the
// least specific. Decoders call each other for wrapped formats, which is why the
// list is filled here.
func init() {
	decoders = []entry{
		{"suricata", "Suricata EVE JSON", suricata, true},
		{"zeek", "Zeek logs in JSON format", zeek, true},
		{"falco", "Falco alerts in JSON format", falco, true},
		{"kubernetes-audit", "Kubernetes API server audit log", kubernetes, true},
		{"cloudtrail", "AWS CloudTrail records", cloudtrail, true},
		{"github-audit", "GitHub audit log of an organisation or enterprise", github, true},
		{"azure", "Azure activity log, Microsoft Entra sign-ins and directory changes", azure, true},
		{"okta", "Okta System Log", okta, true},
		{"keycloak", "Keycloak events and admin events: the log listener, the JSON log and the Admin REST API", keycloak, true},
		{"google-workspace", "Google Workspace activities", workspace, true},
		{"gcp-audit", "Google Cloud audit logs, as exported by Cloud Logging", gcpAudit, true},
		{"osquery", "osquery results, differential and snapshot", osquery, true},
		{"docker-events", "Docker engine events (docker events --format json)", dockerEvent, true},
		{"docker-log", "Docker json-file container logs", dockerLog, true},
		{"windows", "Windows events as XML (wevtutil) or JSON (Winlogbeat, NXLog, Get-WinEvent)", windows, true},
		// Only when the one who delivers says so: the text of these records was
		// made by Tameng itself, and nobody else may pretend that.
		{"tameng-gateway", "Decisions of the Tameng gateway", gateway, false},
		{"tameng-agent", "Observations of the Tameng agent", agentRecord, false},
		{"auditd", "Linux audit records", auditd, true},
		{"web-access", "Access logs of nginx, Apache, Caddy, Traefik, HAProxy, Envoy, Istio, Kong and IIS, and of Cloudflare, CloudFront, Akamai and the load balancers of AWS, Azure and Google Cloud", access, true},
		{"nginx-error", "Error log of nginx", nginxError, true},
		{"apache-error", "Error log of Apache 2.4", apacheError, true},
		{"postgresql", "PostgreSQL server log", postgres, true},
		{"mysql", "MySQL and MariaDB error log", mysql, true},
		{"syslog", "System log lines: SSH, sudo, su, cron, accounts, PAM, mail, firewall and others", syslog, true},
		{"json", "Any JSON object; names that follow the Elastic Common Schema are understood", generic, true},
		{"text", "Any text", text, true},
	}
}

// Format describes a decoder for the documentation and the dashboard.
type Format struct {
	Name  string `json:"name"`
	About string `json:"about"`
}

// Formats lists the built-in decoders.
func Formats() []Format {
	out := make([]Format, 0, len(decoders))
	for _, d := range decoders {
		out = append(out, Format{d.name, d.about})
	}
	return out
}

// Known reports whether a format exists.
func Known(name string) bool {
	for i := range decoders {
		if decoders[i].name == name {
			return true
		}
	}
	return name == "" || name == "auto"
}

var (
	reOffset = re(`^([+-])(\d\d):?(\d\d)$`)
	zones    sync.Map // name -> *time.Location
)

// Zone reads the name of a time zone, such as Asia/Jakarta or +07:00. Nothing
// means that it is not known.
func Zone(name string) (*time.Location, error) {
	if name == "" {
		return nil, nil
	}
	if z, ok := zones.Load(name); ok {
		return z.(*time.Location), nil
	}
	var z *time.Location
	if m := reOffset.FindStringSubmatch(name); m != nil {
		h, _ := strconv.Atoi(m[2])
		min, _ := strconv.Atoi(m[3])
		if h <= 14 && min < 60 {
			z = time.FixedZone(name, map[string]int{"+": 1, "-": -1}[m[1]]*(h*3600+min*60))
		}
	} else if name != "Local" {
		z, _ = time.LoadLocation(name)
	}
	if z == nil {
		return nil, fmt.Errorf("%q is not a time zone such as Asia/Jakarta or +07:00", event.Clip(name, 40))
	}
	zones.Store(name, z)
	return z, nil
}

// nearest corrects a time without a zone that has just been sent. The zone of
// the sender is the one in which the message is about as old as its arrival.
func nearest(t, received time.Time) time.Time {
	if off := received.Sub(t).Round(30 * time.Minute); off.Abs() <= 14*time.Hour {
		return t.Add(off)
	}
	return t
}

// Set is the built-in decoders together with those that an operator wrote.
type Set struct{ custom []*Custom }

// Own may stand before the name of a decoder that an operator wrote. An agent
// does not know those of the server, so there it is needed.
const Own = "custom:"

// NewSet prepares the decoders of an operator, which are tried first.
func NewSet(custom []*Custom) *Set { return &Set{custom: custom} }

var errEmpty = errors.New("the record is empty")

// Decode turns a record into an event. The caller finishes it with
// event.Finish.
func (s *Set) Decode(in Input) (*event.Event, error) {
	in.Data = strings.TrimSpace(strings.TrimPrefix(in.Data, "\uFEFF"))
	if in.Data == "" {
		return nil, errEmpty
	}
	if len(in.Data) > event.MaxBytes {
		return nil, fmt.Errorf("the record has %d bytes, more than %d", len(in.Data), event.MaxBytes)
	}
	in.Format = strings.TrimPrefix(in.Format, Own)
	if in.Zone == nil {
		in.Zone = time.UTC
	}
	if in.Received.IsZero() {
		in.Received = time.Now()
	}
	done := func(e *event.Event) *event.Event {
		if e.Host == "" {
			e.Host = in.Host
		}
		if in.File != "" {
			e.Set("log.file.path", in.File)
		}
		return e
	}
	if in.Format != "" && in.Format != "auto" {
		for _, c := range s.custom {
			if c.Name == in.Format {
				e, ok := c.read(&in)
				if !ok {
					return nil, fmt.Errorf("the record does not fit the decoder %s", c.Name)
				}
				return done(e), nil
			}
		}
		for i := range decoders {
			if decoders[i].name == in.Format {
				e, ok, err := decoders[i].read(&in)
				if err != nil {
					return nil, err
				}
				if !ok {
					return nil, fmt.Errorf("the record is not in the format %s", in.Format)
				}
				return done(e), nil
			}
		}
		return nil, fmt.Errorf("there is no decoder called %s", in.Format)
	}
	for _, c := range s.custom {
		if c.Auto {
			if e, ok := c.read(&in); ok {
				return done(e), nil
			}
		}
	}
	for i := range decoders {
		if !decoders[i].auto {
			continue
		}
		if e, ok, err := decoders[i].read(&in); err != nil {
			return nil, fmt.Errorf("%s: %w", decoders[i].name, err)
		} else if ok {
			return done(e), nil
		}
	}
	return nil, errors.New("no decoder understands the record")
}

// --- helpers for structured records

// object is a JSON object read with exact numbers.
type object map[string]any

func parseObject(s string) (object, bool) {
	if len(s) < 2 || s[0] != '{' {
		return nil, false
	}
	d := json.NewDecoder(strings.NewReader(s))
	d.UseNumber()
	var o object
	if d.Decode(&o) != nil {
		return nil, false
	}
	return o, true
}

// at follows a path such as "alert.signature".
func (o object) at(path string) any {
	var v any = map[string]any(o)
	for _, k := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

func (o object) str(path string) string { return scalar(o.at(path)) }
func (o object) has(path string) bool   { return o.at(path) != nil }

// scalar writes a JSON value as text; lists become comma-separated.
func scalar(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case string:
		return v
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	case []any:
		parts := make([]string, 0, len(v))
		for _, x := range v {
			if s := scalar(x); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ", ")
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// flatten writes nested objects as dotted names, at most limit of them.
func flatten(e *event.Event, prefix string, v any, limit int) {
	m, ok := v.(map[string]any)
	if !ok {
		if len(e.Fields) < limit {
			e.Set(prefix, scalar(v))
		}
		return
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if len(e.Fields) >= limit {
			return
		}
		full := k
		if prefix != "" {
			full = prefix + "." + k
		}
		// A name that is not allowed would make Finish refuse the whole event,
		// and whoever chooses the names could hide it that way. It also ends the
		// descent into a deeply nested value.
		if full != "" && len(full) <= event.MaxName {
			flatten(e, full, m[k], limit)
		}
	}
}

// copyTo fills fields of the event from paths of the record.
func (o object) copyTo(e *event.Event, pairs ...string) {
	for i := 0; i+1 < len(pairs); i += 2 {
		if e.Fields[pairs[i]] == "" {
			e.Set(pairs[i], o.str(pairs[i+1]))
		}
	}
}

// when reads the usual ways to write a time.
func when(s string, zone *time.Location) time.Time {
	if s == "" {
		return time.Time{}
	}
	for _, f := range [...]string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999-0700", "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05.999999999 -0700", "2006-01-02 15:04:05.999999999", "2006/01/02 15:04:05"} {
		if t, err := time.ParseInLocation(f, s, zone); err == nil {
			return t
		}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f > 0 {
		switch { // seconds, milliseconds, microseconds, nanoseconds
		case f < 1e11:
			return time.UnixMicro(int64(f * 1e6))
		case f < 1e14:
			return time.UnixMilli(int64(f))
		case f < 1e17:
			return time.UnixMicro(int64(f))
		default:
			return time.Unix(0, int64(f))
		}
	}
	return time.Time{}
}

// base returns the last part of a path of any operating system.
func base(path string) string {
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		return path[i+1:]
	}
	return path
}

func outcome(ok bool) string {
	if ok {
		return "success"
	}
	return "failure"
}
