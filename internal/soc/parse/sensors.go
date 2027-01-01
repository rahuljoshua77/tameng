package parse

import (
	"path"
	"slices"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
)

// severityWord turns the numbers of Suricata into words.
var suricataSeverity = map[string]string{"1": "high", "2": "medium", "3": "low", "4": "informational"}

func suricata(in *Input) (*event.Event, bool, error) {
	o, ok := in.object()
	if !ok || !o.has("event_type") || !(o.has("flow_id") || o.has("src_ip") || o.has("stats")) {
		return nil, false, nil
	}
	kind := o.str("event_type")
	e := &event.Event{Time: when(o.str("timestamp"), in.Zone), Host: o.str("host"), Dataset: "suricata." + kind, Category: event.Network, Action: kind, Message: in.Data, Log: event.Log{Product: "suricata", Service: kind}}
	o.copyTo(e, "source.ip", "src_ip", "source.port", "src_port", "destination.ip", "dest_ip", "destination.port", "dest_port",
		"network.transport", "proto", "network.protocol", "app_proto", "network.community_id", "community_id", "suricata.flow_id", "flow_id", "observer.ingress.interface.name", "in_iface")
	lower(e, "network.transport")
	switch kind {
	case "alert":
		e.Category = event.Intrusion
		o.copyTo(e, "rule.name", "alert.signature", "rule.id", "alert.signature_id", "rule.category", "alert.category", "event.severity", "alert.severity", "threat.technique.id", "alert.metadata.mitre_technique_id")
		e.Set("event.severity_name", suricataSeverity[o.str("alert.severity")])
		e.Action = "alert"
		if o.str("alert.action") == "blocked" {
			e.Outcome = "failure"
			e.Set("event.blocked", "true")
		}
	case "dns":
		e.Log.Category = "dns"
		o.copyTo(e, "dns.question.name", "dns.rrname", "dns.question.type", "dns.rrtype", "dns.response_code", "dns.rcode")
		if q, ok := o.at("dns.queries").([]any); ok && len(q) > 0 { // version 3
			if m, ok := q[0].(map[string]any); ok {
				e.Set("dns.question.name", scalar(m["rrname"]))
				e.Set("dns.question.type", scalar(m["rrtype"]))
			}
		}
	case "http":
		e.Log.Category = "proxy"
		o.copyTo(e, "http.request.method", "http.http_method", "http.response.status_code", "http.status", "user_agent.original", "http.http_user_agent")
		setURL(e, o.str("http.url"))
		o.copyTo(e, "url.domain", "http.hostname")
	case "tls":
		o.copyTo(e, "tls.client.server_name", "tls.sni", "tls.server.subject", "tls.subject", "tls.server.issuer", "tls.issuerdn", "tls.version", "tls.version", "tls.client.ja3", "tls.ja3.hash", "tls.client.ja4", "tls.ja4")
	case "flow":
		o.copyTo(e, "source.bytes", "flow.bytes_toserver", "destination.bytes", "flow.bytes_toclient", "source.packets", "flow.pkts_toserver", "destination.packets", "flow.pkts_toclient", "event.reason", "flow.reason")
		e.Log.Category = "firewall"
		e.Action = "connection"
	case "fileinfo":
		e.Category = event.File
		o.copyTo(e, "file.name", "fileinfo.filename", "file.size", "fileinfo.size", "file.hash.sha256", "fileinfo.sha256", "file.hash.md5", "fileinfo.md5", "file.hash.sha1", "fileinfo.sha1")
	case "ssh":
		o.copyTo(e, "ssh.client", "ssh.client.software_version", "ssh.server", "ssh.server.software_version")
	case "stats":
		e.Category = event.Host
		o.copyTo(e, "suricata.capture.packets", "stats.capture.kernel_packets", "suricata.capture.drops", "stats.capture.kernel_drops")
	}
	return e, true, nil
}

func lower(e *event.Event, field string) {
	if v := e.Fields[field]; v != "" {
		e.Fields[field] = strings.ToLower(v)
	}
}

// zeek reads Zeek's JSON logs. Without the _path that the json-streaming
// package adds, the log is recognised by its fields.
func zeek(in *Input) (*event.Event, bool, error) {
	o, ok := in.object()
	if !ok || !o.has("ts") {
		return nil, false, nil
	}
	path := scalar(o["_path"])
	if path == "" {
		switch {
		case o["conn_state"] != nil:
			path = "conn"
		case o["note"] != nil && o["msg"] != nil:
			path = "notice"
		case o["qtype_name"] != nil || o["rcode_name"] != nil:
			path = "dns"
		case o["status_code"] != nil && o["host"] != nil:
			path = "http"
		case o["auth_attempts"] != nil || o["auth_success"] != nil:
			path = "ssh"
		default:
			if o["uid"] == nil || o["id.orig_h"] == nil {
				return nil, false, nil
			}
			path = "other"
		}
	}
	get := func(k string) string { return scalar(o[k]) } // names contain dots
	e := &event.Event{Time: when(get("ts"), in.Zone), Dataset: "zeek." + path, Category: event.Network, Action: path, Message: in.Data, Log: event.Log{Product: "zeek", Service: path}}
	put := func(pairs ...string) {
		for i := 0; i < len(pairs); i += 2 {
			e.Set(pairs[i], get(pairs[i+1]))
		}
	}
	put("source.ip", "id.orig_h", "source.port", "id.orig_p", "destination.ip", "id.resp_h", "destination.port", "id.resp_p", "zeek.uid", "uid", "network.transport", "proto", "network.community_id", "community_id", "network.protocol", "service")
	switch path {
	case "conn":
		put("event.duration_seconds", "duration", "source.bytes", "orig_bytes", "destination.bytes", "resp_bytes", "zeek.conn_state", "conn_state", "source.packets", "orig_pkts", "destination.packets", "resp_pkts")
		e.Action, e.Log.Category = "connection", "firewall"
		// S0, REJ and the reset states mean that no connection came about.
		switch get("conn_state") {
		case "S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR":
			e.Outcome = "failure"
		default:
			e.Outcome = "success"
		}
	case "dns":
		put("dns.question.name", "query", "dns.question.type", "qtype_name", "dns.response_code", "rcode_name", "dns.answers", "answers")
		e.Log.Category = "dns"
	case "http":
		put("http.request.method", "method", "http.response.status_code", "status_code", "user_agent.original", "user_agent", "http.request.referrer", "referrer")
		setURL(e, get("uri"))
		put("url.domain", "host")
		e.Log.Category = "proxy"
	case "ssh":
		put("ssh.client", "client", "ssh.server", "server", "event.attempts", "auth_attempts")
		e.Category, e.Action, e.Log.Category = event.Authentication, "login", "authentication"
		if v := get("auth_success"); v != "" {
			e.Outcome = outcome(v == "true")
		} else {
			e.Category = event.Network
		}
	case "ssl":
		put("tls.client.server_name", "server_name", "tls.version", "version", "tls.server.subject", "subject", "tls.server.issuer", "issuer", "tls.client.ja3", "ja3", "tls.validation_status", "validation_status")
	case "files":
		e.Category = event.File
		put("file.name", "filename", "file.mime_type", "mime_type", "file.hash.sha256", "sha256", "file.hash.sha1", "sha1", "file.hash.md5", "md5", "file.size", "total_bytes")
	case "notice", "weird":
		e.Category, e.Action = event.Intrusion, "alert"
		put("rule.name", "note", "event.reason", "msg", "zeek.sub", "sub", "source.ip", "src", "destination.ip", "dst", "destination.port", "p")
		if path == "weird" {
			put("rule.name", "name")
		}
	}
	return e, true, nil
}

func falco(in *Input) (*event.Event, bool, error) {
	o, ok := in.object()
	if !ok || !o.has("rule") || !o.has("priority") || !(o.has("output_fields") || o.has("output")) {
		return nil, false, nil
	}
	e := &event.Event{Time: when(o.str("time"), in.Zone), Host: o.str("hostname"), Dataset: "falco.alert", Category: event.Intrusion, Action: "alert", Message: o.str("output"), Log: event.Log{Product: "falco", Service: o.str("source")}}
	o.copyTo(e, "rule.name", "rule", "event.severity_name", "priority", "rule.tags", "tags")
	lower(e, "event.severity_name")
	f, _ := o["output_fields"].(map[string]any)
	for _, p := range [][2]string{
		{"process.name", "proc.name"}, {"process.command_line", "proc.cmdline"}, {"process.executable", "proc.exepath"}, {"process.pid", "proc.pid"}, {"process.parent.name", "proc.pname"},
		{"user.name", "user.name"}, {"user.id", "user.uid"}, {"file.path", "fd.name"}, {"source.ip", "fd.cip"}, {"destination.ip", "fd.sip"}, {"destination.port", "fd.sport"},
		{"container.id", "container.id"}, {"container.name", "container.name"}, {"container.image.name", "container.image.repository"},
		{"kubernetes.namespace", "k8s.ns.name"}, {"kubernetes.pod.name", "k8s.pod.name"}, {"kubernetes.user.name", "ka.user.name"},
	} {
		e.Set(p[0], scalar(f[p[1]]))
	}
	return e, true, nil
}

// --- containers and cloud

// The directories of the machine that the rule kubernetes-privileged-pod names.
var opensMachine = []string{"/", "/etc", "/root", "/var/run/docker.sock", "/run/containerd/containerd.sock", "/var/lib/kubelet", "/proc"}

func kubernetes(in *Input) (*event.Event, bool, error) {
	o, ok := in.object()
	if !ok || !strings.HasPrefix(o.str("apiVersion"), "audit.k8s.io/") || o.str("kind") != "Event" {
		return nil, false, nil
	}
	e := &event.Event{Time: when(o.str("requestReceivedTimestamp"), in.Zone), Dataset: "kubernetes.audit", Category: event.Container, Action: o.str("verb"), Message: in.Data, Log: event.Log{Category: "application", Product: "kubernetes", Service: "audit"}}
	if e.Time.IsZero() {
		e.Time = when(o.str("stageTimestamp"), in.Zone)
	}
	o.copyTo(e, "user.name", "user.username", "user.groups", "user.groups", "source.ip", "sourceIPs", "user_agent.original", "userAgent",
		"kubernetes.verb", "verb", "kubernetes.resource", "objectRef.resource", "kubernetes.subresource", "objectRef.subresource", "kubernetes.namespace", "objectRef.namespace", "kubernetes.name", "objectRef.name",
		"kubernetes.stage", "stage", "http.response.status_code", "responseStatus.code", "url.original", "requestURI", "kubernetes.impersonated_user", "impersonatedUser.username", "kubernetes.decision", "annotations.authorization.k8s.io/decision")
	if a, ok := o["annotations"].(map[string]any); ok {
		e.Set("kubernetes.decision", scalar(a["authorization.k8s.io/decision"]))
	}
	if ips, ok := o["sourceIPs"].([]any); ok && len(ips) > 0 {
		e.Fields["source.ip"] = scalar(ips[0])
	}
	if code := e.Int("http.response.status_code"); code > 0 {
		e.Outcome = outcome(code < 400)
	}
	// What a pod asks for, as far as attackers use it.
	if spec, ok := o.at("requestObject.spec").(map[string]any); ok {
		s := object(spec)
		for _, at := range []string{"template.spec", "jobTemplate.spec.template.spec"} { // deployments and the like, and cron jobs
			if t, ok := s.at(at).(map[string]any); ok {
				s = object(t)
				break
			}
		}
		for _, k := range []string{"hostNetwork", "hostPID", "hostIPC"} {
			if s.str(k) == "true" {
				e.Set("kubernetes.pod."+k, "true")
			}
		}
		if v, ok := s["volumes"].([]any); ok {
			for _, x := range v {
				m, ok := x.(map[string]any)
				if !ok {
					continue
				}
				// A harmless volume must not hide one that opens the machine.
				if p := object(m).str("hostPath.path"); p != "" && !slices.Contains(opensMachine, e.Get("kubernetes.pod.host_path")) {
					e.Set("kubernetes.pod.host_path", path.Clean(p))
				}
			}
		}
		if v, ok := s["containers"].([]any); ok {
			for _, x := range v {
				if m, ok := x.(map[string]any); ok {
					c := object(m)
					if c.str("securityContext.privileged") == "true" {
						e.Set("kubernetes.pod.privileged", "true")
					}
					e.Set("container.image.name", c.str("image"))
				}
			}
		}
		for _, k := range []string{"initContainers", "ephemeralContainers"} { // they can be privileged as well
			v, _ := s[k].([]any)
			for _, x := range v {
				if m, ok := x.(map[string]any); ok && object(m).str("securityContext.privileged") == "true" {
					e.Set("kubernetes.pod.privileged", "true")
				}
			}
		}
	}
	if r := o.str("requestObject.roleRef.name"); r != "" {
		e.Set("kubernetes.role", r)
		if s, ok := o.at("requestObject.subjects").([]any); ok && len(s) > 0 {
			if m, ok := s[0].(map[string]any); ok {
				e.Set("user.target.name", scalar(m["name"]))
			}
		}
	}
	return e, true, nil
}

func cloudtrail(in *Input) (*event.Event, bool, error) {
	o, ok := in.object()
	if !ok || !o.has("eventSource") || !o.has("eventName") || !o.has("awsRegion") {
		return nil, false, nil
	}
	e := &event.Event{Time: when(o.str("eventTime"), in.Zone), Dataset: "aws.cloudtrail", Category: event.Configuration, Action: o.str("eventName"), Outcome: outcome(!o.has("errorCode")), Message: in.Data, Log: event.Log{Product: "aws", Service: "cloudtrail"}}
	o.copyTo(e, "eventName", "eventName", "eventSource", "eventSource", "errorCode", "errorCode", "cloud.region", "awsRegion", "cloud.account.id", "recipientAccountId", "user.name", "userIdentity.userName", "user.arn", "userIdentity.arn", "user.type", "userIdentity.type",
		"user_agent.original", "userAgent", "event.reason", "errorMessage", "aws.mfa", "additionalEventData.MFAUsed")
	if ip := event.Address(o.str("sourceIPAddress")); ip != "" {
		e.Set("source.ip", ip)
	} else {
		e.Set("source.domain", o.str("sourceIPAddress"))
	}
	if e.Get("user.name") == "" && o.str("userIdentity.type") == "Root" {
		e.Set("user.name", "root")
	}
	if o.str("eventName") == "ConsoleLogin" {
		e.Category, e.Action, e.Log.Category = event.Authentication, "login", "authentication"
		e.Outcome = strings.ToLower(o.str("responseElements.ConsoleLogin"))
	}
	if p, ok := o["requestParameters"].(map[string]any); ok {
		flatten(e, "requestParameters", p, 80)
	}
	return e, true, nil
}

func dockerEvent(in *Input) (*event.Event, bool, error) {
	o, ok := in.object()
	if !ok || !o.has("Type") || !o.has("Action") || !(o.has("Actor") || o.has("timeNano")) {
		return nil, false, nil
	}
	action, command, _ := strings.Cut(o.str("Action"), ": ")
	e := &event.Event{Time: when(o.str("timeNano"), in.Zone), Dataset: "docker.events", Category: event.Container, Action: action, Message: in.Data, Log: event.Log{Product: "docker", Service: "events"}}
	e.Set("container.runtime", "docker")
	e.Set("docker.type", o.str("Type"))
	e.Set("process.command_line", command)
	o.copyTo(e, "container.id", "Actor.ID", "container.name", "Actor.Attributes.name", "container.image.name", "Actor.Attributes.image", "process.exit_code", "Actor.Attributes.exitCode")
	return e, true, nil
}

// inside belongs to a record that was found within another one. A program in a
// container can write whatever it likes, also the name of another machine, so
// the machine is the one that has delivered the outer record.
func inside(e *event.Event, host string) {
	if host == "" || e.Host == host {
		return
	}
	e.Set("event.claimed_host", e.Host)
	e.Host = host
}

func dockerLog(in *Input) (*event.Event, bool, error) {
	o, ok := in.object()
	if !ok || !o.has("log") || !o.has("stream") || !o.has("time") {
		return nil, false, nil
	}
	line := strings.TrimRight(o.str("log"), "\r\n")
	at := when(o.str("time"), in.Zone)
	// What the program inside has written may be a format of its own.
	inner, some := in.within(line)
	for _, d := range decoders {
		if !some {
			break
		}
		if d.name == "docker-log" || d.name == "json" || d.name == "text" || !d.auto {
			continue
		}
		if e, ok, err := d.read(&inner); ok && err == nil {
			if e.Time.IsZero() {
				e.Time = at
			}
			inside(e, in.Host)
			e.Set("container.runtime", "docker")
			e.Set("container.id", containerOf(in.File))
			return e, true, nil
		}
	}
	e := &event.Event{Time: at, Dataset: "docker.log", Category: event.Other, Message: line, Log: event.Log{Product: "docker", Service: "container"}}
	e.Set("container.runtime", "docker")
	e.Set("container.id", containerOf(in.File))
	e.Set("log.stream", o.str("stream"))
	return e, true, nil
}

// containerOf reads the identifier out of /var/lib/docker/containers/ID/ID-json.log.
func containerOf(file string) string {
	name := base(file)
	if id, ok := strings.CutSuffix(name, "-json.log"); ok && len(id) >= 12 {
		return id
	}
	return ""
}

func osquery(in *Input) (*event.Event, bool, error) {
	o, ok := in.object()
	if !ok || !o.has("name") || !o.has("hostIdentifier") || !(o.has("columns") || o.has("snapshot")) {
		return nil, false, nil
	}
	e := &event.Event{Time: when(o.str("unixTime"), in.Zone), Host: o.str("hostIdentifier"), Dataset: "osquery.result", Category: event.Host, Action: o.str("action"), Message: in.Data, Log: event.Log{Product: "osquery", Service: o.str("name")}}
	e.Set("osquery.name", o.str("name"))
	flatten(e, "osquery", o["columns"], 100)
	for _, p := range [][2]string{{"process.pid", "pid"}, {"process.executable", "path"}, {"process.command_line", "cmdline"}, {"process.name", "name"}, {"user.name", "username"}, {"destination.ip", "remote_address"}, {"destination.port", "remote_port"}, {"file.path", "target_path"}, {"file.hash.sha256", "sha256"}} {
		e.Set(p[0], o.str("columns."+p[1]))
	}
	switch n := o.str("name"); {
	case strings.Contains(n, "process_events"), strings.Contains(n, "processes"):
		e.Category, e.Log.Category = event.Process, "process_creation"
		if o.str("action") == "added" {
			e.Action = "start"
		}
	case strings.Contains(n, "file_events"):
		e.Category, e.Log.Category = event.File, "file_event"
	case strings.Contains(n, "socket_events"):
		e.Category, e.Log.Category = event.Network, "network_connection"
	}
	return e, true, nil
}

// --- Tameng itself

func gateway(in *Input) (*event.Event, bool, error) {
	o, ok := in.object()
	if !ok || o.str("tameng") != "gateway" {
		return nil, false, nil
	}
	e := &event.Event{Time: when(o.str("time"), in.Zone), Dataset: "tameng.gateway", Category: event.Web, Action: "request", Message: in.Data, Log: event.Log{Category: "webserver", Product: "tameng"}}
	o.copyTo(e, "source.ip", "ip", "http.request.method", "method", "http.response.status_code", "status", "user_agent.original", "agent", "user.name", "account",
		"web.attack.method", "attack", "web.attack.rule", "rule", "web.attack.confidence", "confidence", "web.attack.evidence", "evidence", "event.reference", "reference", "tameng.decision", "decision")
	setURL(e, o.str("url"))
	o.copyTo(e, "url.domain", "host")
	e.Outcome = outcome(e.Int("http.response.status_code") < 400)
	if d := o.str("decision"); d == "refuse" || d == "block" {
		e.Outcome = "failure"
		e.Set("event.blocked", "true")
	}
	return e, true, nil
}

// agentRecord trusts the field names of the Tameng agent, which writes this
// schema itself.
func agentRecord(in *Input) (*event.Event, bool, error) {
	o, ok := in.object()
	if !ok || o.str("tameng") != "agent" {
		return nil, false, nil
	}
	e := &event.Event{Time: when(o.str("time"), in.Zone), Dataset: o.str("dataset"), Category: o.str("category"), Action: o.str("action"), Outcome: o.str("outcome"), Message: o.str("message"), Log: event.Log{Category: o.str("log.category"), Product: o.str("log.product"), Service: o.str("log.service")}}
	if e.Dataset == "" {
		e.Dataset = "host.agent"
	}
	if f, ok := o["fields"].(map[string]any); ok {
		for k, v := range f {
			e.Set(k, scalar(v))
		}
	}
	// An agent only speaks for its own machine; the server knows its name.
	if e.Host = in.Host; e.Host == "" {
		e.Host = e.Fields["host.name"]
	}
	delete(e.Fields, "host.name")
	if e.Message == "" { // a sentence for people, instead of the JSON
		what := ""
		for _, k := range []string{"process.command_line", "process.executable", "file.path", "container.name", "destination.ip", "user.name"} {
			if what = e.Fields[k]; what != "" {
				break
			}
		}
		e.Message = strings.TrimSpace(e.Category + " " + e.Action + ": " + what)
	}
	return e, true, nil
}

// --- everything else

// generic accepts any JSON object. Names of the Elastic Common Schema and the
// most usual short names are understood.
func generic(in *Input) (*event.Event, bool, error) {
	o, ok := in.object()
	if !ok {
		return nil, false, nil
	}
	e := &event.Event{Dataset: "custom.json", Category: event.Other, Message: in.Data, Log: event.Log{Service: "json"}}
	flatten(e, "", map[string]any(o), 200)
	take := func(dst *string, names ...string) {
		for _, n := range names {
			if v := e.Fields[n]; v != "" && *dst == "" {
				*dst = v
				delete(e.Fields, n)
			}
		}
	}
	at := ""
	take(&at, "@timestamp", "timestamp", "time", "ts", "datetime")
	e.Time = when(at, in.Zone)
	take(&e.Host, "host.name", "hostname", "host")
	take(&e.Category, "event.category", "category")
	if d := e.Fields["event.dataset"]; d != "" {
		e.Dataset = d
		delete(e.Fields, "event.dataset")
	}
	take(&e.Action, "event.action", "action", "event")
	take(&e.Outcome, "event.outcome", "outcome")
	if e.Category == event.Other && e.Fields["event.category"] != "" {
		e.Category = e.Fields["event.category"]
	}
	for _, c := range []*string{&e.Category, &e.Outcome} {
		*c = strings.ToLower(*c)
	}
	var product, service, category string
	take(&product, "log.product", "product")
	take(&service, "log.service", "service.type", "service")
	take(&category, "log.category")
	e.Log = event.Log{Category: category, Product: product, Service: service}
	for to, from := range map[string][]string{
		"source.ip":            {"src_ip", "client_ip", "remote_addr", "ip", "srcip"},
		"destination.ip":       {"dst_ip", "dest_ip", "dstip"},
		"user.name":            {"user", "username", "account"},
		"message":              {"msg"},
		"url.path":             {"path"},
		"http.request.method":  {"method"},
		"process.command_line": {"command_line", "cmdline"},
	} {
		for _, f := range from {
			if v := e.Fields[f]; v != "" && e.Fields[to] == "" {
				e.Set(to, v)
			}
		}
	}
	if e.Category == event.Authentication && e.Log.Category == "" {
		e.Log.Category = "authentication"
	}
	if m := e.Fields["message"]; m != "" {
		e.Message = m
		delete(e.Fields, "message")
	}
	return e, true, nil
}

func text(in *Input) (*event.Event, bool, error) {
	return &event.Event{Time: time.Time{}, Dataset: "custom.text", Category: event.Other, Message: in.Data}, true, nil
}
