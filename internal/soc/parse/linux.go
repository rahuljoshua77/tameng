package parse

import (
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/logs"
	"github.com/rahuljoshua77/tameng/internal/soc/event"
)

func re(s string) *regexp.Regexp { return regexp.MustCompile(s) }

var (
	reAgain = re(`^message repeated (\d{1,6}) times: \[ ?(.*)\]$`)
	// RFC 5424.
	reNew = re(`^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) \S+ (?:-|((?:\[(?:[^\]\\]|\\.)*\])+)) ?(?:\x{FEFF})?(.*)$`)
)

type sysline struct {
	at                            time.Time
	host, program, pid, message   string
	facility, severity, component string
	times                         string // how often the message was repeated
}

var facilities = [...]string{"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"}
var severities = [...]string{"emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug"}

func newLine(s string) []string {
	if s == "" || s[0] != '<' {
		return nil
	}
	return reNew.FindStringSubmatch(s)
}

func again(s string) []string {
	if !strings.HasPrefix(s, "message repeated ") {
		return nil
	}
	return reAgain.FindStringSubmatch(s)
}

type oldLine struct {
	logs.Header
	program, module, pid, message string
}

// readOld reads RFC 3164, and the ISO form that rsyslog and systemd write:
//
//	<date> (\S{1,255}) ([\w./@-]{1,80})(?:\((pam_\w{1,30})\))?(?:\[(\d+)\])?: ?(.*)$
func readOld(s string) (o oldLine, ok bool) {
	if o.Header, ok = logs.ReadHeader(s); !ok || !logs.Short(o.Host, 255) {
		return o, false
	}
	rest := ""
	if o.program, o.pid, rest, ok = logs.ReadProgram(o.Rest, "./@-"); !ok {
		return o, false
	}
	if inner, found := strings.CutPrefix(rest, "(pam_"); found && o.pid == "" {
		n := 0
		for n < len(inner) && (inner[n] == '_' || inner[n] >= '0' && inner[n] <= '9' || inner[n] >= 'a' && inner[n] <= 'z' || inner[n] >= 'A' && inner[n] <= 'Z') {
			n++
		}
		if n == 0 || n > 30 || n == len(inner) || inner[n] != ')' {
			return o, false
		}
		o.module = "pam_" + inner[:n]
		o.pid, rest = logs.ReadNumber(inner[n+1:])
	}
	if o.message, ok = strings.CutPrefix(rest, ":"); !ok || strings.IndexByte(o.message, '\n') >= 0 {
		return o, false
	}
	o.message = strings.TrimPrefix(o.message, " ")
	return o, true
}

func readSyslog(in *Input) (l sysline, ok bool) {
	pri := ""
	if m := newLine(in.Data); m != nil {
		pri, l.at, l.host, l.program, l.pid, l.message = m[1], when(m[2], in.Zone), m[3], m[4], m[5], m[7]
	} else if o, ok := readOld(in.Data); ok {
		pri, l.host, l.program, l.pid, l.message = o.Priority, o.Host, o.program, o.pid, o.message
		if o.module != "" { // how PAM wrote until about 2008
			l.message = o.module + ": " + l.message
		}
		if o.Date[0] >= '0' && o.Date[0] <= '9' {
			l.at = when(o.Date, in.Zone)
		} else if t, err := time.ParseInLocation("Jan _2 15:04:05", o.Date, in.Zone); err == nil {
			// The year is missing. A date that would lie in the future is of last
			// year, except around midnight, when the zone may be another one.
			year := in.Received.In(in.Zone).Year() + 1
			for l.at = t.AddDate(year, 0, 0); l.at.After(in.Received.Add(24 * time.Hour)); {
				year--
				l.at = t.AddDate(year, 0, 0)
			}
			if in.Live {
				l.at = nearest(l.at, in.Received)
			}
		}
	} else {
		return l, false
	}
	if n, err := strconv.Atoi(pri); err == nil && n < len(facilities)*8 {
		l.facility, l.severity = facilities[n/8], severities[n%8]
	}
	if l.host == "-" {
		l.host = ""
	}
	if l.pid == "-" {
		l.pid = ""
	}
	if m := again(l.message); m != nil {
		l.times, l.message = m[1], m[2]
	}
	l.program = base(l.program)
	return l, true
}

// known holds the facts of the programs that were seen, because a line needs a
// look at a few of them and not at all. Senders choose the names, so there is a
// limit.
var known struct {
	sync.RWMutex
	of map[string][]*fact
}

func factsOf(program string) []*fact {
	known.RLock()
	l, ok := known.of[program]
	known.RUnlock()
	if ok {
		return l
	}
	for i := range facts {
		if facts[i].program.MatchString(program) {
			l = append(l, &facts[i])
		}
	}
	known.Lock()
	defer known.Unlock()
	if known.of == nil || len(known.of) >= 1000 {
		known.of = map[string][]*fact{}
	}
	known.of[strings.Clone(program)] = l
	return l
}

// fact is one kind of line that a program writes. Named groups become fields.
type fact struct {
	program  *regexp.Regexp
	message  *regexp.Regexp
	category string
	action   string
	outcome  string
	service  string            // of the Sigma taxonomy
	set      map[string]string // constant fields
}

var sshd = re(`^sshd(?:-session|-auth)?$`)

// names maps the names of groups to fields; Go does not allow dots in them.
var names = map[string]string{
	"user": "user.name", "target": "user.target.name", "ip": "source.ip", "port": "source.port", "method": "event.auth_method",
	"cmd": "process.command_line", "tty": "process.tty", "pwd": "process.working_directory", "uid": "user.id", "gid": "group.id", "group": "group.name",
	"home": "user.home", "shell": "user.shell", "unit": "service.name", "key": "event.key_fingerprint", "reason": "event.reason", "module": "driver.name", "dev": "device.name",
}

var facts = []fact{
	{sshd, re(`^Failed (?P<method>\S{3,40}) for invalid user (?P<user>.*) from (?P<ip>\S+) port (?P<port>\d+)(?: ssh\d?)?(?:: .{0,200})?$`), event.Authentication, "login", "failure", "sshd", map[string]string{"network.protocol": "ssh", "user.unknown": "true"}},
	{sshd, re(`^Failed (?P<method>\S{3,40}) for (?P<user>.*) from (?P<ip>\S+) port (?P<port>\d+)(?: ssh\d?)?(?:: .{0,200})?$`), event.Authentication, "login", "failure", "sshd", map[string]string{"network.protocol": "ssh"}},
	{sshd, re(`^Accepted (?P<method>\S{3,40}) for (?P<user>.*) from (?P<ip>\S+) port (?P<port>\d+)(?: ssh\d?)?(?:: (?P<key>.{0,200}))?$`), event.Authentication, "login", "success", "sshd", map[string]string{"network.protocol": "ssh"}},
	{sshd, re(`^(?:Connection (?:closed|reset) by|Disconnected from) (?:invalid|authenticating) user (?P<user>.*) (?P<ip>\S+) port (?P<port>\d+) \[preauth\]$`), event.Authentication, "login-aborted", "failure", "sshd", map[string]string{"network.protocol": "ssh"}},
	{sshd, re(`^(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port (?P<port>\d+).*$`), event.Authentication, "too-many-attempts", "failure", "sshd", map[string]string{"network.protocol": "ssh"}},
	{sshd, re(`^Received disconnect from (?P<ip>\S+) port (?P<port>\d+):.*$`), event.Network, "disconnect", "", "sshd", nil},
	{sshd, re(`^(?:Unable to negotiate with|Bad protocol version identification .{0,200} from|banner exchange: Connection from) (?P<ip>\S+) port (?P<port>\d+).*$`), event.Network, "protocol-mismatch", "failure", "sshd", nil},

	{re(`^sudo$`), re(`^\s*(?P<user>\S+) : (?:\d+ incorrect password attempts?|(?P<reason>user NOT in sudoers|command not allowed|a password is required|a terminal is required)) ; TTY=(?P<tty>\S+) ; PWD=(?P<pwd>.*?) ; USER=(?P<target>\S+) ; (?:GROUP=\S+ ; )?COMMAND=(?P<cmd>.*)$`), event.Authentication, "privilege-escalation", "failure", "sudo", nil},
	{re(`^sudo$`), re(`^\s*(?P<user>\S+) : (?:TTY=(?P<tty>\S+) ; )?PWD=(?P<pwd>.*?) ; USER=(?P<target>\S+) ; (?:GROUP=\S+ ; )?(?:TSID=\S+ ; )?(?:ENV=.*? ; )?COMMAND=(?P<cmd>.*)$`), event.Process, "privileged-command", "success", "sudo", nil},
	{re(`^su$`), re(`^(?:FAILED SU \(to (?P<target>\S+)\) (?P<user>\S+) on (?P<tty>\S+)|- \S+ (?P<user2>\S+):(?P<target2>\S+))$`), event.Authentication, "privilege-escalation", "failure", "auth", nil},
	{re(`^su$`), re(`^(?:\(to (?P<target>\S+)\) (?P<user>\S+) on (?P<tty>\S+)|\+ \S+ (?P<user2>\S+):(?P<target2>\S+))$`), event.Authentication, "privilege-escalation", "success", "auth", nil},

	{re(`^useradd$`), re(`^new user: name=(?P<target>[^,]+), UID=(?P<uid>\d+), GID=(?P<gid>\d+), home=(?P<home>[^,]*), shell=(?P<shell>[^,]*).*$`), event.Identity, "user-created", "success", "auth", nil},
	{re(`^useradd$|^usermod$`), re(`^add '(?P<target>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'$`), event.Identity, "group-member-added", "success", "auth", nil},
	{re(`^gpasswd$`), re(`^user (?P<target>\S+) added by (?P<user>\S+) to group (?P<group>\S+)$`), event.Identity, "group-member-added", "success", "auth", nil},
	{re(`^userdel$`), re(`^delete user '(?P<target>[^']+)'$`), event.Identity, "user-deleted", "success", "auth", nil},
	{re(`^groupadd$`), re(`^new group: name=(?P<group>[^,]+), GID=(?P<gid>\d+)$`), event.Identity, "group-created", "success", "auth", nil},
	{re(`^passwd$|^chpasswd$|^usermod$`), re(`^pam_unix\((?:passwd|chpasswd):chauthtok\): password changed for (?P<target>\S+)$`), event.Identity, "password-changed", "success", "auth", nil},
	{re(`^usermod$`), re(`^change user '(?P<target>[^']+)' (?P<reason>.*)$`), event.Identity, "user-changed", "success", "auth", nil},

	{re(`^(?:cron|CRON|crond)$`), re(`^\((?P<user>[^)]+)\) CMD \((?P<cmd>.*)\)$`), event.Process, "scheduled-command", "success", "cron", nil},
	{re(`^crontab$`), re(`^\((?P<user>[^)]+)\) (?:REPLACE|BEGIN EDIT|END EDIT) \((?P<target>[^)]+)\)$`), event.Configuration, "crontab-changed", "success", "cron", nil},

	// These programs write a line of their own about the same failure.
	{re(`^(?:sshd(?:-session|-auth)?|sudo|su|dovecot|proftpd)$`), re(`^pam_unix\((?P<unit>[\w-]+):auth\): authentication failure;.* ruser=(?:\S*) rhost=(?P<ip>\S*)(?:\s+user=(?P<user>\S+))?\s*$`), event.Authentication, "login", "failure", "auth", map[string]string{"event.duplicate_of": "service"}},
	// Others leave it to PAM, and so did everything in the days of the old format.
	{sshd, re(`^pam_unix: authentication failure;.* ruser=(?:\S*) rhost=(?P<ip>\S*)(?:\s+user=(?P<user>\S+))?\s*$`), event.Authentication, "login", "failure", "sshd", map[string]string{"network.protocol": "ssh"}},
	{re(`^.*$`), re(`^pam_unix(?:\((?P<unit>[\w-]+):auth\))?: authentication failure;.* ruser=(?:\S*) rhost=(?P<ip>\S*)(?:\s+user=(?P<user>\S+))?\s*$`), event.Authentication, "login", "failure", "auth", nil},
	{re(`^.*$`), re(`^pam_unix(?:\((?P<unit>[\w-]+):session\))?: session opened for user (?P<user>[^\s(]+)(?:\(uid=\d+\))?(?: by .*)?$`), event.Authentication, "session-opened", "success", "auth", nil},
	{re(`^.*$`), re(`^pam_unix(?:\((?P<unit>[\w-]+):session\))?: session closed for user (?P<user>\S+)$`), event.Authentication, "session-closed", "success", "auth", nil},

	{re(`^kernel$`), re(`^(?:\[\s*\d+\.\d+\] )?(?P<module>[\w-]+): (?:loading out-of-tree module taints kernel|module verification failed: signature and/or required key missing.*)\.?$`), event.Configuration, "kernel-module-loaded", "success", "kernel", nil},
	{re(`^kernel$`), re(`^(?:\[\s*\d+\.\d+\] )?device (?P<dev>\S+) entered promiscuous mode$`), event.Network, "promiscuous-mode", "success", "kernel", nil},
	{re(`^kernel$`), re(`^(?:\[\s*\d+\.\d+\] )?Out of memory: Killed process \d+ \((?P<unit>[^)]+)\).*$`), event.Host, "out-of-memory", "failure", "kernel", nil},
	{re(`^systemd$`), re(`^(?P<unit>[\w@:.\\-]+\.(?:service|timer)): (?:Main process exited|Failed with result).*$`), event.Host, "service-failed", "failure", "systemd", nil},
	{re(`^(?:rsyslogd|syslogd|syslog-ng|auditd|systemd-journald)$`), re(`^.*(?:exiting on signal|The audit daemon is exiting|Journal stopped).*$`), event.Configuration, "logging-stopped", "success", "syslog", nil},
}

var reFirewall = re(`^(?:\[\s*\d+\.\d+\] )?(\[UFW (?:BLOCK|ALLOW|AUDIT)[^\]]*\]|.{0,60}?(?:DROP|REJECT|BLOCK|DENY|ACCEPT|ALLOW)\S*) (?:.* )?IN=(\S*) OUT=(\S*) (.*)$`)

func syslog(in *Input) (*event.Event, bool, error) {
	l, ok := readSyslog(in)
	if !ok {
		return nil, false, nil
	}
	e := &event.Event{Time: l.at, Host: l.host, Message: in.Data, Dataset: "linux.syslog", Category: event.Host, Log: event.Log{Product: "linux", Service: "syslog"}}
	e.Set("process.name", l.program)
	e.Set("process.pid", l.pid)
	e.Set("event.repeated", l.times)
	e.Set("log.syslog.facility.name", l.facility)
	e.Set("log.syslog.severity.name", l.severity)

	// Programs that log requests or JSON through syslog.
	if inner, ok := in.within(l.message); ok && inner.Data[0] == '{' {
		for _, d := range decoders {
			if d.name == "syslog" || d.name == "json" {
				break
			}
			if !d.auto {
				continue
			}
			if x, ok, err := d.read(&inner); ok && err == nil {
				inside(x, l.host)
				if x.Time.IsZero() {
					x.Time = l.at
				}
				return x, true, nil
			}
		}
	}
	if x, ok := logs.Parse(l.message); ok && x.Kind == logs.Request {
		return webEvent(x, l.message, l.host), true, nil
	}
	if l.program == "kernel" {
		if m := reFirewall.FindStringSubmatch(l.message); m != nil {
			firewall(e, m)
			return e, true, nil
		}
	}
	for _, f := range factsOf(l.program) {
		m := f.message.FindStringSubmatch(l.message)
		if m == nil {
			continue
		}
		e.Category, e.Action, e.Outcome = f.category, f.action, f.outcome
		e.Dataset, e.Log.Service = "linux.auth", f.service
		if f.service == "kernel" || f.service == "systemd" || f.service == "syslog" {
			e.Dataset = "linux.syslog"
		}
		for i, name := range f.message.SubexpNames() {
			if i > 0 && m[i] != "" {
				e.Set(names[strings.TrimSuffix(name, "2")], m[i])
			}
		}
		for k, v := range f.set {
			e.Set(k, v)
		}
		if f.category == event.Authentication {
			e.Log.Category = "authentication"
		}
		if cmd := e.Get("process.command_line"); cmd != "" {
			// What runs is the command, and sudo or cron is its parent.
			e.Set("process.parent.name", l.program)
			first, _, _ := strings.Cut(cmd, " ")
			e.Set("process.executable", first)
			e.Set("process.name", base(first))
			delete(e.Fields, "process.pid")
			e.Log.Category = "process_creation"
		}
		return e, true, nil
	}
	// Mail, FTP and what else the gateway already understands.
	if x, ok := logs.Parse(in.Data); ok && x.Kind == logs.Login {
		e.Category, e.Action, e.Outcome, e.Dataset = event.Authentication, "login", outcome(!x.Failed), "linux."+x.Service
		e.Log.Category, e.Log.Service = "authentication", x.Service
		e.Set("source.ip", x.IP.String())
		e.Set("user.name", x.User)
		e.Set("network.protocol", x.Service)
	}
	return e, true, nil
}

func firewall(e *event.Event, m []string) {
	e.Category, e.Dataset = event.Network, "linux.firewall"
	e.Log = event.Log{Category: "firewall", Product: "linux", Service: "iptables"}
	verdict := strings.ToUpper(m[1])
	switch {
	case strings.Contains(verdict, "ACCEPT"), strings.Contains(verdict, "ALLOW"), strings.Contains(verdict, "AUDIT"):
		e.Action, e.Outcome = "connection-allowed", "success"
	default:
		e.Action, e.Outcome = "connection-refused", "failure"
	}
	e.Set("rule.name", strings.Trim(m[1], "[] "))
	e.Set("network.direction", map[bool]string{true: "inbound", false: "outbound"}[m[2] != ""])
	for _, kv := range strings.Fields(m[4]) {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case "SRC":
			e.Set("source.ip", v)
		case "DST":
			e.Set("destination.ip", v)
		case "SPT":
			e.Set("source.port", v)
		case "DPT":
			e.Set("destination.port", v)
		case "PROTO":
			e.Set("network.transport", strings.ToLower(v))
		}
	}
}

// --- audit

var reAudit = re(`^(?:node=(\S+) )?type=([A-Z0-9_]+) msg=audit\((\d+\.\d+):(\d+)\): ?(.*)$`)

// auditd reads single audit records. An execution is spread over several
// records with one serial number; EXECVE has the arguments and SYSCALL the
// user, so the serial is kept for the correlation.
func auditd(in *Input) (*event.Event, bool, error) {
	if !strings.Contains(in.Data, "msg=audit(") { // no need to take every other line apart
		return nil, false, nil
	}
	line := in.Data
	host := ""
	if l, ok := readSyslog(in); ok && (l.program == "audispd" || l.program == "audisp-syslog" || l.program == "auditd" || l.program == "audit") {
		line, host = l.message, l.host
	}
	m := reAudit.FindStringSubmatch(line)
	if m == nil {
		return nil, false, nil
	}
	e := &event.Event{Time: when(m[3], time.UTC), Host: m[1], Message: in.Data, Dataset: "linux.auditd", Category: event.Host, Action: strings.ToLower(m[2]), Log: event.Log{Product: "linux", Service: "auditd"}}
	if e.Host == "" {
		e.Host = host
	}
	e.Set("auditd.type", m[2])
	e.Set("auditd.serial", m[4])
	kv := auditPairs(m[5])
	for k, v := range kv {
		if len(e.Fields) < 100 {
			e.Set("auditd."+k, v)
		}
	}
	take := func(field, key string) {
		if v := kv[key]; v != "" && v != "?" && v != "(null)" {
			e.Set(field, v)
		}
	}
	take("process.pid", "pid")
	take("process.parent.pid", "ppid")
	take("process.name", "comm")
	take("process.executable", "exe")
	take("user.id", "uid")
	take("user.audit.id", "auid")
	take("user.effective.id", "euid")
	take("source.ip", "addr")
	take("user.name", "acct")
	take("event.rule_key", "key")
	switch kv["success"] + kv["res"] {
	case "yes", "success", "1":
		e.Outcome = "success"
	case "no", "failed", "0":
		e.Outcome = "failure"
	}
	switch m[2] {
	case "EXECVE":
		n, _ := strconv.Atoi(kv["argc"])
		args := make([]string, 0, min(n, 64))
		for i := 0; i < min(n, 64); i++ {
			args = append(args, unhex(kv["a"+strconv.Itoa(i)]))
		}
		e.Category, e.Action, e.Log.Category = event.Process, "start", "process_creation"
		e.Set("process.command_line", strings.Join(args, " "))
		if len(args) > 0 {
			e.Set("process.executable", args[0])
			e.Set("process.name", base(args[0]))
		}
	case "SYSCALL":
		// 59 is execve on x86-64 and 221 on arm64.
		if s := kv["syscall"]; s == "59" || s == "221" || s == "execve" {
			e.Category, e.Action, e.Log.Category = event.Process, "start", "process_creation"
		}
	case "PATH":
		e.Category = event.File
		take("file.path", "name")
	case "USER_AUTH", "USER_LOGIN", "CRED_ACQ":
		e.Category, e.Action, e.Log.Category = event.Authentication, "login", "authentication"
	case "ADD_USER":
		e.Category, e.Action = event.Identity, "user-created"
	case "ADD_GROUP":
		e.Category, e.Action = event.Identity, "group-created"
	case "CONFIG_CHANGE", "DAEMON_END":
		e.Category, e.Action = event.Configuration, "audit-changed"
	}
	return e, true, nil
}

// auditPairs reads key=value with values in quotes, and the inner list that
// user space programs put into msg='…'.
func auditPairs(s string) map[string]string {
	out := make(map[string]string, 32)
	for len(s) > 0 {
		s = strings.TrimLeft(s, " \x1d")
		k, rest, ok := strings.Cut(s, "=")
		if !ok {
			break
		}
		if strings.ContainsAny(k, " \"'") {
			// Only the word before the = can be the name. Going there word by
			// word would take time that grows with the square of their number.
			if i := strings.LastIndexByte(k, ' '); i >= 0 {
				s = s[i+1:]
			} else {
				_, s, _ = strings.Cut(s, " ")
			}
			continue
		}
		v := ""
		if len(rest) > 0 && (rest[0] == '"' || rest[0] == '\'') {
			v, s, _ = strings.Cut(rest[1:], rest[:1])
			if k == "msg" {
				for k, v := range auditPairs(v) {
					if out[k] == "" {
						out[k] = v
					}
				}
				continue
			}
		} else if i := strings.IndexAny(rest, " \x1d"); i >= 0 {
			v, s = rest[:i], rest[i+1:]
		} else {
			v, s = rest, ""
		}
		if len(out) < 200 {
			out[k] = v
		}
	}
	return out
}

// unhex undoes the encoding that audit uses for arguments with blanks.
func unhex(s string) string {
	if len(s) < 4 || len(s)%2 != 0 {
		return s
	}
	b := make([]byte, 0, len(s)/2)
	for i := 0; i < len(s); i += 2 {
		n, err := strconv.ParseUint(s[i:i+2], 16, 8)
		if err != nil {
			return s
		}
		b = append(b, byte(n))
	}
	for _, c := range b {
		if c < 9 || c == 127 {
			return s
		}
	}
	return string(b)
}
