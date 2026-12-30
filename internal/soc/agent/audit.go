package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The audit looks at how a machine is set up: who may log in and how, who can
// change what, and which protections of the kernel are on. It only reads. The
// checks follow common hardening advice; they are no certificate for a standard.

// A Check is the state of one setting.
type Check struct {
	ID       string `json:"id"`
	Title    string `json:"title"` // how it should be
	Severity string `json:"severity"`
	Result   string `json:"result"` // passed | failed; a check that does not apply is left out
	Detail   string `json:"detail,omitempty"`
	Fix      string `json:"fix,omitempty"`
}

type auditor struct {
	root string
	out  []Check
}

func (a *auditor) path(p string) string { return filepath.Join(a.root, p) }

func (a *auditor) read(p string) (string, bool) {
	b, err := os.ReadFile(a.path(p))
	return string(b), err == nil
}

func (a *auditor) say(ok bool, id, severity, title, detail, fix string) {
	c := Check{ID: id, Title: title, Severity: severity, Result: "passed"}
	if !ok {
		c.Result, c.Detail, c.Fix = "failed", detail, fix
	}
	a.out = append(a.out, c)
}

// Audit checks the machine whose files are below root, which is "/" except in a
// container that watches its host.
func Audit(root string) []Check {
	a := &auditor{root: root}
	switch {
	case runtime.GOOS == "darwin" && root == "/":
		a.mac()
	case runtime.GOOS != "windows":
		a.accounts()
		a.ssh()
		a.rights()
		a.kernel()
		a.services()
	}
	return a.out
}

func (a *auditor) accounts() {
	if s, ok := a.read("/etc/passwd"); ok {
		var roots []string
		for _, l := range strings.Split(s, "\n") {
			if f := strings.Split(l, ":"); len(f) >= 7 && f[2] == "0" && f[0] != "root" {
				roots = append(roots, f[0])
			}
		}
		a.say(len(roots) == 0, "account-second-root", "critical", "Only root has the number 0", "also: "+strings.Join(roots, ", "), "Remove the account, or give it a number of its own.")
	}
	if s, ok := a.read("/etc/shadow"); ok {
		var open []string
		for _, l := range strings.Split(s, "\n") {
			if f := strings.Split(l, ":"); len(f) >= 2 && f[0] != "" && f[1] == "" {
				open = append(open, f[0])
			}
		}
		a.say(len(open) == 0, "account-no-password", "critical", "No account can log in without a password", "without one: "+strings.Join(open, ", "), "Lock it with passwd -l, or set a password.")
	}
	var free []string
	files, _ := filepath.Glob(a.path("/etc/sudoers.d/*"))
	for _, f := range append(files, a.path("/etc/sudoers")) {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			if m := reFreeSudo.FindStringSubmatch(l); m != nil && m[1] != "root" {
				free = append(free, m[1])
			}
		}
	}
	if _, ok := a.read("/etc/sudoers"); ok {
		a.say(len(free) == 0, "sudo-no-password", "medium", "sudo asks for a password before everything is allowed", "without one: "+strings.Join(free, ", "), "Remove NOPASSWD, or name the few commands that need it.")
	}
}

var reFreeSudo = regexp.MustCompile(`^\s*(%?[\w.-]+)\s+\S+\s*=\s*(?:\([^)]*\)\s*)?NOPASSWD:\s*ALL\s*$`)

// sshd reads the settings as the server does: the first one counts, files that are
// included stand where they are named, and what follows Match is for a few only.
func (a *auditor) sshd(file string, have map[string]string, depth int) bool {
	b, err := os.ReadFile(file)
	if err != nil || depth > 5 {
		return err == nil
	}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(strings.Replace(l, "=", " ", 1)), " ")
		k, v = strings.ToLower(k), strings.Trim(strings.TrimSpace(v), `"`)
		switch {
		case k == "" || k[0] == '#':
		case k == "match":
			return true
		case k == "include":
			for _, p := range strings.Fields(v) {
				if !filepath.IsAbs(p) {
					p = "/etc/ssh/" + p
				}
				more, _ := filepath.Glob(a.path(p))
				for _, f := range more {
					a.sshd(f, have, depth+1)
				}
			}
		case have[k] == "":
			have[k] = strings.ToLower(v)
		}
	}
	return true
}

func (a *auditor) ssh() {
	c := map[string]string{}
	if !a.sshd(a.path("/etc/ssh/sshd_config"), c, 0) {
		return
	}
	const file = " in /etc/ssh/sshd_config, then restart sshd."
	a.say(c["permitrootlogin"] != "yes", "ssh-root", "high", "root cannot log in over SSH with a password", "PermitRootLogin yes", "Set PermitRootLogin no"+file)
	a.say(c["passwordauthentication"] == "no", "ssh-passwords", "medium", "SSH accepts keys only", "PasswordAuthentication is on, which is also the default", "Give everybody a key, then set PasswordAuthentication no"+file)
	a.say(c["permitemptypasswords"] != "yes", "ssh-empty-passwords", "critical", "SSH refuses empty passwords", "PermitEmptyPasswords yes", "Remove PermitEmptyPasswords"+file)
	n, err := strconv.Atoi(c["maxauthtries"])
	a.say(err != nil || n <= 6, "ssh-tries", "low", "SSH ends a connection after a few wrong passwords", "MaxAuthTries "+c["maxauthtries"], "Set MaxAuthTries 4"+file)
}

func (a *auditor) rights() {
	mode := func(p string) (fs.FileMode, bool) {
		st, err := os.Stat(a.path(p))
		if err != nil {
			return 0, false
		}
		return st.Mode().Perm(), true
	}
	for _, p := range []string{"/etc/shadow", "/etc/gshadow"} {
		if m, ok := mode(p); ok {
			a.say(m&0o007 == 0, "file-"+filepath.Base(p), "critical", p+" is closed to everybody else", fmt.Sprintf("its rights are %o", m), "chmod o-rwx "+p)
		}
	}
	for _, p := range []string{"/etc/passwd", "/etc/group", "/etc/sudoers", "/etc/crontab", "/etc/ssh/sshd_config"} {
		if m, ok := mode(p); ok {
			a.say(m&0o022 == 0, "file-"+filepath.Base(p), "high", "Only root can change "+p, fmt.Sprintf("its rights are %o", m), "chmod go-w "+p)
		}
	}
	var open []string
	for _, dir := range []string{"/etc", "/usr/local/bin", "/usr/local/sbin", "/usr/lib/systemd/system"} {
		_ = filepath.WalkDir(a.path(dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			if i, err := d.Info(); err == nil && (d.IsDir() || i.Mode().IsRegular()) && i.Mode().Perm()&0o002 != 0 && i.Mode()&fs.ModeSticky == 0 {
				rel, _ := filepath.Rel(a.root, p)
				open = append(open, "/"+rel)
			}
			if len(open) >= 10 {
				return fs.SkipAll
			}
			return nil
		})
	}
	a.say(len(open) == 0, "file-writable", "high", "Nobody else can change settings and programs of the system", strings.Join(open, ", "), "chmod o-w these files.")
	if s, ok := a.read("/etc/ld.so.preload"); ok {
		a.say(strings.TrimSpace(s) == "", "file-preload", "high", "No library is loaded into every program", "in /etc/ld.so.preload: "+strings.TrimSpace(s), "Find out what it is. Rootkits hide this way.")
	}
	if m, ok := mode("/var/run/docker.sock"); ok {
		a.say(m&0o006 == 0, "docker-socket", "critical", "Only a few may talk to Docker", fmt.Sprintf("the rights of its socket are %o", m), "chmod o-rw /var/run/docker.sock. Whoever can use it is root.")
	}
	if s, ok := a.read("/etc/docker/daemon.json"); ok {
		var d struct {
			Hosts     []string `json:"hosts"`
			TLSVerify bool     `json:"tlsverify"`
		}
		_ = json.Unmarshal([]byte(s), &d)
		bad := slices.ContainsFunc(d.Hosts, func(h string) bool {
			return strings.HasPrefix(h, "tcp://") && !strings.HasPrefix(h, "tcp://127.") && !strings.HasPrefix(h, "tcp://localhost")
		})
		a.say(!bad || d.TLSVerify, "docker-open", "critical", "Docker cannot be controlled over the network without a certificate", "hosts: "+strings.Join(d.Hosts, ", "), "Remove the tcp address, or set tlsverify with certificates.")
	}
}

func (a *auditor) kernel() {
	for _, x := range []struct {
		name, severity, title string
		least                 int
		most                  int
	}{
		{"kernel.randomize_va_space", "medium", "Programs are loaded at random addresses", 2, 2},
		{"kernel.kptr_restrict", "low", "The addresses of the kernel are hidden", 1, 2},
		{"kernel.dmesg_restrict", "low", "Only root reads the messages of the kernel", 1, 1},
		{"kernel.yama.ptrace_scope", "medium", "A program cannot read the memory of others", 1, 3},
		{"kernel.unprivileged_bpf_disabled", "medium", "Only root loads programs into the kernel", 1, 2},
		{"fs.protected_symlinks", "medium", "Links in shared directories are not followed blindly", 1, 1},
		{"fs.protected_hardlinks", "medium", "Nobody links to files of others", 1, 1},
		{"fs.suid_dumpable", "low", "Programs with special rights leave no memory behind", 0, 0},
		{"net.ipv4.tcp_syncookies", "medium", "A flood of half connections does not fill the memory", 1, 2},
		{"net.ipv4.conf.all.accept_redirects", "low", "Others cannot change the routes", 0, 0},
		{"net.ipv4.conf.all.accept_source_route", "medium", "Senders cannot choose their route", 0, 0},
	} {
		s, ok := a.read("/proc/sys/" + strings.ReplaceAll(x.name, ".", "/"))
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if !ok || err != nil {
			continue
		}
		a.say(n >= x.least && n <= x.most, "kernel-"+x.name[strings.LastIndexByte(x.name, '.')+1:], x.severity, x.title, fmt.Sprintf("%s = %d", x.name, n), fmt.Sprintf("Write %s = %d into a file in /etc/sysctl.d and run sysctl --system.", x.name, x.least))
	}
	aa, ok1 := a.read("/sys/module/apparmor/parameters/enabled")
	se, ok2 := a.read("/sys/fs/selinux/enforce")
	if _, ok := a.read("/proc/sys/kernel/osrelease"); ok {
		a.say(ok1 && strings.HasPrefix(aa, "Y") || ok2 && strings.HasPrefix(se, "1"), "kernel-confinement", "medium", "AppArmor or SELinux confines the services", "neither is active", "Turn on the one that your distribution brings along.")
	}
	if s, ok := a.read("/proc/mounts"); ok {
		for _, l := range strings.Split(s, "\n") {
			f := strings.Fields(l)
			if len(f) < 4 || f[1] != "/tmp" && f[1] != "/dev/shm" && f[1] != "/var/tmp" {
				continue
			}
			o := strings.Split(f[3], ",")
			a.say(slices.Contains(o, "nosuid") && slices.Contains(o, "nodev"), "mount-"+strings.ReplaceAll(strings.Trim(f[1], "/"), "/", "-"), "low", f[1]+" takes no programs with special rights", "options: "+f[3], "Add nosuid,nodev to its line in /etc/fstab.")
		}
	}
}

func (a *auditor) services() {
	running := map[string]bool{}
	names, _ := filepath.Glob(a.path("/proc/[0-9]*/comm"))
	for _, n := range names {
		if b, err := os.ReadFile(n); err == nil {
			running[strings.TrimSpace(string(b))] = true
		}
	}
	any := func(list ...string) bool {
		return slices.ContainsFunc(list, func(n string) bool { return running[n] })
	}
	if running["systemd"] { // a whole machine, not a container
		a.say(any("auditd", "osqueryd", "falco", "sysmon"), "service-audit", "low", "Something records what programs do", "neither auditd nor another recorder runs", "Install auditd; deploy/auditd/tameng.rules is a start.")
		a.say(any("chronyd", "systemd-timesyn", "ntpd", "ntpd-rs"), "service-time", "low", "The clock is kept right", "no program for it runs", "Install chrony. Without the right time, logs of several machines do not fit together.")
		up, _ := a.read("/etc/apt/apt.conf.d/20auto-upgrades")
		_, err := os.Lstat(a.path("/etc/systemd/system/timers.target.wants/dnf-automatic.timer"))
		_, err2 := os.Lstat(a.path("/etc/systemd/system/timers.target.wants/dnf-automatic-install.timer"))
		a.say(regexp.MustCompile(`Unattended-Upgrade\s+"1"`).MatchString(up) || err == nil || err2 == nil, "updates-automatic", "medium", "Security updates are installed by themselves", "not set up", "Install unattended-upgrades or dnf-automatic.")
	}
	if _, err := os.Stat(a.path("/etc/os-release")); err == nil {
		_, err := os.Stat(a.path("/var/run/reboot-required"))
		a.say(err != nil, "updates-restart", "medium", "All updates are in use", "an update waits for a restart", "Restart the machine.")
	}
	listening := map[int]bool{}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		s, _ := a.read(f)
		for _, l := range strings.Split(s, "\n") {
			if w := strings.Fields(l); len(w) > 3 && w[3] == "0A" && !strings.HasPrefix(w[1], "0100007F:") && !strings.HasPrefix(w[1], "00000000000000000000000001000000:") {
				if i := strings.LastIndexByte(w[1], ':'); i > 0 {
					if p, err := strconv.ParseInt(w[1][i+1:], 16, 32); err == nil {
						listening[int(p)] = true
					}
				}
			}
		}
	}
	if len(names) > 0 {
		var bad []string
		for p, what := range map[int]string{23: "telnet", 512: "rexec", 513: "rlogin", 514: "rsh", 2375: "Docker without encryption", 6379: "Redis", 9200: "Elasticsearch", 11211: "memcached", 27017: "MongoDB"} {
			if listening[p] {
				bad = append(bad, fmt.Sprintf("%s (port %d)", what, p))
			}
		}
		slices.Sort(bad)
		a.say(len(bad) == 0, "service-open", "high", "No service that trusts everybody can be reached from outside", strings.Join(bad, ", "), "Let it listen on 127.0.0.1, or close the port in the firewall.")
	}
}

func (a *auditor) mac() {
	for _, x := range []struct {
		id, severity, title, want, fix, name string
		args                                 []string
	}{
		{"disk-encryption", "high", "The disk is encrypted", "FileVault is On", "Turn on FileVault in the settings.", "fdesetup", []string{"status"}},
		{"system-protection", "high", "Nobody can change the system itself", "enabled", "Turn System Integrity Protection on again: csrutil enable in the recovery system.", "csrutil", []string{"status"}},
		{"unknown-programs", "medium", "Programs of unknown origin are stopped", "assessments enabled", "sudo spctl --master-enable", "spctl", []string{"--status"}},
		{"firewall", "medium", "The firewall is on", "enabled", "Turn on the firewall in the settings.", "/usr/libexec/ApplicationFirewall/socketfilterfw", []string{"--getglobalstate"}},
	} {
		if got := output(x.name, x.args...); got != "" {
			a.say(strings.Contains(strings.ToLower(got), strings.ToLower(x.want)), x.id, x.severity, x.title, strings.SplitN(got, "\n", 2)[0], x.fix)
		}
	}
}

const auditEvery = 6 * time.Hour

// watchSetup reports every check once, and again when its result changes.
func (a *Agent) watchSetup(ctx context.Context) error {
	root := a.conf.Integrity.Root
	if root == "" {
		root = "/"
	}
	file := filepath.Join(a.conf.DataDir, "audit.json")
	return every(ctx, auditEvery, func() error {
		list := Audit(root)
		if len(list) == 0 {
			return errNotHere
		}
		before := map[string]string{}
		if b, err := os.ReadFile(file); err == nil {
			_ = json.Unmarshal(b, &before)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		now, failed := map[string]string{}, 0
		var out []observation
		for _, c := range list {
			now[c.ID] = c.Result
			if c.Result == "failed" {
				failed++
			}
			if before[c.ID] == c.Result {
				continue
			}
			out = append(out, observation{dataset: "host.setup", category: "configuration", action: "check-" + c.Result, outcome: map[string]string{"passed": "success", "failed": "failure"}[c.Result],
				message: strings.TrimSuffix(c.Title+": "+c.Result+". "+c.Detail, " "), log: [3]string{"", "tameng", "setup"},
				fields: map[string]string{"check.id": c.ID, "check.title": c.Title, "check.severity": c.Severity, "check.detail": c.Detail, "check.fix": c.Fix, "check.before": before[c.ID]}})
		}
		if err := a.report(out...); err != nil {
			return err
		}
		a.count("checks", len(list))
		a.count("checks_failed", failed)
		b, err := json.Marshal(now)
		if err != nil {
			return err
		}
		return writeFile(file, b)
	})
}
