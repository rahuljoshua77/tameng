package agent

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/kernel"
)

// The kernel tells the agent about each program that starts and each
// connection that is opened, so nothing is too short to be seen. Where it does
// not, looking at /proc every few seconds remains.

const (
	tick         = 10_000_000 // nanoseconds; /proc counts the start of a process in these
	capSetUID    = 1 << 7
	repeatsUntil = 10 // the same command within ten minutes is reported so often
	setUID       = 0o4000
)

// live is what the parts that look at /proc have to know about the sensor.
type live struct {
	on    atomic.Bool
	lost  atomic.Uint64
	mu    sync.Mutex
	told  map[string]time.Time // connections that were reported
	known map[int]uint64       // processes that were reported -> start in ticks
}

func (l *live) connection(uid, remote string, now time.Time) (first bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	last, had := l.told[uid+" "+remote]
	if had && now.Sub(last) < quietFor {
		return false
	}
	if l.told == nil || len(l.told) > 20_000 {
		l.told = map[string]time.Time{}
	}
	l.told[uid+" "+remote] = now
	return true
}

func (l *live) process(pid int, start uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.known == nil || len(l.known) > 50_000 {
		l.known = map[int]uint64{}
	}
	l.known[pid] = start
}

func (l *live) knows(pid int, start uint64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.known[pid] == start && start != 0
}

// rights are those that a process had when its program started.
type rights struct {
	start, at uint64 // in ticks; when they were seen, in nanoseconds
	uid, euid uint32
	caps      uint64
	nested    uint32
	exe       string
}

// climbs finds processes that have become root without a way that allows it.
// There are two such ways: a program with the setuid bit that belongs to root,
// and the capability to change the user. Whoever gets there without them has
// used a hole in the kernel.
type climbs struct{ have map[int]rights }

func (c *climbs) see(e kernel.Event) (before rights, climbed bool) {
	was, ok := c.have[e.PID]
	if !ok || was.start != e.Start/tick {
		// It has not started a program yet, so what counts is its parent, if
		// that had started its own before this one came into being.
		was, ok = c.have[e.Parent]
		ok = ok && was.start == e.ParentStart/tick && was.at <= e.Start
	}
	allowed := was.uid == 0 || was.euid == 0 || was.caps&capSetUID != 0 && (was.nested == 0 || e.Nested > 0)
	if e.Kind == kernel.Exec && e.Mode&setUID != 0 && e.Owner == 0 {
		allowed = true
	}
	climbed = ok && e.EUID == 0 && !allowed
	if e.Kind == kernel.Exec || climbed {
		if len(c.have) > 50_000 {
			clear(c.have)
		}
		c.have[e.PID] = rights{e.Start / tick, e.Time, e.UID, e.EUID, e.Caps, e.Nested, e.File}
	}
	return was, climbed
}

// begin notes the processes that are there already.
func (c *climbs) begin(p *procfs) {
	c.have = map[int]rights{}
	pids, err := p.pids()
	if err != nil {
		return
	}
	home, _ := os.Readlink(p.file("1", "ns", "user"))
	for _, pid := range pids {
		x, ok := p.stat(pid)
		in, err := os.Readlink(p.file(strconv.Itoa(pid), "ns", "user"))
		if !ok || x.kernelThread || err != nil || in != home {
			continue
		}
		b, err := os.ReadFile(p.file(strconv.Itoa(pid), "status"))
		if err != nil {
			continue
		}
		r, found := rights{start: x.start, exe: x.name}, 0
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			switch {
			case len(f) > 2 && f[0] == "Uid:":
				a, err1 := strconv.ParseUint(f[1], 10, 32)
				b, err2 := strconv.ParseUint(f[2], 10, 32)
				if err1 == nil && err2 == nil {
					r.uid, r.euid, found = uint32(a), uint32(b), found+1
				}
				if len(f) > 3 && f[3] == "0" {
					r.uid = 0 // it has kept a way back
				}
			case len(f) > 1 && f[0] == "CapPrm:":
				if r.caps, err = strconv.ParseUint(f[1], 16, 64); err == nil {
					found++
				}
			}
		}
		if found == 2 {
			c.have[pid] = r
		}
	}
}

var shells = []string{"sh", "bash", "dash", "ash", "zsh", "ksh", "mksh", "csh", "tcsh", "fish", "rbash", "busybox"}

type sensing struct {
	a       *Agent
	fs      *procfs
	w       *processes // for the description of a process
	climbs  climbs
	family  map[int]process // what has started, for those whose parent ends soon
	repeats map[string]int
	since   time.Time
}

func (a *Agent) watchKernel(ctx context.Context) error {
	s, missing, err := kernel.Open()
	if err != nil {
		slog.Info("the kernel does not report programs and connections, so the agent looks for them every few seconds", "reason", err)
		<-ctx.Done()
		return ctx.Err()
	}
	defer s.Close()
	if len(missing) > 0 {
		slog.Info("this kernel reports only a part", "missing", strings.Join(missing, "; "))
	}
	x := &sensing{a: a, fs: &procfs{root: a.proc}}
	x.w = &processes{fs: x.fs, sums: map[string]summed{}}
	x.climbs.begin(x.fs)
	a.live.on.Store(true)
	defer a.live.on.Store(false)
	slog.Info("the kernel reports each program and connection")

	events := make(chan kernel.Event, 4096)
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	failed := make(chan error, 1)
	go func() {
		failed <- s.Run(ctx, func(e kernel.Event) {
			select {
			case events <- e:
			case <-ctx.Done():
			}
		})
	}()
	defer func() { stop(); <-failed }()
	look := time.NewTicker(a.fast)
	defer look.Stop()
	var seen uint64
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-failed:
			failed <- err // for the end
			return err
		case e := <-events:
			seen++
			found := x.observe(e, time.Now())
			// What waits already goes out with it, in one write to the disk.
			for n := len(events); n > 0 && len(found) < 500; n-- {
				seen++
				found = append(found, x.observe(<-events, time.Now())...)
			}
			if err := a.report(found...); err != nil {
				return err
			}
		case <-look.C:
			a.count("kernel_events", int(seen))
			if n := s.Lost(); n != a.live.lost.Load() {
				// What is not known may have been a harmless way to become root.
				a.live.lost.Store(n)
				a.count("kernel_events_lost", int(n))
				x.climbs.begin(x.fs)
			}
		}
	}
}

// observe turns an event of the kernel into what is reported.
func (x *sensing) observe(e kernel.Event, now time.Time) (out []observation) {
	before, climbed := x.climbs.see(e)
	p := process{pid: e.PID, parent: e.Parent, start: e.Start / tick, name: e.Comm, uid: strconv.FormatUint(uint64(e.EUID), 10)}
	if y, ok := x.fs.stat(e.PID); ok && y.start == p.start { // it is still there
		x.fs.fill(&p)
	}
	if e.Kind == kernel.Exec {
		p.args = e.Args // that of the first moment; the program can change it later
		name, file := program(e)
		if p.exe == "" || filepath.Base(p.exe) != e.Name { // it has ended, or runs something else by now
			p.exe, p.file = name, file
		} else if file != "" {
			p.file = file // stays when the process ends
		}
		if strings.HasPrefix(e.Name, "memfd:") {
			p.exe = e.Name
		}
	}
	base := x.w.observe(p)
	if up, ok := x.family[e.Parent]; ok && up.start == e.ParentStart/tick && base.fields["process.parent.name"] == "" {
		base.fields["process.parent.name"], base.fields["process.parent.executable"], base.fields["process.parent.command_line"] = filepath.Base(up.exe), up.exe, up.args
	}
	if e.Kind == kernel.Exec {
		if x.family == nil || len(x.family) > 20_000 {
			x.family = map[int]process{}
		}
		x.family[e.PID] = process{start: p.start, exe: p.exe, args: p.args}
	}
	tell := func(action, message string, more ...string) {
		o := observation{dataset: "linux.kernel", category: "process", action: action, message: message, log: [3]string{"", "tameng", "kernel"}, fields: map[string]string{}}
		for k, v := range base.fields {
			o.fields[k] = v
		}
		for i := 0; i+1 < len(more); i += 2 {
			o.fields[more[i]] = more[i+1]
		}
		out = append(out, o)
	}
	name := base.fields["process.name"]
	if climbed {
		who := x.fs.user(strconv.FormatUint(uint64(before.euid), 10))
		tell("root-gained", name+" has become root without a program that allows it; before, it was "+who, "user.name", who, "user.id", strconv.FormatUint(uint64(before.euid), 10), "user.effective.name", "root", "process.previous.executable", before.exe)
	}
	remote := []string{"destination.ip", e.Remote.Addr().String(), "destination.port", strconv.Itoa(int(e.Remote.Port())), "network.transport", "tcp"}
	shell := slices.Contains(shells, filepath.Base(e.File)) || slices.Contains(shells, filepath.Base(p.exe))
	switch e.Kind {
	case kernel.Exec:
		x.a.live.process(e.PID, p.start)
		if e.Remote.IsValid() && !e.Remote.Addr().IsLoopback() && slices.Contains(shells, filepath.Base(e.File)) {
			tell("shell-on-connection", name+" takes its commands from "+e.Remote.String(), remote...)
		}
		if e.Links == 0 && strings.HasPrefix(e.Name, "memfd:") && !(e.EUID == 0 && strings.HasPrefix(e.Name, "memfd:runc_cloned:")) {
			tell("program-without-file", "a program was started that exists only in memory: "+e.Name)
		}
		if x.often(base, now) {
			x.a.add("processes_repeated", 1)
			return out
		}
		out = append(out, base)
		x.a.launched(p)
	case kernel.Connect:
		if e.Remote.Addr().IsLoopback() || !x.a.conf.Connections {
			return out
		}
		if shell {
			tell("shell-connects", name+" itself has opened a connection to "+e.Remote.String(), remote...)
		}
		if !x.a.live.connection(p.uid, e.Remote.String(), now) {
			return out
		}
		f := map[string]string{"network.direction": "outbound", "network.transport": "tcp", "destination.ip": e.Remote.Addr().String(), "destination.port": strconv.Itoa(int(e.Remote.Port()))}
		for _, k := range []string{"process.pid", "process.start", "process.name", "process.executable", "process.command_line", "user.id", "user.name", "container.id"} {
			f[k] = base.fields[k]
		}
		out = append(out, observation{dataset: "linux.connections", category: "network", action: "connection", log: [3]string{"network_connection", "linux", ""}, fields: f, message: name + " connects to " + e.Remote.String()})
	case kernel.Attach:
		t := process{pid: e.Target}
		if y, ok := x.fs.stat(e.Target); ok && y.start == e.TargetStart/tick {
			x.fs.fill(&t)
		}
		tell("process-attached", name+" can read and change the memory of "+e.TargetComm, "target.process.pid", strconv.Itoa(e.Target), "target.process.name", e.TargetComm, "target.process.executable", t.exe, "target.user.name", x.fs.user(strconv.FormatUint(uint64(e.TargetUID), 10)))
	case kernel.Load:
		tell("kernel-program-loaded", name+" has loaded a program into the kernel: "+e.Program, "kernel.program.name", e.Program, "kernel.program.type", strconv.FormatUint(uint64(e.Type), 10))
	case kernel.Module:
		var taints []string
		for bit, what := range map[int]string{0: "proprietary", 1: "forced", 12: "out-of-tree", 13: "unsigned"} {
			if e.Taints>>bit&1 == 1 {
				taints = append(taints, what)
			}
		}
		slices.Sort(taints)
		tell("kernel-module-loaded", "the module "+e.Module+" was loaded into the kernel", "kernel.module.name", e.Module, "kernel.module.taints", strings.Join(taints, ","))
	}
	return out
}

// program finds the file of a process that has ended. If another one is there
// by now, or if it was in a container, only its name is known.
func program(e kernel.Event) (name, file string) {
	first, _, _ := strings.Cut(e.Args, " ") // for a script this is what runs it
	for _, p := range []string{e.File, first} {
		if !filepath.IsAbs(p) || below(p, []string{"/proc", "/dev/fd"}) {
			continue
		}
		if real, err := filepath.EvalSymlinks(p); err == nil && kernel.Inode(real) == e.Inode {
			return real, real
		}
		if filepath.Base(p) == e.Name {
			return p, ""
		}
	}
	return e.Name, ""
}

// often says whether the same command has been reported enough: a check that
// runs every second does not have to fill the disk of the server.
func (x *sensing) often(o observation, now time.Time) bool {
	if now.Sub(x.since) > quietFor || len(x.repeats) > 20_000 {
		x.repeats, x.since = map[string]int{}, now
	}
	f := o.fields
	key := digest(f["user.id"], f["process.executable"], f["process.command_line"], f["process.parent.executable"], f["container.id"], f["process.hash.sha256"])
	x.repeats[key]++
	return x.repeats[key] > repeatsUntil
}
