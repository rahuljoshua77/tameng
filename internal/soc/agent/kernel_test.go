package agent

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/kernel"
)

func TestClimbs(t *testing.T) {
	type step = kernel.Event
	const file, suid = 0o755, 0o4755
	user := func(pid, parent int) step {
		return step{Kind: kernel.Exec, PID: pid, Parent: parent, UID: 33, EUID: 33, Mode: file}
	}
	root := func(e step) step { e.UID, e.EUID = 0, 0; return e }
	for name, c := range map[string]struct {
		steps []step
		want  bool
	}{
		"the same process is root all at once":      {[]step{user(10, 1), root(user(10, 1))}, true},
		"its child is":                              {[]step{user(10, 1), root(user(11, 10))}, true},
		"it is noticed when it connects":            {[]step{user(10, 1), {Kind: kernel.Connect, PID: 10, Parent: 1}}, true},
		"sudo":                                      {[]step{user(10, 1), {Kind: kernel.Exec, PID: 11, Parent: 10, UID: 33, Mode: suid}, root(user(12, 11))}, false},
		"a setuid program that belongs to somebody": {[]step{user(10, 1), {Kind: kernel.Exec, PID: 11, Parent: 10, UID: 33, Mode: suid, Owner: 1000}}, true},
		"with the capability to change the user":    {[]step{{Kind: kernel.Exec, PID: 10, UID: 33, EUID: 33, Caps: capSetUID}, root(user(10, 1))}, false},
		"with it, but only in a namespace":          {[]step{{Kind: kernel.Exec, PID: 10, UID: 33, EUID: 33, Caps: capSetUID, Nested: 1}, root(user(10, 1))}, true},
		"and it stays there":                        {[]step{{Kind: kernel.Exec, PID: 10, UID: 33, EUID: 33, Caps: capSetUID, Nested: 1}, {Kind: kernel.Exec, PID: 10, Nested: 1}}, false},
		"a service gives up its rights":             {[]step{root(user(10, 1)), user(10, 1), user(11, 10)}, false},
		"root that acts as somebody for a while":    {[]step{{Kind: kernel.Exec, PID: 10, UID: 0, EUID: 33}, root(user(10, 1))}, false},
		"nobody knows where it comes from":          {[]step{root(user(10, 1))}, false},
		"the number belongs to another one by now":  {[]step{user(10, 1), {Kind: kernel.Exec, PID: 10, Parent: 1, Start: 99 * tick}}, false},
	} {
		x := climbs{have: map[int]rights{}}
		got := false
		for i, e := range c.steps {
			e.Time = uint64(i)
			_, up := x.see(e)
			got = got || up
		}
		if got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	// A child that was there before its parent became somebody else.
	x := climbs{have: map[int]rights{}}
	e := user(10, 1)
	e.Start, e.Time = 1*tick, 5*tick
	x.see(e)
	e = root(user(11, 10))
	e.Start, e.ParentStart = 3*tick, 1*tick
	if _, up := x.see(e); up {
		t.Error("the child of a service that later gave up its rights")
	}
}

func TestKernelEvents(t *testing.T) {
	a := testAgent(t, Config{SpoolMB: 16, Connections: true}, nil)
	defer a.q.Close()
	x := &sensing{a: a, fs: &procfs{root: t.TempDir()}, climbs: climbs{have: map[int]rights{}}}
	x.w = &processes{fs: x.fs, sums: map[string]summed{}}
	far, near := netip.MustParseAddrPort("203.0.113.9:4444"), netip.MustParseAddrPort("127.0.0.1:4444")
	now := time.Now()
	see := func(e kernel.Event) (actions []string, last observation) {
		for _, o := range x.observe(e, now) {
			actions, last = append(actions, o.action), o
		}
		return actions, last
	}
	sh := kernel.Event{Kind: kernel.Exec, PID: 5, Parent: 4, Start: 7 * tick, UID: 33, EUID: 33, File: "/no/bin/sh", Name: "sh", Args: "sh -i", Links: 1, Remote: far}
	for name, c := range map[string]struct {
		change func(e *kernel.Event)
		want   []string
	}{
		"a shell on a connection":  {func(*kernel.Event) {}, []string{"shell-on-connection", "started"}},
		"on this machine":          {func(e *kernel.Event) { e.Remote = near }, []string{"started"}},
		"a script":                 {func(e *kernel.Event) { e.File = "/usr/bin/check" }, []string{"started"}},
		"from memory":              {func(e *kernel.Event) { *e = kernel.Event{Kind: kernel.Exec, Name: "memfd:x", File: "/proc/self/fd/3"} }, []string{"program-without-file", "started"}},
		"a container":              {func(e *kernel.Event) { *e = kernel.Event{Kind: kernel.Exec, Name: "memfd:runc_cloned:/proc/self/exe"} }, []string{"started"}},
		"a deleted file":           {func(e *kernel.Event) { *e = kernel.Event{Kind: kernel.Exec, Name: "x", File: "/no/x"} }, []string{"started"}},
		"a debugger":               {func(e *kernel.Event) { *e = kernel.Event{Kind: kernel.Attach, Target: 9, TargetComm: "sshd"} }, []string{"process-attached"}},
		"a program for the kernel": {func(e *kernel.Event) { *e = kernel.Event{Kind: kernel.Load, Program: "x"} }, []string{"kernel-program-loaded"}},
		"a module":                 {func(e *kernel.Event) { *e = kernel.Event{Kind: kernel.Module, Module: "x", Taints: 1<<12 | 1<<13} }, []string{"kernel-module-loaded"}},
		"a shell connects":         {func(e *kernel.Event) { e.Kind = kernel.Connect }, []string{"shell-connects", "connection"}},
	} {
		e := sh
		c.change(&e)
		got, o := see(e)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
		if name == "a module" && o.fields["kernel.module.taints"] != "out-of-tree,unsigned" {
			t.Errorf("%v", o.fields)
		}
		if name == "a shell on a connection" && (o.fields["process.executable"] != "/no/bin/sh" || o.fields["process.command_line"] != "sh -i" || o.fields["process.start"] != "7" || o.fields["process.parent.pid"] != "4") {
			t.Errorf("%v", o.fields)
		}
	}

	// The same place again, whoever notices it.
	e := kernel.Event{Kind: kernel.Connect, PID: 6, EUID: 33, Comm: "curl", Remote: far}
	if got, _ := see(e); len(got) != 0 {
		t.Errorf("twice: %q", got)
	}
	if a.live.connection("33", far.String(), now) || !a.live.connection("34", far.String(), now) || !a.live.connection("33", far.String(), now.Add(quietFor)) {
		t.Error("connections are not told apart")
	}

	// A parent that has ended.
	see(kernel.Event{Kind: kernel.Exec, PID: 20, Start: 3 * tick, File: "/no/bin/php", Name: "php", Args: "php job.php"})
	if _, o := see(kernel.Event{Kind: kernel.Exec, PID: 21, Parent: 20, ParentStart: 3 * tick, File: "/no/bin/id", Name: "id", Args: "id"}); o.fields["process.parent.name"] != "php" || o.fields["process.parent.command_line"] != "php job.php" {
		t.Errorf("%v", o.fields)
	}
	if _, o := see(kernel.Event{Kind: kernel.Exec, PID: 22, Parent: 20, ParentStart: 4 * tick, File: "/no/bin/id", Name: "id", Args: "id"}); o.fields["process.parent.name"] != "" {
		t.Errorf("another process with the same number: %v", o.fields)
	}

	// A command that comes again and again.
	n := 0
	for range 100 {
		got, _ := see(kernel.Event{Kind: kernel.Exec, PID: 7, File: "/no/bin/check", Name: "check", Args: "check"})
		n += len(got)
	}
	if n != repeatsUntil || a.status().Counts["processes_repeated"] != 100-repeatsUntil {
		t.Errorf("%d reports of 100", n)
	}
	if got, _ := see(kernel.Event{Kind: kernel.Exec, PID: 7, File: "/no/bin/check", Name: "check", Args: "check --other"}); len(got) != 1 {
		t.Error("another command was left out")
	}
}
