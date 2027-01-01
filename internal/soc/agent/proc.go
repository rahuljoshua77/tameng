package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The kernel of Linux describes processes and connections as files below /proc.
// The directory is a parameter, so that tests can bring their own.

type process struct {
	pid, parent  int
	start        uint64 // since the start of the machine, in ticks
	name, exe    string
	args, cwd    string
	file         string // where the program can be read
	uid          string
	container    string
	kernelThread bool
}

type procfs struct {
	root  string
	users map[string]string // number -> name
	read  time.Time
}

func (p *procfs) file(parts ...string) string {
	return filepath.Join(append([]string{p.root}, parts...)...)
}

func (p *procfs) pids() ([]int, error) {
	d, err := os.Open(p.root)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, n := range names {
		if pid, err := strconv.Atoi(n); err == nil {
			out = append(out, pid)
		}
	}
	slices.Sort(out)
	return out, nil
}

// stat reads what identifies a process. The number alone is used again.
func (p *procfs) stat(pid int) (x process, ok bool) {
	b, err := os.ReadFile(p.file(strconv.Itoa(pid), "stat"))
	if err != nil {
		return x, false
	}
	// The name is in brackets and may itself contain brackets and spaces.
	a, z := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
	if a < 0 || z < a || z+2 > len(b) {
		return x, false
	}
	f := strings.Fields(string(b[z+2:]))
	if len(f) < 20 {
		return x, false
	}
	x.pid, x.name = pid, string(b[a+1:z])
	x.parent, _ = strconv.Atoi(f[1])
	x.start, err = strconv.ParseUint(f[19], 10, 64)
	x.kernelThread = pid == 2 || x.parent == 2
	return x, err == nil
}

var inContainer = regexp.MustCompile(`(?:docker|libpod|cri-containerd|crio)[-/]([0-9a-f]{12})[0-9a-f]{52}`)

func (p *procfs) fill(x *process) {
	dir := strconv.Itoa(x.pid)
	x.exe, _ = os.Readlink(p.file(dir, "exe")) // not readable for other users
	x.cwd, _ = os.Readlink(p.file(dir, "cwd"))
	x.exe = strings.TrimSuffix(x.exe, " (deleted)")
	x.file = p.file(dir, "exe")
	if b, err := os.ReadFile(p.file(dir, "cmdline")); err == nil {
		b = b[:min(len(b), 8<<10)]
		x.args = strings.TrimSpace(string(bytes.ReplaceAll(b, []byte{0}, []byte{' '})))
	}
	if b, err := os.ReadFile(p.file(dir, "status")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "Uid:"); ok {
				if f := strings.Fields(v); len(f) > 1 {
					x.uid = f[1] // the effective one counts
				}
				break
			}
		}
	}
	if b, err := os.ReadFile(p.file(dir, "cgroup")); err == nil {
		if m := inContainer.FindSubmatch(b); m != nil {
			x.container = string(m[1])
		}
	}
}

func (p *procfs) user(uid string) string {
	if p.users == nil || time.Since(p.read) > time.Minute {
		p.users, p.read = map[string]string{}, time.Now()
		if b, err := os.ReadFile(p.file("1", "root", "etc", "passwd")); err == nil || len(b) > 0 {
			p.passwd(b)
		} else if b, err := os.ReadFile("/etc/passwd"); err == nil {
			p.passwd(b)
		}
	}
	if n := p.users[uid]; n != "" {
		return n
	}
	return uid
}

func (p *procfs) passwd(b []byte) {
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) > 2 && p.users[f[2]] == "" {
			p.users[f[2]] = f[0]
		}
	}
}

// boot identifies the current run of the machine.
func (p *procfs) boot() string {
	b, _ := os.ReadFile(p.file("sys", "kernel", "random", "boot_id"))
	return strings.TrimSpace(string(b))
}

// processes notices new processes. What starts and ends between two looks is
// missed; audit rules of the kernel do not have this gap.
type processes struct {
	fs    *procfs
	state string
	have  map[int]uint64 // number -> start
	boot  string
	last  uint64 // the newest start that was reported
	first bool
	sums  map[string]summed
	then  func(process) // called for each new one
	live  *live
	lost  uint64 // events of the kernel that were lost up to the last look
}

type summed struct{ stamp, sum string }

type processState struct {
	Boot string `json:"boot"`
	Last uint64 `json:"last"`
}

func (w *processes) load() {
	w.first, w.boot = true, w.fs.boot()
	var s processState
	if b, err := os.ReadFile(w.state); err == nil && json.Unmarshal(b, &s) == nil && s.Boot == w.boot && s.Boot != "" {
		w.first, w.last = false, s.Last
	}
	w.have, w.sums = map[int]uint64{}, map[string]summed{}
}

func (w *processes) round() ([]observation, error) {
	pids, err := w.fs.pids()
	if err != nil {
		return nil, err
	}
	now := make(map[int]uint64, len(pids))
	var out []observation
	last := w.last
	// As long as the kernel reports everything, there is nothing to add.
	quiet := false
	if w.live != nil && w.live.on.Load() {
		n := w.live.lost.Load()
		quiet, w.lost = n == w.lost, n
	}
	for _, pid := range pids {
		x, ok := w.fs.stat(pid)
		if !ok {
			continue
		}
		now[pid] = x.start
		last = max(last, x.start)
		if old, had := w.have[pid]; had && old == x.start || w.first || x.kernelThread || x.start <= w.last && len(w.have) == 0 || pid == os.Getpid() {
			continue
		}
		if quiet || w.live != nil && w.live.knows(pid, x.start) {
			continue
		}
		w.fs.fill(&x)
		out = append(out, w.observe(x))
		if w.then != nil {
			w.then(x)
		}
	}
	if w.first {
		slog.Info("the agent has remembered the running processes and reports new ones from now on", "processes", len(now))
	}
	w.have, w.last, w.first = now, last, false
	return out, nil
}

func (w *processes) observe(x process) observation {
	f := map[string]string{"process.pid": strconv.Itoa(x.pid), "process.name": x.name, "process.executable": x.exe, "process.command_line": x.args, "process.working_directory": x.cwd, "process.parent.pid": strconv.Itoa(x.parent),
		"process.start": strconv.FormatUint(x.start, 10), "user.id": x.uid, "user.name": w.fs.user(x.uid), "container.id": x.container}
	if x.args == "" {
		f["process.command_line"] = x.name
	}
	if x.exe != "" { // the real name; the other one can be set by the program
		f["process.name"] = filepath.Base(x.exe)
		f["process.hash.sha256"] = w.sum(x)
	}
	if up, ok := w.fs.stat(x.parent); ok {
		w.fs.fill(&up)
		f["process.parent.name"], f["process.parent.executable"], f["process.parent.command_line"] = up.name, up.exe, up.args
		if up.exe != "" {
			f["process.parent.name"] = filepath.Base(up.exe)
		}
	}
	return observation{dataset: "linux.process", category: "process", action: "started", log: [3]string{"process_creation", "linux", ""}, fields: f}
}

// sum returns the checksum of a program, and reads it only once.
func (w *processes) sum(x process) string {
	path := x.file
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > hashUpTo {
		return ""
	}
	who, ctime := owner(st)
	stamp := strings.Join([]string{strconv.FormatInt(st.Size(), 10), strconv.FormatInt(st.ModTime().UnixNano(), 10), strconv.FormatInt(ctime, 10), who}, " ")
	if s, ok := w.sums[x.exe]; ok && s.stamp == stamp {
		return s.sum
	}
	f, err := openNoWait(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	// Between the look and now somebody may have put something else there.
	if now, err := f.Stat(); err != nil || !now.Mode().IsRegular() {
		return ""
	}
	sum, err := checksum(f)
	if err != nil {
		return ""
	}
	if len(w.sums) > 5000 {
		clear(w.sums)
	}
	w.sums[x.exe] = summed{stamp, sum}
	return sum
}

// launched has the program of a new process looked at.
func (a *Agent) launched(x process) {
	if x.exe != "" {
		a.suspect(suspect{path: x.exe, how: "started", process: &x})
	}
}

func (a *Agent) watchProcesses(ctx context.Context) error {
	w := &processes{fs: &procfs{root: a.proc}, state: filepath.Join(a.conf.DataDir, "processes.json"), then: a.launched, live: &a.live}
	w.load()
	saved := uint64(0)
	return every(ctx, a.fast, func() error {
		found, err := w.round()
		if err != nil {
			return err
		}
		a.count("processes", len(w.have))
		if err := a.report(found...); err != nil {
			return err
		}
		if w.last != saved {
			b, err := json.Marshal(processState{w.boot, w.last})
			if err != nil {
				return err
			}
			saved = w.last
			return writeFile(w.state, b)
		}
		return nil
	})
}

// --- connections

type socket struct {
	local, remote netip.AddrPort
	state         string
	uid, inode    string
}

// decode reads an address as the kernel writes it: words in the byte order of
// the processor, which is little endian everywhere Tameng runs on.
func decode(v string) (netip.AddrPort, bool) {
	h, p, ok := strings.Cut(v, ":")
	b, err := hex.DecodeString(h)
	port, err2 := strconv.ParseUint(p, 16, 16)
	if !ok || err != nil || err2 != nil || len(b) != 4 && len(b) != 16 {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(b); i += 4 {
		slices.Reverse(b[i : i+4])
	}
	a, _ := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(a.Unmap(), uint16(port)), true
}

func (p *procfs) sockets() ([]socket, error) {
	var out []socket
	for i, name := range []string{"tcp", "tcp6"} {
		f, err := os.Open(p.file("net", name))
		if err != nil {
			if i > 0 { // without IPv6
				break
			}
			return nil, err
		}
		s := bufio.NewScanner(f)
		s.Scan() // names of the columns
		for s.Scan() {
			c := strings.Fields(s.Text())
			if len(c) < 10 {
				continue
			}
			l, ok1 := decode(c[1])
			r, ok2 := decode(c[2])
			if ok1 && ok2 {
				out = append(out, socket{l, r, c[3], c[7], c[9]})
			}
		}
		err = s.Err()
		f.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// owners finds the processes behind sockets. The agent sees those of other
// users only with the rights of root.
func (p *procfs) owners(want map[string]bool) map[string]process {
	out := map[string]process{}
	pids, err := p.pids()
	if err != nil {
		return out
	}
	for _, pid := range pids {
		if len(out) == len(want) {
			break
		}
		dir := p.file(strconv.Itoa(pid), "fd")
		l, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range l {
			to, err := os.Readlink(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			if n, ok := strings.CutPrefix(to, "socket:["); ok {
				if n = strings.TrimSuffix(n, "]"); want[n] {
					if x, ok := p.stat(pid); ok {
						p.fill(&x)
						out[n] = x
					}
				}
			}
		}
	}
	return out
}

const (
	established = "01"
	listening   = "0A"
	quietFor    = 10 * time.Minute
)

type connections struct {
	fs    *procfs
	open  map[string]time.Time // connection -> last seen
	ports map[string]bool      // listening
	first bool
	live  *live
}

func (w *connections) round(now time.Time) ([]observation, error) {
	all, err := w.fs.sockets()
	if err != nil {
		return nil, err
	}
	in := map[uint16]bool{}
	for _, s := range all {
		if s.state == listening {
			in[s.local.Port()] = true
		}
	}
	type fresh struct {
		s      socket
		listen bool
	}
	var news []fresh
	want := map[string]bool{}
	ports := map[string]bool{}
	for _, s := range all {
		switch {
		case s.state == listening:
			key := s.local.String()
			if ports[key] = true; !w.ports[key] && !w.first && !s.local.Addr().IsLoopback() {
				news = append(news, fresh{s, true})
				want[s.inode] = true
			}
		case s.state == established && !in[s.local.Port()] && !s.remote.Addr().IsLoopback():
			// The same target again within minutes says nothing new.
			key := s.uid + " " + s.remote.String()
			last, had := w.open[key]
			w.open[key] = now
			if (!had || now.Sub(last) > quietFor) && !w.first && (w.live == nil || w.live.connection(s.uid, s.remote.String(), now)) {
				news = append(news, fresh{s, false})
				want[s.inode] = true
			}
		}
	}
	for k, t := range w.open {
		if now.Sub(t) > quietFor {
			delete(w.open, k)
		}
	}
	w.ports, w.first = ports, false
	if len(news) == 0 {
		return nil, nil
	}
	who := w.fs.owners(want)
	var out []observation
	for _, n := range news {
		f := map[string]string{"user.id": n.s.uid, "user.name": w.fs.user(n.s.uid), "network.transport": "tcp"}
		if x, ok := who[n.s.inode]; ok {
			f["process.pid"], f["process.executable"], f["process.command_line"], f["process.name"], f["process.start"], f["container.id"] = strconv.Itoa(x.pid), x.exe, x.args, x.name, strconv.FormatUint(x.start, 10), x.container
			if x.exe != "" {
				f["process.name"] = filepath.Base(x.exe)
			}
		}
		o := observation{dataset: "linux.connections", category: "network", log: [3]string{"network_connection", "linux", ""}, fields: f}
		if n.listen {
			o.action = "listening"
			f["server.ip"], f["server.port"] = n.s.local.Addr().String(), strconv.Itoa(int(n.s.local.Port()))
			o.message = f["process.name"] + " accepts connections on " + n.s.local.String()
		} else {
			o.action, o.outcome = "connection", "success"
			f["network.direction"] = "outbound"
			f["source.ip"], f["source.port"] = n.s.local.Addr().String(), strconv.Itoa(int(n.s.local.Port()))
			f["destination.ip"], f["destination.port"] = n.s.remote.Addr().String(), strconv.Itoa(int(n.s.remote.Port()))
			o.message = f["process.name"] + " has connected to " + n.s.remote.String()
		}
		out = append(out, o)
	}
	return out, nil
}

func (a *Agent) watchConnections(ctx context.Context) error {
	w := &connections{fs: &procfs{root: a.proc}, open: map[string]time.Time{}, first: true, live: &a.live}
	return every(ctx, 2*a.fast, func() error {
		found, err := w.round(time.Now())
		if err != nil {
			return err
		}
		a.count("listening ports", len(w.ports))
		return a.report(found...)
	})
}
