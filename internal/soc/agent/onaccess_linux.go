//go:build amd64 || arm64

package agent

import (
	"bufio"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/rahuljoshua77/tameng/internal/soc/malware"
)

// The kernel tells the agent about files through fanotify: after somebody has
// written one, and, if the configuration wants it, before a program starts. In
// that case the program waits for the answer. An answer that takes too long is
// yes, and so is the end of the one who answers: a machine on which nothing starts any
// more would be worse than what this protects against.

const (
	fanCloexec, fanNonblock, fanContent = 0x1, 0x2, 0x4
	fanAdd, fanFilesystem, fanMount     = 0x1, 0x100, 0x10
	fanCloseWrite, fanExecPerm          = 0x8, 0x40000
	fanAllow, fanDeny                   = 1, 2
	fanEventLen                         = 24
	verdictWithin                       = 3 * time.Second
)

type fanotify struct{ f *os.File }

func openFanotify(class uint) (*fanotify, error) {
	fd, _, e := syscall.Syscall(syscall.SYS_FANOTIFY_INIT, uintptr(class|fanCloexec|fanNonblock), uintptr(syscall.O_RDONLY|syscall.O_CLOEXEC), 0)
	if e != 0 {
		return nil, fmt.Errorf("fanotify, which needs CAP_SYS_ADMIN: %w", e)
	}
	return &fanotify{os.NewFile(fd, "fanotify")}, nil
}

func (n *fanotify) mark(path string, mask uint64) error {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	c, err := n.f.SyscallConn()
	if err != nil {
		return err
	}
	var e syscall.Errno
	err = c.Control(func(fd uintptr) {
		for _, how := range []uintptr{fanFilesystem, fanMount} { // the first one since Linux 4.20
			if _, _, e = syscall.Syscall6(syscall.SYS_FANOTIFY_MARK, fd, fanAdd|how, uintptr(mask), ^uintptr(99), uintptr(unsafe.Pointer(p)), 0); e != syscall.EINVAL {
				return
			}
		}
	})
	if err == nil && e != 0 {
		err = e
	}
	return err
}

type fanEvent struct {
	mask uint64
	file *os.File // nil after an overflow
	pid  int
}

func (n *fanotify) read(buf []byte, do func(fanEvent)) error {
	k, err := n.f.Read(buf)
	if err != nil {
		return err
	}
	for b := buf[:k]; len(b) >= fanEventLen; {
		size := int(binary.NativeEndian.Uint32(b))
		if size < fanEventLen || size > len(b) {
			return errors.New("fanotify: the kernel speaks another language")
		}
		e := fanEvent{mask: binary.NativeEndian.Uint64(b[8:]), pid: int(int32(binary.NativeEndian.Uint32(b[20:])))}
		if fd := int32(binary.NativeEndian.Uint32(b[16:])); fd >= 0 {
			e.file = os.NewFile(uintptr(fd), "")
		}
		do(e)
		b = b[size:]
	}
	return nil
}

// follow reads until the group is closed. The kernel opens each file it tells
// about, and that can fail for a single one; only a failure that stays ends it.
func (n *fanotify) follow(do func(fanEvent)) error {
	buf := make([]byte, 64<<10)
	for failed := 0; ; {
		err := n.read(buf, do)
		switch {
		case err == nil:
			failed = 0
		case errors.Is(err, os.ErrClosed) || failed == 100:
			return err
		default:
			failed++
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func nameOf(f *os.File) string {
	p, _ := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
	return strings.TrimSuffix(p, " (deleted)")
}

// within says whether a path lies in one of the directories that patterns name.
func within(path string, patterns []string) bool {
	for {
		if slices.ContainsFunc(patterns, func(p string) bool { ok, _ := filepath.Match(p, path); return ok }) {
			return true
		}
		up := filepath.Dir(path)
		if up == path {
			return false
		}
		path = up
	}
}

func (a *Agent) onAccess(ctx context.Context, wg *sync.WaitGroup, h *hunter) error {
	n, err := openFanotify(0)
	if err != nil {
		return err
	}
	root := strings.TrimSuffix(a.conf.Integrity.Root, "/")
	marked := 0
	for _, p := range a.conf.Malware.Paths {
		l, _ := filepath.Glob(root + p)
		for _, d := range l {
			if err := n.mark(d, fanCloseWrite); err == nil {
				marked++
			}
		}
	}
	context.AfterFunc(ctx, func() { n.f.Close() })
	if marked == 0 {
		n.f.Close()
	} else {
		w := &integrity{ignore: append([]string{a.conf.DataDir + "/*"}, a.conf.Malware.Ignore...)}
		wg.Go(func() {
			err := n.follow(func(e fanEvent) {
				if e.file == nil {
					a.add("malware_skipped", 1) // more than the kernel could remember
					return
				}
				path := strings.TrimPrefix(nameOf(e.file), root)
				if e.pid == os.Getpid() || !within(path, a.conf.Malware.Paths) || w.ignored(path) {
					e.file.Close()
					return
				}
				a.suspect(suspect{path: path, how: "written", file: e.file})
			})
			if ctx.Err() == nil {
				slog.Error("files are no longer looked at while they are written", "error", err)
			}
		})
		slog.Info("files are looked at as soon as they are written", "places", marked)
	}
	return nil
}

// The one who decides whether a program may start must never wait for a program
// to start. The agent itself does: it calls nft, dpkg and others, and while it
// does, Go cannot always run anything else. A child that has not started yet
// even keeps the questions of the kernel open when the agent is killed. Then
// nothing starts on the machine any more, and nothing can be done about it.
//
// So a process of its own decides, the gatekeeper. It starts no program, and
// nobody else holds what the kernel gave it. When it ends, for whatever reason,
// the kernel lets everything through.

// order is what the gatekeeper is told, in one line.
type order struct {
	Rules []string `json:"rules"`
	MaxMB int      `json:"max_mb"`
	Proc  string   `json:"proc"`
	Every int      `json:"every_ms"` // between two looks for new file systems
}

// note is what it says, one in each line.
type note struct {
	Failed  string          `json:"failed,omitempty"`
	Ready   bool            `json:"ready,omitempty"`
	Skipped int64           `json:"skipped,omitempty"` // in all, like the next one
	Late    int64           `json:"late,omitempty"`
	How     string          `json:"how,omitempty"`
	File    *Finding        `json:"file,omitempty"`
	Matches []malware.Match `json:"matches,omitempty"`
	Mode    fs.FileMode     `json:"mode,omitempty"`
	Owner   string          `json:"owner,omitempty"`
	PID     int             `json:"pid,omitempty"`
	Start   uint64          `json:"start,omitempty"`
	UID     string          `json:"uid,omitempty"`
	Box     string          `json:"container,omitempty"`
}

const (
	aliveEvery = time.Second
	aliveUntil = 10 * time.Second // without a word the gatekeeper is ended
)

// prevent has the kernel ask before each start of a program. It returns when
// the gatekeeper is at work, and starts it again if it should end.
func (a *Agent) prevent(ctx context.Context, wg *sync.WaitGroup, h *hunter) error {
	ready := make(chan error, 1)
	wg.Go(func() {
		started, wait := false, time.Second
		for {
			began := time.Now()
			err := a.gatekeeper(ctx, h, func() {
				if !started {
					started = true
					ready <- nil
				}
				a.mu.Lock()
				delete(a.problems, preventionPart)
				a.mu.Unlock()
			})
			if !started { // trying again would not help
				ready <- err
				return
			}
			if ctx.Err() != nil {
				return
			}
			slog.Error("programs are not checked before they start for the moment", "error", err, "wait", wait.String())
			a.mu.Lock()
			a.problems[preventionPart] = problem{text: err.Error()}
			a.mu.Unlock()
			if time.Since(began) > 5*time.Minute {
				wait = time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			wait = min(2*wait, 5*time.Minute)
		}
	})
	err := <-ready
	if err == nil {
		slog.Info("programs are checked before they start")
	}
	return err
}

// gatekeeper runs the process until it ends.
func (a *Agent) gatekeeper(ctx context.Context, h *hunter, begun func()) error {
	c := exec.Command("/proc/self/exe", "agent", GatekeeperCommand)
	c.Stderr = os.Stderr
	in, err := c.StdinPipe() // it ends when this is closed, also by the end of the agent
	if err != nil {
		return err
	}
	out, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	if err := c.Start(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Process.Kill() })
	defer stop()
	silent := time.AfterFunc(6*aliveUntil, func() { _ = c.Process.Kill() }) // reading the rules takes a moment
	defer silent.Stop()
	b, err := json.Marshal(order{a.conf.Malware.Rules, a.conf.Malware.MaxMB, a.proc, int((3 * a.fast).Milliseconds())})
	if err == nil {
		_, err = in.Write(append(b, '\n'))
	}
	failed := ""
	var skipped, late int64
	for d := json.NewDecoder(out); err == nil; {
		var n note
		if err = d.Decode(&n); err != nil {
			break
		}
		silent.Stop() // while this side works
		if n.Skipped > skipped {
			a.add("malware_skipped", int(n.Skipped-skipped))
		}
		if n.Late > late {
			a.add("malware_too_late", int(n.Late-late))
		}
		skipped, late = n.Skipped, n.Late
		switch {
		case n.Failed != "":
			failed = n.Failed
		case n.Ready:
			begun()
		case n.File != nil:
			n.File.Matches, n.File.mode, n.File.owner = n.Matches, n.Mode, n.Owner
			h.found(n.File, n.How, &process{pid: n.PID, start: n.Start, uid: n.UID, container: n.Box})
		}
		silent.Reset(aliveUntil)
	}
	_ = c.Process.Kill()
	_ = in.Close()
	end := c.Wait()
	if failed != "" {
		return errors.New(failed)
	}
	return fmt.Errorf("the gatekeeper has ended: %w", cmp.Or(end, err))
}

// Gatekeeper is the process that decides. It ends with its input.
func Gatekeeper(in io.Reader, out io.Writer) error {
	r := bufio.NewReader(in)
	line, err := r.ReadBytes('\n')
	if err != nil {
		return err
	}
	var o order
	if err := json.Unmarshal(line, &o); err != nil {
		return err
	}
	d := &gatekeeper{proc: o.Proc, known: map[string]bool{}, busy: make(chan struct{}, 16), notes: make(chan note, 1000)}
	begin := func() error {
		if d.s, err = NewScanner(o.Rules, o.MaxMB); err != nil {
			return err
		}
		if d.n, err = openFanotify(fanContent); err != nil {
			return err
		}
		return d.cover()
	}
	w := json.NewEncoder(out)
	if err := begin(); err != nil {
		return w.Encode(note{Failed: err.Error()})
	}
	go func() { // containers bring file systems of their own
		for range time.Tick(time.Duration(max(o.Every, 10)) * time.Millisecond) {
			_ = d.cover()
		}
	}()
	end := make(chan error, 3)
	go func() { _, err := io.Copy(io.Discard, r); end <- err }()
	go func() {
		end <- d.n.follow(func(e fanEvent) {
			d.since.Store(time.Now().UnixNano())
			d.ask(e)
			d.since.Store(0)
		})
	}()
	go func() { // apart from the answers, because the agent may not read for a while
		err := w.Encode(note{Ready: true})
		for alive := time.NewTicker(aliveEvery); err == nil; {
			var n note
			select {
			case n = <-d.notes:
			case <-alive.C:
				if at := d.since.Load(); at != 0 && time.Since(time.Unix(0, at)) > 2*verdictWithin {
					end <- errors.New("a question about a program takes too long")
					return
				}
			}
			n.Skipped, n.Late = d.skipped.Load(), d.late.Load()
			err = w.Encode(n)
		}
		end <- err
	}()
	return <-end // the end of the process closes everything, and what waits may go on
}

// gatekeeper decides whether a program may start.
type gatekeeper struct {
	s             *Scanner
	proc          string
	n             *fanotify
	mu            sync.Mutex
	known         map[string]bool // file with its times and size -> refused
	busy          chan struct{}
	notes         chan note
	skipped, late atomic.Int64
	since         atomic.Int64 // when it has taken up the present question, or 0
}

func (d *gatekeeper) tell(f *Finding, how string, pid int) {
	p := d.process(pid)
	select {
	case d.notes <- note{How: how, File: f, Matches: f.Matches, Mode: f.mode, Owner: f.owner, PID: p.pid, Start: p.start, UID: p.uid, Box: p.container}:
	default: // the answer counts, not the report
		d.skipped.Add(1)
	}
}

// unmangle undoes how mountinfo writes the characters that separate its fields.
var unmangle = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

// cover marks all file systems from which something can be started.
func (d *gatekeeper) cover() error {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	defer f.Close()
	// Every file system is marked anew each time: the numbers of those that are
	// gone are given to new ones, and a mark that is there already costs nothing.
	now, done := map[string]bool{}, 0
	s := bufio.NewScanner(f)
	s.Buffer(nil, 1<<20) // the line of a container's file system names all its layers
	for s.Scan() {
		l := strings.Fields(s.Text())
		i := slices.Index(l, "-")
		if i < 6 || i+1 >= len(l) || slices.Contains([]string{"proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "tracefs", "debugfs", "bpf", "securityfs", "pstore", "configfs", "fusectl", "hugetlbfs", "autofs", "binfmt_misc", "nsfs", "rpc_pipefs",
			// A question about a file may take for ever on these.
			"nfs", "nfs4", "cifs", "smb3", "ceph", "afs", "9p"}, l[i+1]) || strings.HasPrefix(l[i+1], "fuse") {
			continue
		}
		dev := l[2]
		if now[dev] {
			continue
		}
		path := unmangle.Replace(l[4])
		if d.n.mark(path, fanExecPerm) == nil {
			now[dev] = true
			done++
		}
	}
	if done == 0 {
		return errors.New("the kernel does not let the agent check programs before they start; it needs CONFIG_FANOTIFY_ACCESS_PERMISSIONS and Linux 5.0")
	}
	return nil
}

func (d *gatekeeper) answer(e fanEvent, refuse bool) {
	b := make([]byte, 8)
	binary.NativeEndian.PutUint32(b, uint32(e.file.Fd()))
	binary.NativeEndian.PutUint32(b[4:], fanAllow)
	if refuse {
		binary.NativeEndian.PutUint32(b[4:], fanDeny)
	}
	if _, err := d.n.f.Write(b); err != nil && !errors.Is(err, os.ErrClosed) && !errors.Is(err, syscall.ENOENT) {
		slog.Error("the kernel does not take the answer about a program", "error", err)
	}
}

func (d *gatekeeper) ask(e fanEvent) {
	if e.file == nil {
		return
	}
	if e.mask&fanExecPerm == 0 {
		e.file.Close()
		return
	}
	var st syscall.Stat_t
	if e.pid == os.Getpid() || syscall.Fstat(int(e.file.Fd()), &st) != nil {
		d.answer(e, false)
		e.file.Close()
		return
	}
	key := fmt.Sprint(st.Dev, st.Ino, st.Size, st.Mtim, st.Ctim)
	d.mu.Lock()
	refused, known := d.known[key]
	d.mu.Unlock()
	if known && !refused {
		d.answer(e, false)
		e.file.Close()
		return
	}
	select {
	case d.busy <- struct{}{}:
	default: // sixteen at once are enough; nothing waits for its turn
		d.skipped.Add(1)
		d.answer(e, false)
		e.file.Close()
		return
	}
	go func() {
		defer func() { <-d.busy }()
		defer e.file.Close()
		// The rules are decided long before the checksum of a large file is there.
		verdict := make(chan string, 1)
		result := make(chan *Finding, 1)
		path := nameOf(e.file)
		refuses := func(severity string) bool {
			return (severity == "high" || severity == "critical") && !essential(path)
		}
		go func() {
			f, err := d.s.file(e.file, path, func(severity string) { verdict <- severity })
			if err != nil {
				f = nil
			}
			result <- f
		}()
		late := time.NewTimer(verdictWithin)
		defer late.Stop()
		var f *Finding
		no, read := false, false
		select {
		case severity := <-verdict:
			no = refuses(severity)
		case f = <-result:
			no, read = f != nil && refuses(f.Severity), true
		case <-late.C:
			d.late.Add(1)
			d.answer(e, false)
			f = <-result // the file must stay open until then
			if f != nil {
				d.tell(f, "started", e.pid)
			}
			return
		}
		d.answer(e, no)
		d.mu.Lock()
		if len(d.known) > 100_000 {
			clear(d.known)
		}
		d.known[key] = no
		d.mu.Unlock()
		if !read {
			f = <-result
		}
		if no && f != nil {
			d.tell(f, "refused", e.pid)
		}
	}()
}

// process describes who wanted to start the program. It is still what it was
// before, so its command line says nothing about the new one.
func (d *gatekeeper) process(pid int) *process {
	p := &procfs{root: d.proc}
	x, ok := p.stat(pid)
	if !ok {
		return &process{pid: pid}
	}
	p.fill(&x)
	x.args = ""
	return &x
}
