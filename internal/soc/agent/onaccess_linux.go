//go:build amd64 || arm64

package agent

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// The kernel tells the agent about files through fanotify: after somebody has
// written one, and, if the configuration wants it, before a program starts. In
// that case the program waits for the answer. An answer that takes too long is
// yes, and so is the end of the agent: a machine on which nothing starts any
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
			buf := make([]byte, 64<<10)
			for ctx.Err() == nil {
				err := n.read(buf, func(e fanEvent) {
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
				if err != nil && ctx.Err() == nil {
					slog.Error("files are no longer looked at while they are written", "error", err)
					return
				}
			}
		})
		slog.Info("files are looked at as soon as they are written", "places", marked)
	}
	return nil
}

// prevent has the kernel ask before each start of a program.
func (a *Agent) prevent(ctx context.Context, wg *sync.WaitGroup, h *hunter) error {
	g, err := openFanotify(fanContent)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { g.f.Close() })
	d := &gatekeeper{h: h, n: g, known: map[string]bool{}, busy: make(chan struct{}, 16)}
	if err := d.cover(); err != nil {
		g.f.Close()
		return err
	}
	wg.Go(func() { // containers bring file systems of their own
		_ = every(ctx, 3*a.fast, func() error { return d.cover() })
	})
	wg.Go(func() {
		buf := make([]byte, 64<<10)
		for ctx.Err() == nil {
			if err := g.read(buf, d.ask); err != nil && ctx.Err() == nil {
				slog.Error("programs are no longer checked before they start", "error", err)
				g.f.Close() // everything that waits may go on
				return
			}
		}
	})
	slog.Info("programs are checked before they start")
	return nil
}

// gatekeeper decides whether a program may start.
type gatekeeper struct {
	h      *hunter
	n      *fanotify
	mu     sync.Mutex
	known  map[string]bool // file with its times and size -> refused
	marked map[string]bool // file systems
	busy   chan struct{}
}

// cover marks all file systems from which something can be started.
func (d *gatekeeper) cover() error {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	defer f.Close()
	now, done := map[string]bool{}, 0
	for s := bufio.NewScanner(f); s.Scan(); {
		l := strings.Fields(s.Text())
		i := slices.Index(l, "-")
		if i < 6 || i+1 >= len(l) || slices.Contains([]string{"proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "tracefs", "debugfs", "bpf", "securityfs", "pstore", "configfs", "fusectl", "hugetlbfs", "autofs", "binfmt_misc", "nsfs", "rpc_pipefs"}, l[i+1]) {
			continue
		}
		dev := l[2]
		if now[dev] {
			continue
		}
		path := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(l[4])
		if d.marked[dev] || d.n.mark(path, fanExecPerm) == nil {
			now[dev] = true
			done++
		}
	}
	d.marked = now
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
		d.h.a.add("malware_skipped", 1)
		d.answer(e, false)
		e.file.Close()
		return
	}
	go func() {
		defer func() { <-d.busy }()
		defer e.file.Close()
		result := make(chan *Finding, 1)
		path := nameOf(e.file)
		go func() {
			f, err := d.h.s.File(e.file, path)
			if err != nil {
				f = nil
			}
			result <- f
		}()
		late := time.NewTimer(verdictWithin)
		defer late.Stop()
		var f *Finding
		select {
		case f = <-result:
		case <-late.C:
			d.h.a.add("malware_too_late", 1)
			d.answer(e, false)
			f = <-result // the file must stay open until then
			if f != nil {
				d.h.found(f, "started", d.process(e.pid))
			}
			return
		}
		no := f != nil && (f.Severity == "high" || f.Severity == "critical") && !essential(path)
		d.answer(e, no)
		d.mu.Lock()
		if len(d.known) > 100_000 {
			clear(d.known)
		}
		d.known[key] = no
		d.mu.Unlock()
		if no {
			d.h.found(f, "refused", d.process(e.pid))
		}
	}()
}

// process describes who wanted to start the program. It is still what it was
// before, so its command line says nothing about the new one.
func (d *gatekeeper) process(pid int) *process {
	fs := &procfs{root: d.h.a.proc}
	x, ok := fs.stat(pid)
	if !ok {
		return &process{pid: pid}
	}
	fs.fill(&x)
	x.args = ""
	return &x
}
