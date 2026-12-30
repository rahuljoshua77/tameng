//go:build amd64 || arm64

package kernel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

const (
	cmdMapCreate, cmdMapLookup, cmdProgLoad, cmdTraceOpen = 0, 1, 5, 17
	mapArray, mapLRU, mapRing                             = 2, 9, 27
	progProbe, progTrace                                  = 2, 17
	ringSize                                              = 4 << 20
	initialPIDs                                           = 0xeffffffc // number of the PID namespace of the machine
	perfSetBPF, perfEnable                                = 0x40042408, 0x2400
)

// Numbers of system calls, and where a function finds its first arguments.
var bpfCall, perfCall, probeArgs = func() (uintptr, uintptr, [3]int) {
	if runtime.GOARCH == "arm64" {
		return 280, 241, [3]int{0, 8, 16}
	}
	return 321, 298, [3]int{112, 104, 96}
}()

func bpf(cmd uintptr, attr []byte) (int, error) {
	fd, _, e := syscall.Syscall(bpfCall, cmd, uintptr(unsafe.Pointer(&attr[0])), uintptr(len(attr)))
	if e != 0 {
		return -1, e
	}
	return int(fd), nil
}

// attr puts numbers of four and eight bytes one after the other.
func attr(size int, v ...any) []byte {
	b := make([]byte, 0, size)
	for _, x := range v {
		switch x := x.(type) {
		case int:
			b = binary.LittleEndian.AppendUint32(b, uint32(x))
		case uint64:
			b = binary.LittleEndian.AppendUint64(b, x)
		case string:
			b = append(b, append([]byte(x), make([]byte, 16-len(x))...)...)
		}
	}
	return append(b, make([]byte, size-len(b))...)
}

// address64 is for memory whose address the kernel reads out of other memory.
// Storing it here keeps it off the stack, which Go may move.
func address64(b []byte) uint64 {
	onHeap.Store(&b[0])
	return uint64(uintptr(unsafe.Pointer(&b[0])))
}

var onHeap atomic.Pointer[byte]

func newMap(kind, key, value, entries int, name string) (int, error) {
	fd, err := bpf(cmdMapCreate, attr(72, kind, key, value, entries, 0, 0, 0, name))
	if err != nil {
		return -1, fmt.Errorf("a map in the kernel: %w", err)
	}
	return fd, nil
}

func load(kind int, name string, code []byte) (int, error) {
	licence := []byte("GPL\x00") // see programs.go
	try := func(log []byte) (int, error) {
		level, at := 0, uint64(0)
		if log != nil {
			level, at = 1, address64(log)
		}
		fd, err := bpf(cmdProgLoad, attr(120, kind, len(code)/8, address64(code), address64(licence), level, len(log), at, 0, 0, name))
		runtime.KeepAlive(code)
		runtime.KeepAlive(licence)
		runtime.KeepAlive(log)
		return fd, err
	}
	fd, err := try(nil)
	if err == nil || errors.Is(err, syscall.EPERM) {
		return fd, err
	}
	log := make([]byte, 1<<20)
	if fd, again := try(log); again == nil {
		return fd, nil
	}
	said := bytes.TrimSpace(bytes.TrimRight(log, "\x00"))
	return -1, fmt.Errorf("the kernel refuses %s: %w: %s", name, err, said[max(0, len(said)-600):])
}

// Sensor receives what the kernel reports.
type Sensor struct {
	ring, lost, poll int
	fds              []int
	position         []byte // how far this side has read
	data             []byte // how far the kernel has written, and the records
	page             int
	once             sync.Once
}

// Open loads the programs. The names of those that this kernel does not take
// are in missing.
func Open() (s *Sensor, missing []string, err error) {
	var st syscall.Stat_t
	if err := syscall.Stat("/proc/self/ns/pid", &st); err != nil || st.Ino != initialPIDs {
		return nil, nil, errors.New("the agent runs in a container that does not see the processes of the machine")
	}
	raw, err := os.ReadFile("/sys/kernel/btf/vmlinux")
	if err != nil {
		return nil, nil, errors.New("this kernel does not describe itself (CONFIG_DEBUG_INFO_BTF), or is older than 5.8")
	}
	types, err := parseBTF(raw)
	if err != nil {
		return nil, nil, err
	}
	at := make(map[string]int, len(fields))
	for _, f := range fields {
		if at[f], err = types.offset(f); err != nil {
			return nil, nil, err
		}
	}
	// Before 5.11 the memory of the programs counts for this limit.
	_ = syscall.Setrlimit(8, &syscall.Rlimit{Cur: ^uint64(0), Max: ^uint64(0)})

	s = &Sensor{ring: -1, lost: -1, poll: -1, page: os.Getpagesize()}
	defer func() {
		if err != nil {
			s.Close()
			s = nil
		}
	}()
	keep := func(fd int, err error) (int, error) {
		if err == nil {
			s.fds = append(s.fds, fd)
			syscall.CloseOnExec(fd)
		}
		return fd, err
	}
	if s.ring, err = keep(newMap(mapRing, 0, 0, ringSize, "tameng_ring")); err != nil {
		if errors.Is(err, syscall.EPERM) {
			err = errors.New("the agent needs CAP_BPF and CAP_PERFMON for it")
		}
		return s, nil, err
	}
	if s.lost, err = keep(newMap(mapArray, 4, 8, 1, "tameng_lost")); err != nil {
		return s, nil, err
	}
	seen, err := keep(newMap(mapLRU, 24, 8, 8192, "tameng_seen"))
	if err != nil {
		return s, nil, err
	}
	if s.position, err = syscall.Mmap(s.ring, 0, s.page, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED); err != nil {
		return s, nil, err
	}
	if s.data, err = syscall.Mmap(s.ring, int64(s.page), s.page+2*ringSize, syscall.PROT_READ, syscall.MAP_SHARED); err != nil {
		return s, nil, err
	}
	if s.poll, err = keep(syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)); err != nil {
		return s, nil, err
	}
	if err = syscall.EpollCtl(s.poll, syscall.EPOLL_CTL_ADD, s.ring, &syscall.EpollEvent{Events: syscall.EPOLLIN, Fd: int32(s.ring)}); err != nil {
		return s, nil, err
	}
	for _, p := range programs {
		b := &builder{at: at, ring: s.ring, seen: seen, lost: s.lost, args: probeArgs, self: os.Getpid()}
		p.write(b)
		code, err2 := b.bytes()
		if err2 == nil {
			kind := progTrace
			if p.probe != "" {
				kind = progProbe
			}
			var fd int
			if fd, err2 = keep(load(kind, p.name, code)); err2 == nil {
				err2 = s.attach(p, fd, keep)
			}
		}
		if err2 != nil && p.needed {
			if errors.Is(err2, syscall.EPERM) || errors.Is(err2, syscall.EACCES) {
				err2 = fmt.Errorf("the agent needs CAP_BPF and CAP_PERFMON for it: %w", err2)
			}
			return s, nil, err2
		} else if err2 != nil {
			missing = append(missing, strings.TrimPrefix(p.name, "tameng_")+": "+err2.Error())
		}
	}
	return s, missing, nil
}

func (s *Sensor) attach(p program, prog int, keep func(int, error) (int, error)) error {
	if p.trace != "" {
		name := append([]byte(p.trace), 0)
		_, err := keep(bpf(cmdTraceOpen, attr(16, address64(name), prog)))
		runtime.KeepAlive(name)
		return err
	}
	b, err := os.ReadFile("/sys/bus/event_source/devices/kprobe/type")
	if err != nil {
		return errors.New("this kernel cannot probe its functions")
	}
	kind, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return err
	}
	name := append([]byte(p.probe), 0)
	a := make([]byte, 72)
	binary.LittleEndian.PutUint32(a, uint32(kind))
	binary.LittleEndian.PutUint32(a[4:], uint32(len(a)))
	binary.LittleEndian.PutUint64(a[56:], address64(name))
	const everybody, firstCPU, noGroup, cloexec = ^uintptr(0), 0, ^uintptr(0), 8
	r, _, e := syscall.Syscall6(perfCall, uintptr(unsafe.Pointer(&a[0])), everybody, firstCPU, noGroup, cloexec, 0)
	runtime.KeepAlive(name)
	if e != 0 {
		return e
	}
	fd, _ := keep(int(r), nil)
	for _, c := range [][2]uintptr{{perfSetBPF, uintptr(prog)}, {perfEnable, 0}} {
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), c[0], c[1]); e != 0 {
			return e
		}
	}
	return nil
}

// Run calls f for each event until the context ends.
func (s *Sensor) Run(ctx context.Context, f func(Event)) error {
	ready := make([]syscall.EpollEvent, 1)
	for ctx.Err() == nil {
		s.read(f)
		if _, err := syscall.EpollWait(s.poll, ready, 500); err != nil && err != syscall.EINTR {
			return err
		}
	}
	return ctx.Err()
}

func (s *Sensor) read(f func(Event)) {
	mine := (*uint64)(unsafe.Pointer(&s.position[0]))
	theirs := (*uint64)(unsafe.Pointer(&s.data[0]))
	records := s.data[s.page:]
	at := atomic.LoadUint64(mine)
	for at < atomic.LoadUint64(theirs) {
		o := at & (ringSize - 1)
		n := atomic.LoadUint32((*uint32)(unsafe.Pointer(&records[o])))
		if n>>31 == 1 {
			return // is still being written
		}
		size := uint64(n & (1<<30 - 1))
		if n>>30&1 == 0 {
			if e, ok := decode(records[o+8 : o+8+size]); ok {
				f(e)
			}
		}
		at += (size + 8 + 7) / 8 * 8
		atomic.StoreUint64(mine, at)
	}
}

// Lost says how many events did not fit because nobody read them in time.
func (s *Sensor) Lost() uint64 {
	key, value := make([]byte, 4), make([]byte, 8)
	_, err := bpf(cmdMapLookup, attr(32, s.lost, 0, address64(key), address64(value), uint64(0)))
	runtime.KeepAlive(key)
	runtime.KeepAlive(value)
	if err != nil {
		return 0
	}
	return binary.LittleEndian.Uint64(value)
}

// Inode is the number of a file, to compare with that of an event.
func Inode(path string) uint64 {
	var st syscall.Stat_t
	if syscall.Stat(path, &st) != nil {
		return 0
	}
	return st.Ino
}

// Close takes the programs out of the kernel again. This also happens by
// itself when the agent ends, in whatever way.
func (s *Sensor) Close() {
	s.once.Do(func() {
		for i := len(s.fds) - 1; i >= 0; i-- {
			syscall.Close(s.fds[i])
		}
		for _, m := range [][]byte{s.data, s.position} {
			if m != nil {
				_ = syscall.Munmap(m)
			}
		}
	})
}
