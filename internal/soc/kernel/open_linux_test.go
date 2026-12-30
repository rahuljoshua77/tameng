//go:build amd64 || arm64

package kernel

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// The test starts itself again to do what the sensor should see.
func TestMain(m *testing.M) {
	switch what, arg, _ := strings.Cut(os.Getenv("TAMENG_TEST_AS"), " "); what {
	case "":
		os.Exit(m.Run())
	case "connect":
		for range 3 {
			c, err := net.Dial("tcp", arg)
			if err != nil {
				fmt.Println(err)
				os.Exit(1)
			}
			c.Close()
		}
	case "attach":
		pid, _ := strconv.Atoi(arg)
		f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		f.Close()
	case "memory": // start a program that has no file
		name := []byte("tameng-test\x00")
		number := uintptr(319)
		if probeArgs[0] == 0 {
			number = 279
		}
		fd, _, e := syscall.Syscall(number, uintptr(unsafe.Pointer(&name[0])), 0, 0)
		b, err := os.ReadFile("/bin/true")
		if e != 0 || err != nil {
			os.Exit(1)
		}
		if _, err := syscall.Write(int(fd), b); err != nil {
			os.Exit(1)
		}
		fmt.Println(syscall.Exec(fmt.Sprintf("/proc/self/fd/%d", fd), []string{"true"}, nil))
		os.Exit(1)
	}
}

func as(what string) *exec.Cmd {
	c := exec.Command("/proc/self/exe")
	c.Env = append(os.Environ(), "TAMENG_TEST_AS="+what)
	return c
}

func TestSensor(t *testing.T) {
	s, missing, err := Open()
	if err != nil {
		if os.Getenv("TAMENG_TEST_KERNEL") == "1" {
			t.Fatal(err)
		}
		t.Skip(err)
	}
	defer s.Close()
	if len(missing) > 0 {
		t.Errorf("not taken: %q", missing)
	}
	var mu sync.Mutex
	var all []Event
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Run(ctx, func(e Event) { mu.Lock(); all = append(all, e); mu.Unlock() })
	}()
	defer func() { stop(); <-done }()
	seen := func(what string, want int, fits func(Event) bool) (e Event) {
		t.Helper()
		n := 0
		for range 40 {
			mu.Lock()
			n = 0
			for _, x := range all {
				if fits(x) {
					e, n = x, n+1
				}
			}
			mu.Unlock()
			if n >= want {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if n != want {
			t.Errorf("%s: %d events, want %d", what, n, want)
		}
		return e
	}
	run := func(c *exec.Cmd) int {
		t.Helper()
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v: %s", c.Args, err, out)
		}
		return c.Process.Pid
	}

	// A program that has ended before anybody could look.
	c := exec.Command("/bin/echo", "tameng test", strings.Repeat("x", 600))
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	pid := run(c)
	e := seen("a short program", 1, func(e Event) bool { return e.Kind == Exec && e.PID == pid })
	if e.File != "/bin/echo" || !strings.HasPrefix(e.Args, "/bin/echo tameng test xxx") || len(e.Args) > maxArgs || e.UID != 65534 || e.EUID != 65534 || e.Caps != 0 || e.Parent != os.Getpid() || e.Links == 0 || e.Mode&0o111 == 0 || e.Remote.IsValid() || e.Nested != 0 || e.Inode != Inode("/bin/echo") {
		t.Errorf("%+v", e)
	}

	c = exec.Command("sleep", "0.3")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", c.Process.Pid))
	_ = c.Wait()
	e = seen("sleep", 1, func(e Event) bool { return e.Kind == Exec && e.PID == c.Process.Pid })
	if f := strings.Fields(string(b)); len(f) < 22 || f[21] != strconv.FormatUint(e.Start/1e7, 10) || e.Time < e.Start || e.UID != uint32(os.Getuid()) {
		t.Errorf("start %d, but /proc says %v", e.Start/1e7, f)
	}

	l, err := net.Listen("tcp", ownAddress(t)+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	pid = run(as("connect " + l.Addr().String()))
	seen("three connections to the same place", 1, func(e Event) bool {
		return e.Kind == Connect && e.PID == pid && e.Remote.String() == l.Addr().String()
	})

	for range 300 {
		run(exec.Command("/bin/true"))
	}
	seen("300 programs in a row", 300, func(e Event) bool { return e.Kind == Exec && e.File == "/bin/true" })
	if n := s.Lost(); n != 0 {
		t.Errorf("%d events lost", n)
	}

	// What follows looks like an attack, so it is done only on the machines of GitHub.
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return
	}
	pid = run(as("memory"))
	e = seen("a program without a file", 1, func(e Event) bool { return e.Kind == Exec && e.PID == pid && e.Links == 0 })
	if e.Name != "memfd:tameng-test" {
		t.Errorf("%+v", e)
	}
	other := exec.Command("sleep", "5")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	pid = run(as(fmt.Sprint("attach ", other.Process.Pid)))
	_ = other.Process.Kill()
	_ = other.Wait()
	e = seen("a look into the memory of another process", 1, func(e Event) bool { return e.Kind == Attach && e.PID == pid })
	if e.Target != other.Process.Pid || e.TargetComm != "sleep" {
		t.Errorf("%+v", e)
	}
	c1, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	f, err := c1.(*net.TCPConn).File()
	if err != nil {
		t.Fatal(err)
	}
	c = exec.Command("/bin/sh", "-c", "exit 0")
	c.Stdin = f
	pid = run(c)
	e = seen("a shell with a connection as its input", 1, func(e Event) bool { return e.Kind == Exec && e.PID == pid })
	if e.Remote.String() != l.Addr().String() {
		t.Errorf("%+v", e)
	}
	if again, _, err := Open(); err != nil {
		t.Error(err)
	} else {
		again.Close()
	}
	_ = exec.Command("modprobe", "-r", "dummy").Run()
	if out, err := exec.Command("modprobe", "dummy").CombinedOutput(); err != nil {
		t.Logf("no module to load here: %s", out)
	} else {
		e = seen("a module", 1, func(e Event) bool { return e.Kind == Module && e.Module == "dummy" })
		t.Logf("module: %+v", e)
	}
}

// ownAddress is one that is not the loopback, which is left out on purpose.
func ownAddress(t *testing.T) string {
	l, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(l, func(a net.Addr) bool {
		n, ok := a.(*net.IPNet)
		return ok && !n.IP.IsLoopback() && n.IP.To4() != nil
	})
	if i < 0 {
		t.Skip("the machine has no address")
	}
	return l[i].(*net.IPNet).IP.String()
}
