//go:build amd64 || arm64

package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/kernel"
)

// With the kernel itself: programs that have ended long before the agent looks
// are reported, each of them once, and an ordinary way to become root is none
// through a hole.
func TestKernel(t *testing.T) {
	s, _, err := kernel.Open()
	if err != nil {
		if os.Getenv("TAMENG_TEST_KERNEL") == "1" {
			t.Fatal(err)
		}
		t.Skip(err)
	}
	s.Close()
	a := testAgent(t, Config{SpoolMB: 16, Processes: true, Connections: true}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 2)
	go func() { done <- a.watchKernel(ctx) }()
	until(t, "the sensor", a.live.on.Load)
	go func() { done <- a.watchProcesses(ctx) }()
	time.Sleep(100 * time.Millisecond)
	defer a.q.Close()
	defer func() {
		cancel()
		for range 2 {
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		}
	}()

	if err := exec.Command("/bin/echo", "tameng-short").Run(); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("sh", "-c", "sleep 0.2; : tameng-long").Run(); err != nil {
		t.Fatal(err)
	}
	// su belongs to root and has the setuid bit, so it is root at once.
	c := exec.Command("/bin/sh", "-c", "/bin/su --version tameng-su; true")
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	if err := c.Run(); err != nil {
		t.Fatal(err)
	}
	var l []string // reading takes them out of the queue
	spool := func() []string {
		recs, err := a.q.Read(1000, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			l = append(l, string(r.Data))
		}
		return l
	}
	count := func(texts ...string) (n int) {
	next:
		for _, l := range spool() {
			for _, x := range texts {
				if !strings.Contains(l, x) {
					continue next
				}
			}
			n++
		}
		return n
	}
	until(t, "su", func() bool { return count("/bin/su --version tameng-su", `su\"`) > 0 })
	time.Sleep(10 * a.fast)
	if n := count("/bin/echo tameng-short", "process.hash.sha256"); n != 1 {
		t.Errorf("a short program: %d reports with its checksum", n)
	}
	if n := count("sleep 0.2; : tameng-long", "process_creation"); n < 1 {
		t.Error("a program that ran for a while was not reported")
	}
	if n := count("root-gained"); n != 0 {
		t.Errorf("%d times root through a hole: %s", n, strings.Join(spool(), "\n"))
	}
	if t.Failed() {
		t.Log(strings.Join(spool(), "\n"))
	}
}
