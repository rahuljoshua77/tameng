//go:build amd64 || arm64

package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// With the kernel itself: a file is looked at once it was written, and a program
// with the mark does not start. Needs the rights of root.
func TestOnAccess(t *testing.T) {
	n, err := openFanotify(0)
	if err != nil {
		t.Skip(err)
	}
	n.f.Close()
	dir := t.TempDir()
	rule := filepath.Join(dir, "mark.yar")
	if err := os.WriteFile(rule, []byte(`rule mark { meta: severity = "high" strings: $m = "tameng-test-mark" condition: $m }`), 0o600); err != nil {
		t.Fatal(err)
	}
	watched := filepath.Join(dir, "watched")
	if err := os.Mkdir(watched, 0o755); err != nil {
		t.Fatal(err)
	}
	a := testAgent(t, Config{SpoolMB: 16, Malware: Malware{On: true, Hours: 1, MaxMB: 8, Paths: []string{watched}, Rules: []string{rule}, Prevent: true}}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.watchMalware(ctx) }()
	defer func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
		// Without the agent everything may start again.
		if t.Skipped() {
			return
		}
		if err := exec.Command(filepath.Join(watched, "marked")).Run(); err != nil {
			t.Errorf("after the end of the agent: %v", err)
		}
	}()
	until(t, "the first walk", func() bool { return exists(filepath.Join(a.conf.DataDir, "malware.json")) })
	time.Sleep(100 * time.Millisecond)

	if err := os.WriteFile(filepath.Join(watched, "a.txt"), []byte(marked), 0o600); err != nil {
		t.Fatal(err)
	}
	// The agent leaves out what it has written itself, so somebody else has to.
	if out, err := exec.Command("cp", filepath.Join(watched, "a.txt"), filepath.Join(watched, "b.txt")).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	until(t, "the file that was written", func() bool { return a.status().Counts["malware_found"] == 1 })

	if why := a.status().Problems["malware prevention"]; why != "" {
		if os.Getenv("TAMENG_TEST_KERNEL") != "" {
			t.Fatal(why)
		}
		t.Skip(why)
	}
	for name, extra := range map[string]string{"clean": "", "marked": "tameng-test-mark"} {
		if err := os.WriteFile(filepath.Join(watched, name), []byte("#!/bin/sh\nexit 0 # "+extra+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		if err := exec.Command(filepath.Join(watched, "clean")).Run(); err != nil {
			t.Fatalf("a harmless program did not start: %v", err)
		}
		if err := exec.Command(filepath.Join(watched, "marked")).Run(); !errors.Is(err, syscall.EPERM) {
			t.Fatalf("a program with the mark: %v", err)
		}
	}
	until(t, "the report", func() bool { return a.status().Counts["malware_found"] >= 2 })
	recs, err := a.q.Read(100, 0)
	if err != nil {
		t.Fatal(err)
	}
	all := ""
	for _, r := range recs {
		all += string(r.Data)
	}
	if !strings.Contains(all, "was not allowed to start") || !strings.Contains(all, "b.txt was written") {
		t.Error(all)
	}
	if n := a.status().Counts["malware_too_late"]; n != 0 {
		t.Errorf("%d programs had to wait too long", n)
	}
}
