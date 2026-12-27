package logs

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// The real journalctl exists on Linux only, so a script takes its place.
func TestSystemLogIsReadThroughJournalctl(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no shell")
	}
	dir := t.TempDir()
	script := "#!/bin/sh\necho 'Jan  5 08:00:00 web sshd[1]: Failed password for synthetic from 203.0.113.9 port 4000 ssh2'\nexec sleep 60\n"
	if err := os.WriteFile(filepath.Join(dir, "journalctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	files, _ := Discover()
	if len(files) == 0 {
		t.Fatal("the system log was not found")
	}
	var n atomic.Int32
	r := NewReader(func(e Event) {
		if e.Kind == Login && e.Failed && e.IP.String() == "203.0.113.9" {
			n.Add(1)
		}
	})
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx, Config{Files: []string{Journald}}); close(done) }()
	for range 500 {
		if n.Load() > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("does not stop")
	}
	if n.Load() != 1 {
		t.Fatalf("%d events, %+v", n.Load(), r.Sources())
	}
}
