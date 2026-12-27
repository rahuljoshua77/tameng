package tail

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type sink struct {
	mu   sync.Mutex
	got  []string
	keys map[string]string
	fail int
	t    *testing.T
}

func (s *sink) take(_ context.Context, l []Line) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail > 0 {
		s.fail--
		return errors.New("not now")
	}
	for _, x := range l {
		if old, twice := s.keys[x.Key]; twice {
			if old != x.Data {
				s.t.Errorf("the key %s belongs to %q and to %q", x.Key, old, x.Data)
			}
			continue
		}
		s.keys[x.Key] = x.Data
		s.got = append(s.got, x.Data)
	}
	return nil
}

func (s *sink) wait(want string) {
	s.t.Helper()
	var got string
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		s.mu.Lock()
		got = strings.Join(s.got, " ")
		s.mu.Unlock()
		if got == want {
			return
		}
	}
	s.t.Fatalf("got  %s\nwant %s", got, want)
}

func add(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

func run(t *testing.T, dir, pattern string, s *sink) (stop func()) {
	t.Helper()
	f, err := New([]Watch{{Path: filepath.Join(dir, pattern)}}, filepath.Join(dir, "positions"))
	if err != nil {
		t.Fatal(err)
	}
	f.poll, f.scan = 5*time.Millisecond, 20*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx, s.take) }()
	return func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

func TestRotationTruncationAndRestart(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "a.log")
	s := &sink{t: t, keys: map[string]string{}}
	add(t, log, "before\n")
	stop := run(t, dir, "*.log", s)
	time.Sleep(50 * time.Millisecond)
	add(t, log, "one\ntw")
	s.wait("one")
	add(t, log, "o\n")
	s.wait("one two")

	// Renamed, and the program still writes into the old file for a moment.
	old, _ := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0)
	if err := os.Rename(log, log+".1"); err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(old, "three\n")
	s.wait("one two three")
	add(t, log, "four\n")
	s.wait("one two three four")
	old.Close()

	// Emptied, as with copytruncate. Equal positions must not look like repeats.
	if err := os.Truncate(log, 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	add(t, log, "five\n")
	s.wait("one two three four five")
	stop()

	// While it does not run: more lines, a rotation and a new file.
	add(t, log, "six\n")
	if err := os.Rename(log, log+".1"); err != nil {
		t.Fatal(err)
	}
	add(t, log, "seven\n")
	add(t, filepath.Join(dir, "b.log"), "eight\n")
	stop = run(t, dir, "*.log", s)
	s.wait("one two three four five six seven eight")
	s.mu.Lock()
	s.fail = 1
	s.mu.Unlock()
	add(t, log, "nine\n")
	s.wait("one two three four five six seven eight nine")
	stop()
}

func TestLongLines(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "a.log")
	add(t, log, "")
	s := &sink{t: t, keys: map[string]string{}}
	stop := run(t, dir, "a.log", s)
	defer stop()
	time.Sleep(50 * time.Millisecond)
	add(t, log, strings.Repeat("x", 3*MaxLine)+"\nafter\n")
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		s.mu.Lock()
		n := len(s.got)
		s.mu.Unlock()
		if n == 2 {
			break
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.got) != 2 || len(s.got[0]) != MaxLine || s.got[1] != "after" {
		t.Errorf("%d lines", len(s.got))
	}
}

func TestPatterns(t *testing.T) {
	for _, p := range []string{"relative.log", "/var/log/[", ""} {
		if _, err := New([]Watch{{Path: p}}, "x"); err == nil {
			t.Errorf("%q was accepted", p)
		}
	}
}
