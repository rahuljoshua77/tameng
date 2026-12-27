package lab

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// What was learned is a file, and files get damaged, truncated or copied from
// another installation. The gateway starts all the same, says so, and keeps the
// file for whoever wants to look.
func TestALearnedFileThatCannotBeRead(t *testing.T) {
	good := func(t *testing.T) (*Lab, string, []byte) {
		dir := t.TempDir()
		l, err := NewIn(dir, "enforce", App())
		if err != nil {
			t.Fatal(err)
		}
		l.WarmUp()
		path := filepath.Join(dir, "learned.bin")
		if err := l.Guard.Remember(path); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return l, path, raw
	}
	_, _, raw := good(t)
	if bytes.Contains(raw, []byte("user7")) || bytes.Contains(raw, []byte("/api/")) {
		t.Error("the file can be read without the key")
	}
	other, err := core.NewPrivacy([]byte("the-key-of-another-installation-0000"))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func([]byte) []byte{
		"empty":                       func([]byte) []byte { return nil },
		"cut off":                     func(b []byte) []byte { return b[:len(b)/2] },
		"one bit is wrong":            func(b []byte) []byte { b = bytes.Clone(b); b[len(b)/2] ^= 1; return b },
		"text":                        func([]byte) []byte { return []byte("not what you think") },
		"from another installation":   func([]byte) []byte { return other.Encrypt("learned behaviour", []byte("x")) },
		"zeros, as after a power cut": func(b []byte) []byte { return make([]byte, len(b)) },
	} {
		t.Run(name, func(t *testing.T) {
			l, path, raw := good(t)
			if err := os.WriteFile(path, change(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := l.Guard.Recall(path); err == nil {
				t.Error("nobody is told")
			}
			if _, err := os.Stat(path + ".unreadable"); err != nil {
				t.Error("the file is gone:", err)
			}
			if w := l.Do("203.0.113.9", "", "GET", "/products", browser, ""); w.Code != 200 {
				t.Errorf("a page does not open: %d", w.Code)
			}
			if err := l.Guard.Remember(path); err != nil {
				t.Error(err)
			}
			if err := l.Guard.Recall(path); err != nil {
				t.Errorf("the next one cannot be read either: %v", err)
			}
		})
	}
}

// A busy site has tens of thousands of visitors. Writing down what was learned
// about them must neither take long nor hold up requests.
func TestRememberingABusySite(t *testing.T) {
	dir := t.TempDir()
	l, err := NewIn(dir, "enforce", App())
	if err != nil {
		t.Fatal(err)
	}
	l.WarmUp()
	const visitors = 20_000
	for i := range visitors {
		ip := fmt.Sprintf("10.%d.%d.%d", 1+i>>16, i>>8&255, i&255)
		// Everybody follows one old link, so all of them are worth remembering.
		for _, path := range []string{fmt.Sprintf("/api/v1/products/%d", 1+i%50), fmt.Sprintf("/old/page-%d", i)} {
			l.Do(ip, fmt.Sprintf("visitor%d", i), "GET", path, browser, "")
		}
	}
	path := filepath.Join(dir, "learned.bin")
	done := make(chan time.Duration)
	at := time.Now()
	go func() {
		if err := l.Guard.Remember(path); err != nil {
			t.Error(err)
		}
		done <- time.Since(at)
	}()
	var worst, took time.Duration
	n := 0
	for took == 0 {
		select {
		case took = <-done:
		default:
			begin := time.Now()
			l.Do("203.0.113.9", "somebody", "GET", "/products", browser, "")
			worst, n = max(worst, time.Since(begin)), n+1
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	before, _, _ := l.Brain.Track.Stats()
	at = time.Now()
	l.Restart()
	after, _, _ := l.Brain.Track.Stats()
	t.Logf("%d visitors: written in %s, %d KB; %d requests meanwhile, the slowest took %s; start with %d visitors in %s", before, took.Round(time.Millisecond), info.Size()>>10, n, worst.Round(time.Microsecond), after, time.Since(at).Round(time.Millisecond))
	if after < visitors {
		t.Errorf("only %d visitors are remembered", after)
	}
	if worst > 250*time.Millisecond || took > 10*time.Second || info.Size() > 64<<20 {
		t.Error("that is too slow or too large")
	}
}
