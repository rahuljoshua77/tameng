package guard

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/heal"
	"github.com/rahuljoshua77/tameng/internal/journal"
)

type fixed struct{}

func (fixed) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
}

// An attack is kept with the address, the device and the request, sealed and
// with its secrets masked, or readable if the operator chose that. Nothing is
// kept unless the operator asked for it.
func TestCaptureOfASuspiciousRequest(t *testing.T) {
	for _, mode := range []struct{ on, plain bool }{{true, false}, {true, true}, {false, false}} {
		on, plain := mode.on, mode.plain
		dir := t.TempDir()
		c := &testClock{time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)}
		priv, _ := core.NewPrivacy([]byte("test-only-secret-test-only-secret-00"))
		log, err := journal.Open(dir, 30, c.now)
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.Maze.Enabled = false // this is about refusals
		cfg.Upstream, cfg.Mode, cfg.Capture.Enabled, cfg.Capture.Plaintext = "http://site.invalid", "enforce", on, plain
		track, _ := behaviour.New(cfg.Behaviour, c.now)
		g, err := New(cfg, priv, brain.New(brain.Config{}, c.now, track, nil, nil, heal.Benign()), log, c.now)
		if err != nil {
			t.Fatal(err)
		}
		g.UseTransport(fixed{})

		r := httptest.NewRequest("POST", "/search?q=1%27+union+select+1,2--", strings.NewReader(`{"note":"x"}`))
		r.RemoteAddr = "203.0.113.7:40000"
		r.Header.Set("X-Forwarded-For", "198.51.100.99") // forged: the peer is no proxy of ours
		r.Header.Set("X-Device-Id", "dev-0000-test")
		r.Header.Set("Authorization", "Bearer not-a-real-token")
		r.Header.Set("Cookie", "session=not-a-real-session")
		r.Header.Set("User-Agent", "Mozilla/5.0")
		r.Header.Set("X-Real-Ip", "198.51.100.77")        // an address in another header is what a follow-up looks for
		r.Header.Set("X-Contact", "visitor0@example.com") // an e-mail address is not
		g.ServeHTTP(httptest.NewRecorder(), r)
		log.Close()

		files, _ := filepath.Glob(filepath.Join(dir, "events-*.jsonl"))
		if len(files) != 1 {
			t.Fatalf("capture %v: %d log files", on, len(files))
		}
		raw, _ := os.ReadFile(files[0])
		if clear := strings.Contains(string(raw), "203.0.113.7") && strings.Contains(string(raw), "dev-0000-test"); clear != plain {
			t.Fatalf("capture %v, plaintext %v: address and device readable on the disk: %v", on, plain, clear)
		}
		var got string
		_ = journal.Read(files[0], priv, func(e journal.Entry, text string) {
			if e.Event == "request" {
				got = text
			}
		})
		if !on {
			if strings.Contains(got, "captured") {
				t.Errorf("nothing should be kept when capture is off:\n%s", got)
			}
			continue
		}
		for _, want := range []string{"address: 203.0.113.7", "connected from: 203.0.113.7:40000", "x-forwarded-for: 198.51.100.99", "device (X-Device-Id): dev-0000-test",
			"union", "header Authorization: [MASKED]", "names only: session", "body: {", "header X-Real-Ip: 198.51.100.77", "header X-Contact: [EMAIL]"} {
			if !strings.Contains(got, want) {
				t.Errorf("the capture lacks %q:\n%s", want, got)
			}
		}
		if strings.Contains(got, "not-a-real-token") || strings.Contains(got, "not-a-real-session") || strings.Contains(string(raw), "not-a-real-token") {
			t.Errorf("a secret was kept:\n%s", got)
		}
	}
}
