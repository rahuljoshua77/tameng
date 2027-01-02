package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/ai"
	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/guard"
	"github.com/rahuljoshua77/tameng/internal/journal"
	"github.com/rahuljoshua77/tameng/internal/platform"
	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// A gateway in front of an application reports an attack to the server, and
// refuses an address that was only noticed somewhere else.
func TestGatewayAndServer(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	admin := x.admin()
	key := x.key(admin, "gateway")
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hello") }))
	defer app.Close()

	cfg := config.Default()
	cfg.Maze.Enabled = false // this is about refusals
	cfg.Upstream, cfg.Mode, cfg.DataDir, cfg.TrustedProxies, cfg.Challenge, cfg.VerifyCrawlers = app.URL, "enforce", t.TempDir(), []string{"127.0.0.0/8"}, "off", false
	cfg.AI.Enabled = false
	cfg.Platform.URL, cfg.Platform.Key = x.url, key.token
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	priv, err := core.NewPrivacy([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	log, err := journal.Open(filepath.Join(cfg.DataDir, "j"), 1, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	track, err := behaviour.New(cfg.Behaviour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	b := brain.New(cfg.Brain, time.Now, track, ai.NewClient(cfg.AI, time.Now), log, nil)
	g, err := guard.New(cfg, priv, b, log, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	link := platform.New(cfg.Platform)
	g.OnSeen, g.Elsewhere = func(s guard.Seen) { link.Send(platform.Request(s)) }, link.Blocked
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); link.Run(ctx) }()
	defer func() { cancel(); <-done }()
	front := httptest.NewServer(g)
	defer front.Close()
	get := func(ip, path string) int {
		r, _ := http.NewRequest("GET", front.URL+path, nil)
		r.Header.Set("X-Forwarded-For", ip)
		r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0")
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if c := get("203.0.113.60", "/product/1"); c != 200 {
		t.Fatalf("an ordinary request: %d", c)
	}
	if c := get("203.0.113.61", "/product?token=do-not-send&id=1%27%20UNION%20SELECT%20password%20FROM%20users--"); c != 403 {
		t.Fatalf("an attack: %d", c)
	}
	var alerts listOf[store.Alert]
	x.until("the alert of the gateway", func() bool {
		admin.must("GET", "/alerts?src=203.0.113.61", nil, &alerts)
		return alerts.Total > 0
	})
	if alerts.Items[0].RuleID != "web-sqli" {
		t.Errorf("%+v", alerts.Items)
	}
	var ev struct{ Items []event.Event }
	admin.must("GET", "/events?dataset=tameng.gateway", nil, &ev)
	if len(ev.Items) != 1 { // ordinary requests are not sent
		t.Fatalf("%d events", len(ev.Items))
	}
	if e := ev.Items[0]; strings.Contains(fmt.Sprint(e), "do-not-send") || e.Fields["event.blocked"] != "true" || e.Fields["url.path"] != "/product" {
		t.Errorf("%+v", e)
	}
	// Somebody else has noticed 203.0.113.62.
	admin.must("POST", "/actions", map[string]any{"kind": "block_ip", "target": "203.0.113.62", "reason": "attacks another system", "minutes": 60, "now": true}, nil)
	admin.must("POST", "/actions", map[string]any{"kind": "block_network", "target": "198.51.100.0/24", "reason": "attacks another system", "minutes": 60, "now": true}, nil)
	x.until("the block at the gateway", func() bool { return get("203.0.113.62", "/") == 403 && get("198.51.100.7", "/") == 403 })
	if c := get("203.0.113.60", "/product/1"); c != 200 {
		t.Errorf("everybody else: %d", c)
	}
	// A gateway that only watches refuses nobody, and neither does one that was
	// told to trust the network.
	watching := cfg
	watching.Mode = "observe"
	if err := g.Apply(watching); err != nil {
		t.Fatal(err)
	}
	if c := get("203.0.113.62", "/"); c != 200 {
		t.Errorf("only watching: %d", c)
	}
	trusting := cfg
	trusting.AllowNetworks = []config.Allow{{CIDR: "203.0.113.62/32", Reason: "partner"}}
	if err := g.Apply(trusting); err != nil {
		t.Fatal(err)
	}
	if c := get("203.0.113.62", "/"); c != 200 {
		t.Errorf("a trusted network: %d", c)
	}
	if err := g.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	if c := get("203.0.113.62", "/"); c != 403 {
		t.Errorf("as before: %d", c)
	}
	var acts listOf[store.Action]
	admin.must("GET", "/actions?q=203.0.113.62", nil, &acts)
	admin.must("POST", fmt.Sprintf("/actions/%d/undo", acts.Items[0].ID), nil, nil)
	x.until("the end of the block", func() bool { return get("203.0.113.62", "/") == 200 })
}
