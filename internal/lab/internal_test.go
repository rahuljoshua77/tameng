package lab

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/guard"
	"github.com/rahuljoshua77/tameng/internal/heal"
)

// An internal-looking address that hands out data to somebody without any
// credential is reported once. Public addresses, logins and visitors with a
// credential are not.
func TestInternalAddressAnswersWithoutCredential(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".html") {
			w.Header().Set("Content-Type", "text/html")
		} else {
			w.Header().Set("Content-Type", "application/json")
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer up.Close()
	cfg := config.Default()
	cfg.Maze.Enabled = false // this is about refusals
	cfg.Upstream, cfg.Mode = up.URL, "enforce"
	cfg.AllowNetworks = []config.Allow{{CIDR: "192.0.2.0/24", Reason: "office"}}
	cfg.App.AnonymousPaths = []string{"/internal/public-feed"}
	priv, _ := core.NewPrivacy([]byte("lab-only-secret-lab-only-secret-0000"))
	track, _ := behaviour.New(cfg.Behaviour, time.Now)
	b := brain.New(brain.Config{}, time.Now, track, nil, nil, heal.Benign())
	g, err := guard.New(cfg, priv, b, nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(ip, method, target string, h ...string) {
		r := httptest.NewRequest(method, target, nil)
		r.RemoteAddr = ip + ":40000"
		r.Header.Set("User-Agent", "Mozilla/5.0 Firefox/133.0")
		for i := 0; i+1 < len(h); i += 2 {
			r.Header.Set(h[i], h[i+1])
		}
		g.ServeHTTP(httptest.NewRecorder(), r)
	}
	const out = "198.51.100.40"
	for name, call := range map[string]func(){
		"a public address":               func() { ask(out, "GET", "/api/v1/campaigns/12") },
		"a login":                        func() { ask(out, "POST", "/admin/login") },
		"a health check":                 func() { ask(out, "GET", "/internal/health") },
		"a page":                         func() { ask(out, "GET", "/admin/index.html") },
		"a credential":                   func() { ask(out, "GET", "/v1/internal/campaign/5/accounts", "Authorization", "Bearer x.y.z") },
		"a key in a header of its own":   func() { ask(out, "GET", "/v1/internal/campaign/6/accounts", "X-Api-Key", "k") },
		"the network of the operator":    func() { ask("192.0.2.9", "GET", "/v1/internal/campaign/7/accounts") },
		"an address that is public here": func() { ask(out, "GET", "/internal/public-feed/items") },
	} {
		call()
		if n := len(b.Exposures()); n != 0 {
			t.Fatalf("%s is reported: %+v", name, b.Exposures())
		}
	}
	// A constant that names the client program is no credential.
	for _, id := range []string{"11", "12", "13"} {
		ask(out, "GET", "/v1/internal/campaign/"+id+"/accounts", "X-Client-Name", "web-app")
	}
	ex := b.Exposures()
	if len(ex) != 1 || !strings.Contains(ex[0].Where, "/v1/internal/campaign/{int}/accounts") {
		t.Fatalf("one report for the route, not one for each number: %+v", ex)
	}
}
