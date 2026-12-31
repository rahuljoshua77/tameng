package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/demo"
	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// wanted is what has to come out of the attacks.
var wanted = map[string]struct {
	dataset string
	rules   []string // that have to report it
	level   int      // the lowest severity of the incident
	respond string   // automatic, propose or none
}{
	"SSH brute force":                {"linux.auth", []string{"ssh-brute-force", "login-guessed"}, 4, "automatic"},
	"Port scan":                      {"linux.firewall", []string{"network-port-scan"}, 2, "propose"},
	"Directory enumeration":          {"web.access", []string{"web-enumeration"}, 2, "automatic"},
	"SQL injection":                  {"web.access", []string{"web-sqli"}, 2, "automatic"},
	"Cross-site scripting":           {"web.access", []string{"web-xss"}, 2, "automatic"},
	"Password spraying":              {"custom.json", []string{"login-spraying", "login-spraying-success"}, 4, "automatic"},
	"Suspicious login sequence":      {"", []string{"network-port-scan", "ssh-brute-force", "login-guessed", "chain-break-in"}, 4, "automatic"},
	"Privilege escalation":           {"linux.auth", []string{"linux-service-account-sudo", "linux-uid-zero"}, 4, "none"},
	"Suspicious process":             {"linux.process", []string{"linux-reverse-shell"}, 4, "none"},
	"Match with threat intelligence": {"", []string{"intel-login"}, 3, "none"},
}

// inbox collects what is sent to a webhook.
type inbox struct {
	mu   sync.Mutex
	msgs []string
	bad  int
}

func (b *inbox) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	mac := hmac.New(sha256.New, []byte("a-secret-for-the-webhook"))
	fmt.Fprintf(mac, "%s.", r.Header.Get("X-Tameng-Timestamp"))
	mac.Write(body)
	b.mu.Lock()
	defer b.mu.Unlock()
	if !strings.HasSuffix(r.Header.Get("X-Tameng-Signature"), hex.EncodeToString(mac.Sum(nil))) {
		b.bad++
	}
	b.msgs = append(b.msgs, string(body))
}

type alertView struct {
	store.Alert
	Evidence []event.Event `json:"evidence"`
}

// The test only uses what everybody can use: it delivers lines to the API with
// a key, and looks at the results with the account of a person.
func TestScenarios(t *testing.T) {
	t.Parallel()
	box := &inbox{}
	hook := httptest.NewServer(box)
	defer hook.Close()
	list := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "# test\n203.0.113.200") }))
	defer list.Close()
	x := start(t, func(c *Config) { c.Intel.PrivateNetworks = []string{"127.0.0.0/8"} })
	admin := x.admin()
	in, gate := x.key(admin, "ingest"), x.key(admin, "enforcer")
	admin.must("POST", "/users", map[string]string{"name": "rita", "role": "responder"}, nil)
	admin.must("POST", "/channels", map[string]any{"name": "duty", "kind": "webhook", "url": hook.URL, "secret": "a-secret-for-the-webhook", "min_level": "high", "enabled": true}, nil)
	admin.must("POST", "/policies", store.Policy{Name: "Block attackers", Enabled: true, Mode: "automatic", Spec: json.RawMessage(`{"rules":["ssh-*","login-*","web-*","chain-*"],"min_level":"medium","min_confidence":0.75,"action":"block_ip","minutes":60,"max_per_hour":50}`)}, nil)
	admin.must("POST", "/policies", store.Policy{Name: "Ask about scans", Enabled: true, Mode: "propose", Spec: json.RawMessage(`{"rules":["network-*"],"min_level":"medium","action":"block_ip","minutes":60,"max_per_hour":50}`)}, nil)
	var feed struct{ ID int64 }
	admin.must("POST", "/feeds", map[string]any{"name": "Test list", "kind": "plain", "url": list.URL, "enabled": true, "every_seconds": 3600, "confidence": 80, "lifetime_seconds": 86400}, &feed)
	x.until("the first fetch of the feed", func() bool {
		var known listOf[store.Indicator]
		admin.must("GET", "/indicators?q=203.0.113.200", nil, &known)
		return known.Total == 1
	})

	for _, sc := range demo.Attacks() {
		w := wanted[sc.Name]
		t.Run(sc.Name, func(t *testing.T) {
			x.t = t
			say := func(step, f string, a ...any) { t.Logf("%-12s %s", step, fmt.Sprintf(f, a...)) }
			source := strings.ReplaceAll(strings.ToLower(sc.Name), " ", "-")
			// 1 ingest
			began := time.Now()
			from := x.deliver(admin, in, source, sc.Format, demo.Text(sc.At(began)))
			x.settle()
			say("ingest", "%d records accepted and processed after %s", len(sc.Lines), time.Since(began).Round(time.Millisecond))
			// 2 normalise
			var ev struct{ Items []event.Event }
			admin.must("GET", "/events?limit=100&source="+url.QueryEscape(from), nil, &ev)
			if len(ev.Items) != len(sc.Lines) {
				t.Fatalf("%d of %d events can be found", len(ev.Items), len(sc.Lines))
			}
			for _, e := range ev.Items {
				if w.dataset != "" && e.Dataset != w.dataset || sc.Src != "" && sc.Name != "Suspicious login sequence" && e.Fields["source.ip"] != sc.Src {
					t.Errorf("dataset %q, source %q: %s", e.Dataset, e.Fields["source.ip"], e.Message)
				}
				if d := began.Sub(e.Time); d < -2*time.Second || d > 10*time.Minute {
					t.Errorf("the time is %s off: %s", d, e.Message)
				}
			}
			say("normalise", "dataset %s, category %s, action %s", ev.Items[0].Dataset, ev.Items[0].Category, ev.Items[0].Action)
			// 3 and 4 evaluate, and the right rules report it
			q := "/alerts?limit=100"
			if sc.Src != "" {
				q += "&src=" + sc.Src
			} else {
				q += "&host=" + ev.Items[0].Host
			}
			var alerts listOf[store.Alert]
			admin.must("GET", q, nil, &alerts)
			var ids []string
			var incident int64
			for _, a := range alerts.Items {
				ids = append(ids, a.RuleID)
				incident = max(incident, a.IncidentID)
				// 5 the alert leads to the original lines
				var full alertView
				admin.must("GET", "/alerts/"+a.ID, nil, &full)
				if len(full.Evidence) == 0 || full.Evidence[0].Message == "" || a.Reason == "" {
					t.Errorf("%s: no evidence or reason", a.RuleID)
				}
			}
			for _, r := range w.rules {
				if !slices.Contains(ids, r) {
					t.Errorf("%s has not reported it, only %v", r, ids)
				}
			}
			say("detect", "%s", strings.Join(ids, ", "))
			// 6 one incident
			for _, a := range alerts.Items {
				if a.IncidentID != incident {
					t.Errorf("%s is in incident %d, the others in %d", a.RuleID, a.IncidentID, incident)
				}
			}
			if incident == 0 {
				t.Fatal("no incident")
			}
			var inc struct {
				store.Incident
				Evidence []event.Event
				Actions  []store.Action
				Steps    []any `json:"recommended"`
				Entities []store.Entity
				History  []store.History
			}
			path := fmt.Sprintf("/incidents/%d", incident)
			admin.must("GET", path, nil, &inc)
			if inc.Level < w.level || len(inc.Evidence) == 0 || len(inc.Steps) == 0 || len(inc.Entities) == 0 || len(inc.Techniques) == 0 {
				t.Errorf("level %d, %d events, %d steps, %d entities, techniques %v", inc.Level, len(inc.Evidence), len(inc.Steps), len(inc.Entities), inc.Techniques)
			}
			say("incident", "%q, level %d, risk %d, %v", inc.Title, inc.Level, inc.Risk, inc.Techniques)
			// 7 dashboard
			var o struct {
				Urgent []store.Incident
				Open   map[string]int `json:"open_by_severity"`
			}
			admin.must("GET", "/overview", nil, &o)
			if !slices.ContainsFunc(o.Urgent, func(i store.Incident) bool { return i.ID == incident }) && len(o.Urgent) < 8 {
				t.Errorf("the overview does not show it: %+v", o.Urgent)
			}
			say("dashboard", "open incidents %v", o.Open)
			// 8 response
			blocked := func() bool {
				var d struct{ Items []store.Decision }
				gate.must("GET", "/enforce/decisions", nil, &d)
				return slices.ContainsFunc(d.Items, func(d store.Decision) bool { return d.Value == sc.Src && d.Active })
			}
			switch w.respond {
			case "automatic":
				x.until("the block of "+sc.Src, blocked)
				say("respond", "%s is blocked for an hour, %s after the delivery", sc.Src, time.Since(began).Round(time.Millisecond))
			case "propose":
				var acts listOf[store.Action]
				x.until("the proposal", func() bool {
					admin.must("GET", fmt.Sprintf("/actions?status=proposed&incident=%d", incident), nil, &acts)
					return len(acts.Items) == 1
				})
				if blocked() {
					t.Error("blocked without a person")
				}
				admin.must("POST", fmt.Sprintf("/actions/%d/approve", acts.Items[0].ID), nil, nil)
				x.until("the block after the approval", blocked)
				admin.must("POST", fmt.Sprintf("/actions/%d/undo", acts.Items[0].ID), nil, nil)
				x.until("the end of the block", func() bool { return !blocked() })
				say("respond", "proposed, approved, blocked, taken back")
			default:
				if sc.Src != "" && blocked() {
					t.Error("this must not be blocked without a person")
				}
				say("respond", "nothing automatic; recommended: %v", inc.Steps[0])
			}
			status, code := "contained", 0
			if code, _ = admin.do("PATCH", path, map[string]any{"status": status, "assignee": "rita"}); code != 200 {
				t.Errorf("the incident could not be changed: %d", code)
			}
			for _, f := range []string{"markdown", "json"} {
				if code, b := admin.do("GET", path+"/report?format="+f, nil); code != 200 || !strings.Contains(string(b), inc.Title) {
					t.Errorf("report as %s: %d", f, code)
				}
			}
		})
	}
	x.t = t
	x.until("the messages", func() bool { box.mu.Lock(); defer box.mu.Unlock(); return len(box.msgs) >= 5 })
	box.mu.Lock()
	defer box.mu.Unlock()
	if box.bad > 0 {
		t.Errorf("%d messages without a valid signature", box.bad)
	}
	for _, m := range box.msgs {
		if strings.Contains(m, "203.0.113.") || strings.Contains(m, "user07") {
			t.Errorf("personal data in a message: %s", m)
		}
	}
	t.Logf("%d messages were sent", len(box.msgs))
}
