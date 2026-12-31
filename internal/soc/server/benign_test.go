package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/demo"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

func TestOrdinaryDay(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	admin := x.admin()
	in := x.key(admin, "ingest")
	admin.must("POST", "/policies", store.Policy{Name: "Block attackers", Enabled: true, Mode: "automatic", Spec: []byte(`{"rules":[],"min_level":"medium","min_confidence":0.75,"action":"block_ip","minutes":60,"max_per_hour":50}`)}, nil)
	lines := demo.Ordinary(time.Now())
	in.must("POST", "/ingest?source=day", demo.Text(lines), nil)
	x.settle()
	if s := x.s.pipe.Stats.Snapshot(); s.Failed > 0 || s.Processed < uint64(len(lines)) {
		t.Errorf("%d lines, %+v", len(lines), s)
	}
	time.Sleep(300 * time.Millisecond) // for the policies
	var alerts listOf[store.Alert]
	admin.must("GET", "/alerts?limit=100&range=2d", nil, &alerts)
	n := 0
	for _, a := range alerts.Items {
		t.Logf("%s, level %d: %s", a.RuleID, a.Level, a.Reason)
		if a.Level >= 2 {
			n++
		}
	}
	if n > 0 {
		t.Errorf("%d alerts of at least medium severity from %d ordinary events", n, len(lines))
	}
	var acts listOf[store.Action]
	admin.must("GET", "/actions", nil, &acts)
	if acts.Total != 0 {
		t.Errorf("measures against ordinary traffic: %+v", acts.Items)
	}
	t.Logf("%d ordinary events, %d alerts, %d of them at least medium, %d measures", len(lines), alerts.Total, n, acts.Total)
}

// Whoever may enter addresses must not reach the inner network with them.
func TestAddressesOfOthers(t *testing.T) {
	t.Parallel()
	hit := 0
	inner := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit++ }))
	defer inner.Close()
	x := start(t, nil)
	admin := x.admin()
	port := inner.URL[strings.LastIndex(inner.URL, ":"):]
	for _, u := range []string{inner.URL, "http://localhost" + port, "http://[::1]" + port, "http://[::ffff:127.0.0.1]" + port, "http://0.0.0.0" + port, "http://2130706433" + port, "http://169.254.169.254/latest/meta-data/", "file:///etc/passwd", "gopher://127.0.0.1" + port} {
		var c struct{ ID int64 }
		if code, b := admin.do("POST", "/channels", map[string]any{"name": u, "kind": "webhook", "url": u, "min_level": "high", "enabled": true}); code == 200 || code == 201 {
			_ = jsonInto(b, &c)
			if code, _ := admin.do("POST", fmt.Sprintf("/channels/%d/test", c.ID), nil); code/100 == 2 {
				t.Errorf("a message was sent to %s", u)
			}
		}
		if code, b := admin.do("POST", "/feeds", map[string]any{"name": u, "kind": "plain", "url": u, "enabled": false, "every_seconds": 3600, "confidence": 50, "lifetime_seconds": 86400}); code/100 == 2 {
			_ = jsonInto(b, &c)
			if code, _ := admin.do("POST", fmt.Sprintf("/feeds/%d/sync", c.ID), nil); code/100 == 2 {
				t.Errorf("a feed was fetched from %s", u)
			}
		}
	}
	if hit > 0 {
		t.Errorf("the inner server was reached %d times", hit)
	}
}
