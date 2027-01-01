package server

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// From the report of an agent to the ranked list, the alert, the accepted risk
// and the end after an update.
func TestVulnerabilities(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "vuln"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"kev.json": `{"catalogVersion":"2099.01.01","vulnerabilities":[{"cveID":"CVE-2099-0001"}]}`,
		"epss.csv": "#score_date:2099-01-01\ncve,epss,percentile\nCVE-2099-0002,0.2,0.9\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, "vuln", name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	x := start(t, func(c *Config) { c.DataDir = dir })
	admin := x.admin()
	_, token := x.agentAs("web-1")
	report := func(body string, want int) {
		t.Helper()
		if code, b, _ := x.raw("POST", "/api/v1/agent/vulnerabilities", body, withToken(token)); code != want {
			t.Fatalf("%d %s, want %d", code, b, want)
		}
	}
	list := func(query string) listOf[store.Vulnerability] {
		t.Helper()
		var l listOf[store.Vulnerability]
		admin.must("GET", "/vulnerabilities"+query, nil, &l)
		return l
	}
	report(`{"packages":[{"package":"openssl","version":"3.0.9-1","fixed_version":"3.0.11-1","holes":[{"id":"CVE-2099-0001","score":9.8},{"id":"CVE-2099-0002","score":5}]},
		{"package":"=formula","version":"1","fixed_version":"2","holes":[{"id":"CVE-2099-0003"}]}]}`, 204)
	report(`{"packages":[{"package":"openssl","holes":[{"id":"not an identifier"}]}]}`, 422)
	report(`{}`, 422)

	holes := list("")
	if holes.Total != 3 || holes.Items[0].CVE != "CVE-2099-0001" || holes.Items[0].Priority != "now" || !holes.Items[0].Exploited || holes.Items[1].Priority != "soon" || holes.Items[2].Priority != "planned" {
		t.Fatalf("%+v", holes)
	}
	x.until("the alert about the exploited hole", func() bool {
		var l listOf[store.Alert]
		admin.must("GET", "/alerts?rule=package-exploited", nil, &l)
		return l.Total == 1 && l.Items[0].Host == "web-1"
	})

	code, b := admin.do("GET", "/vulnerabilities/export", nil)
	rows, err := csv.NewReader(bytes.NewReader(b)).ReadAll()
	if code != 200 || err != nil || len(rows) != 4 || rows[3][2] != "'=formula" {
		t.Errorf("%d %v %q", code, err, rows)
	}

	admin.must("POST", fmt.Sprintf("/vulnerabilities/%d/accept", holes.Items[0].ID), map[string]any{"reason": "not reachable", "days": 30}, nil)
	if n := list("").Total; n != 2 {
		t.Errorf("%d open after one was accepted", n)
	}
	if n := list("?status=accepted").Total; n != 1 {
		t.Errorf("%d accepted", n)
	}
	report(`{"packages":[]}`, 204)
	if open, closed := list("").Total, list("?status=resolved").Total; open != 0 || closed != 3 {
		t.Errorf("after the update: %d open, %d closed", open, closed)
	}
}
