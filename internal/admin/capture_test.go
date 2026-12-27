package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/journal"
	"github.com/rahuljoshua77/tameng/internal/lab"
)

// The dashboard shows what was kept of the requests of one incident, and only
// of that incident, to somebody who is signed in. Every look is logged.
func TestCapturedRequestsOfAnIncident(t *testing.T) {
	l, err := lab.New("enforce", lab.App(), nil)
	if err != nil {
		t.Fatal(err)
	}
	l.Do("203.0.113.5", "", "GET", "/search?q=1%27+union+select+1,2--", map[string]string{"User-Agent": "Mozilla/5.0"}, "")
	list := l.Brain.List("", 0)
	if len(list) != 1 {
		t.Fatalf("%d incidents", len(list))
	}
	id, seal := list[0].ID, l.Guard.Keys().Seal
	dir := t.TempDir()
	first, err := journal.Open(dir, 1, l.Clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	first.Add(journal.Entry{Event: "request", Ref: "R1", Incident: id, Route: "GET /search", Status: 403, Capture: seal("address: 203.0.113.5\nconnected from: 203.0.113.5:40000\ndevice (X-Device-Id): dev-0000-test\nrequest: GET /search?q=1 union select\nheader Authorization: [MASKED]")})
	first.Add(journal.Entry{Event: "request", Ref: "R2", Incident: "INC-99999", Capture: seal("address: 198.51.100.1")})
	first.Add(journal.Entry{Event: "request", Ref: "R3", Incident: id}) // nothing was captured
	first.Close()
	log, err := journal.Open(dir, 1, l.Clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Capture.Enabled = true
	h := (&Server{Guard: l.Guard, Brain: l.Brain, Log: log, Token: []byte("test-token-test-token-test"), Config: func() config.Config { return cfg }}).Handler()
	get := func(path string, edit func(*http.Request)) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = "127.0.0.1:9797"
		if edit != nil {
			edit(r)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	if w := get("/api/incidents/"+id+"/capture", nil); w.Code != 401 || strings.Contains(w.Body.String(), "203.0.113.5") {
		t.Fatalf("without a token: %d %s", w.Code, w.Body)
	}
	if w := get("/api/incidents/INC-00000/capture", bearer); w.Code != 400 {
		t.Errorf("an unknown incident: %d", w.Code)
	}
	w := get("/api/incidents/"+id+"/capture", bearer)
	var got struct {
		Enabled bool
		Items   []struct {
			Ref    string
			Fields [][2]string
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 {
		t.Fatal(w.Code, w.Body, err)
	}
	if !got.Enabled || len(got.Items) != 1 || got.Items[0].Ref != "R1" {
		t.Fatalf("only the captured request of this incident belongs here: %s", w.Body)
	}
	for _, want := range [][2]string{{"address", "203.0.113.5"}, {"device (X-Device-Id)", "dev-0000-test"}, {"header Authorization", "[MASKED]"}} {
		found := false
		for _, f := range got.Items[0].Fields {
			found = found || f == want
		}
		if !found {
			t.Errorf("the field %q is missing: %v", want, got.Items[0].Fields)
		}
	}

	log.Close()
	files, _ := filepath.Glob(filepath.Join(dir, "events-*.jsonl"))
	var looked bool
	for _, p := range files {
		raw, _ := os.ReadFile(p)
		looked = looked || strings.Contains(string(raw), "opened what was captured of "+id)
	}
	if !looked {
		t.Error("opening the capture was not logged")
	}
}
