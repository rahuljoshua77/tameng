package brain

import (
	"fmt"
	"testing"

	"context"
	"github.com/rahuljoshua77/tameng/internal/ai"
	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"time"
)

// Many weak findings that came first must not hide the attack that follows.
func TestStrongFindingsReplaceWeakOnes(t *testing.T) {
	in := &Incident{Methods: map[string]int{}}
	for i := range 40 {
		in.absorb(fmt.Sprintf("GET /page%d", i), "", []core.Signal{{Rule: "evasion.layers", Method: "evasion", Confidence: .4}})
	}
	in.absorb("GET /search", "R1", []core.Signal{{Rule: "sqli.union", Method: "sqli", Confidence: .95, Evidence: "union select"}})
	if len(in.Findings) != maxFindings || in.Findings[0].Rule != "sqli.union" || in.Findings[0].LastRef != "R1" {
		t.Errorf("%d findings, the first is %+v", len(in.Findings), in.Findings[0])
	}
}

// A slow AI provider must not keep the state from being saved.
func TestTheStateIsSavedWhileTheAIIsSlow(t *testing.T) {
	stop, asked := make(chan struct{}), make(chan struct{}, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		asked <- struct{}{}
		select {
		case <-stop:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(stop)
	cfg := ai.Config{Enabled: true, BaseURL: srv.URL, APIKey: "test-key"}
	cfg.Defaults()
	track, err := behaviour.New(behaviour.Config{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "state.json")
	cfg.DailyBudgetUSD = 1
	b := New(Config{StatePath: path}, time.Now, track, ai.NewClient(cfg, time.Now), nil, nil)
	b.saveEvery = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); b.Run(ctx, 0) }()
	defer func() { cancel(); <-done }()
	b.Record(Report{Ref: "R1", Who: decide.Who{Client: "c_1", Address: "a_1"}, Route: "GET /", Signals: []core.Signal{{Rule: "sqli.union", Method: "sqli", Family: core.FamSignature, Confidence: .95}}, Decision: decide.Decision{Score: .95, Method: "sqli", Action: decide.Deny}})
	select {
	case <-asked:
	case <-time.After(20 * time.Second):
		t.Fatal("precondition: the AI was not asked")
	}
	_ = os.Remove(path)
	time.Sleep(500 * time.Millisecond)
	if _, err := os.Stat(path); err != nil {
		t.Errorf("nothing was saved while one AI call hangs: %v", err)
	}
}

// The same for the service that knows which vulnerabilities are exploited.
func TestASlowLookupHoldsNothingUp(t *testing.T) {
	stop, asked := make(chan struct{}), make(chan struct{}, 16)
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-stop:
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	defer close(stop)
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		asked <- struct{}{}
		w.WriteHeader(http.StatusTeapot)
	}))
	defer model.Close()
	cfg := ai.Config{Enabled: true, BaseURL: model.URL, APIKey: "test-key", DailyBudgetUSD: 1}
	cfg.Defaults()
	track, err := behaviour.New(behaviour.Config{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	b := New(Config{KEVLookup: true, KEVBaseURL: slow.URL, Assets: []Asset{{Prefix: "/", Weight: 1, CVEs: []string{"CVE-2026-0001", "CVE-2026-0002"}}}}, time.Now, track, ai.NewClient(cfg, time.Now), nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); b.Run(ctx, 0) }()
	defer func() { cancel(); <-done }()
	b.Record(Report{Ref: "R1", Who: decide.Who{Client: "c_1", Address: "a_1"}, Route: "GET /", Signals: []core.Signal{{Rule: "sqli.union", Method: "sqli", Family: core.FamSignature, Confidence: .95}}, Decision: decide.Decision{Score: .95, Method: "sqli", Action: decide.Deny}})
	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		t.Error("the AI is not asked while the lookup hangs")
	}
}
