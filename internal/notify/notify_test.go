package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDeliveryIsSignedAndRetried(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls++; calls == 1 {
			w.WriteHeader(503)
			return
		}
		body, _ := io.ReadAll(r.Body)
		m := hmac.New(sha256.New, []byte("test-secret"))
		m.Write([]byte(r.Header.Get("X-Tameng-Timestamp") + "." + string(body)))
		if r.Header.Get("X-Tameng-Signature") != "sha256="+hex.EncodeToString(m.Sum(nil)) {
			t.Error("wrong signature")
		}
		var e Event
		if json.Unmarshal(body, &e) != nil || e.Incident != "INC-1" || e.Time.IsZero() {
			t.Errorf("body %s", body)
		}
	}))
	defer srv.Close()
	n := New(Config{MinLevel: "P2", Format: "json", URL: srv.URL, Secret: "test-secret"})
	n.pause = time.Millisecond
	if err := n.Send(context.Background(), Event{Event: "incident", Incident: "INC-1"}); err != nil || calls != 2 {
		t.Fatal(err, calls)
	}
	if !n.Wants("P1") || !n.Wants("P2") || n.Wants("P3") || n.Wants("") {
		t.Error("wrong level filter")
	}
}

func TestSlackFormatHoldsOnlyText(t *testing.T) {
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { _ = json.NewDecoder(r.Body).Decode(&got) }))
	defer srv.Close()
	n := New(Config{MinLevel: "P2", Format: "slack", URL: srv.URL, DashboardURL: "https://tameng.example.com"})
	if err := n.Send(context.Background(), Event{Text: "P1 SQL injection", Why: []string{"because"}}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !strings.Contains(got["text"], "because") || !strings.Contains(got["text"], "tameng.example.com") {
		t.Errorf("%v", got)
	}
}

// A dead receiver must cost nothing but the messages, and its address is a
// credential that must not reach the log.
func TestDeadReceiver(t *testing.T) {
	n := New(Config{MinLevel: "P2", Format: "json", URL: "http://127.0.0.1:1/secret-path"})
	n.pause = time.Millisecond
	begin := time.Now()
	for range 1000 {
		n.Add(Event{Text: "x"})
	}
	if time.Since(begin) > 100*time.Millisecond || n.Lost.Load() < 900 {
		t.Errorf("adding took %v, %d lost", time.Since(begin), n.Lost.Load())
	}
	if err := n.Send(context.Background(), Event{}); err == nil || strings.Contains(err.Error(), "secret-path") {
		t.Errorf("error %v", err)
	}
	var none *Notifier
	none.Add(Event{})
	none.Run(context.Background())
}

// While a chat service is slow, a flood of ordinary messages must not push out
// the one that matters.
func TestTheMostUrgentMessageIsKept(t *testing.T) {
	n := New(Config{URL: "http://127.0.0.1:1", MinLevel: "P4", Format: "json"})
	for i := range 200 {
		n.Add(Event{Level: "P3", Requests: i})
	}
	n.Add(Event{Level: "P1", Incident: "INC-1"})
	n.Add(Event{Level: "P3", Requests: 200})
	last, count := Event{}, 0
	for len(n.ch) > 0 {
		last = <-n.ch
		count++
	}
	if last.Incident != "INC-1" || count != 64 {
		t.Errorf("%d messages wait, the last is %+v", count, last)
	}
	if n.Lost.Load() != 200-64+2 {
		t.Errorf("%d counted as lost", n.Lost.Load())
	}
}
