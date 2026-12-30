package remote

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A copy is only replaced by something good, and a key goes to nobody else.
func TestFetch(t *testing.T) {
	var leaked string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("X-Api-Key")
		_, _ = w.Write([]byte("moved"))
	}))
	defer other.Close()
	status, body, unchanged := 200, "first", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/moved":
			http.Redirect(w, r, other.URL, http.StatusFound)
		case r.Header.Get("If-None-Match") == `"`+body+`"` && status == 200:
			unchanged++
			w.WriteHeader(http.StatusNotModified)
		default:
			w.Header().Set("Etag", `"`+body+`"`)
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "remote", "x")
	s := Source{Name: "x", URL: srv.URL + "/a", File: file, Every: time.Hour, Header: http.Header{"X-Api-Key": {"fake"}}, Check: func(b []byte) ([]byte, error) {
		if string(b) == "bad" {
			return nil, errors.New("nonsense")
		}
		return b, nil
	}}
	f := New([]Source{s})
	have := func() string { b, _ := os.ReadFile(file); return string(b) }
	for range 2 {
		if err := f.Fetch(context.Background(), s); err != nil || have() != "first" {
			t.Fatalf("%q %v", have(), err)
		}
	}
	if unchanged != 1 {
		t.Errorf("asked again without need: %d", unchanged)
	}
	for _, x := range []struct {
		status int
		body   string
	}{{500, "error page"}, {200, "bad"}, {404, ""}} {
		status, body = x.status, x.body
		if err := f.Fetch(context.Background(), s); err == nil || have() != "first" || f.Trouble(file) == "" {
			t.Errorf("%+v: %q %v", x, have(), err)
		}
	}
	status, body = 200, "second"
	if err := f.Fetch(context.Background(), s); err != nil || have() != "second" || f.Trouble(file) != "" {
		t.Errorf("%q %v %q", have(), err, f.Trouble(file))
	}
	s.URL = srv.URL + "/moved"
	if err := f.Fetch(context.Background(), s); err != nil || have() != "moved" || leaked != "" {
		t.Errorf("after a redirect: %q %v, the other host got the key %q", have(), err, leaked)
	}
	(*Fetcher)(nil).Run(context.Background())
}
