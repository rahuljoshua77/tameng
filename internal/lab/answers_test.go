package lab

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/guard"
)

// Every visitor counts here, not only a doubtful one: these answers help nobody
// except an intruder.
func TestAnswersThatNobodyShouldGet(t *testing.T) {
	const page = "<html><title>Books</title><p>An ordinary page with the word Webshell in it.</p></html>"
	answers := map[string]struct {
		code, want int
		body       string
	}{
		"/page":        {200, 200, page},
		"/broken":      {500, 500, `{"error":"try again"}`},
		"/trace":       {500, 500, "Traceback (most recent call last):\n  File \"/srv/shop/orders.py\", line 7\n"},
		"/sql":         {500, 500, "SQLSTATE[42000]: You have an error in your SQL syntax; table secret_orders"},
		"/uploads/x":   {200, 403, "<html><title>b374k 3.2.3</title>root shell</html>"},
		"/index.phps":  {200, 403, "<?php\n$password = 'secret_orders';\n"},
		"/article/sql": {200, 200, "<html><title>Help</title>You have an error in your SQL syntax: what does it mean?</html>"},
	}
	for _, chunked := range []bool{false, true} {
		g, addr := real(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			a := answers[r.URL.Path]
			w.Header().Set("Content-Type", "text/html")
			if !chunked {
				w.Header().Set("Content-Length", fmt.Sprint(len(a.body)))
			}
			w.WriteHeader(a.code)
			if chunked {
				w.(http.Flusher).Flush()
			}
			_, _ = io.WriteString(w, a.body)
		}))
		for path, a := range answers {
			resp, err := http.Get("http://" + addr + path)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			intact := string(body) == a.body
			switch {
			case chunked && a.want == http.StatusForbidden:
				// The status line was already on its way; the content must not follow.
				if len(body) > 0 || err == nil {
					t.Errorf("%s (streamed): delivered %q, error %v", path, body, err)
				}
			case resp.StatusCode != a.want:
				t.Errorf("%s (streamed %v): status %d, want %d", path, chunked, resp.StatusCode, a.want)
			case a.want == 200 && !intact, path == "/broken" && !intact:
				t.Errorf("%s (streamed %v): an ordinary answer was changed: %q", path, chunked, body)
			case strings.Contains(string(body), "secret_orders") || strings.Contains(string(body), "/srv/shop"):
				t.Errorf("%s (streamed %v): details reached the visitor: %q", path, chunked, body)
			}
		}
		if n := g.Count.Withheld.Load(); n < 3 {
			t.Errorf("streamed %v: %d answers counted as withheld", chunked, n)
		}
	}
}

// While observing, nothing changes, not even a page of a web shell.
func TestObservingChangesNoAnswer(t *testing.T) {
	const shell = "<title>b374k 3.2.3</title>"
	_, addr := real(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, shell)
	}), func(g *guard.Guard) { g.SetMode(false) })
	resp, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if body, _ := io.ReadAll(resp.Body); string(body) != shell {
		t.Errorf("got %q", body)
	}
}

// One doubtful word is only recorded. Different kinds of them, one after the
// other, are a search for a hole.
func TestProbingWithManyKindsOfPayload(t *testing.T) {
	probes := []string{"java.lang.Integer", "console.log(1)", "sleep now%27", "{{name}}", "org.apache.commons.text", "../readme", "document.cookie", "$(name)", "select name from friends", "%3Cb%3Ebold", "file:///", "base64_decode"}
	l, err := New("enforce", App(), nil)
	if err != nil {
		t.Fatal(err)
	}
	stopped := 0
	for _, p := range probes {
		if l.Do("198.18.0.1", "", "GET", "/products?q="+strings.ReplaceAll(p, " ", "+"), nil, "").Code == http.StatusForbidden {
			stopped++
		}
	}
	if stopped == 0 {
		t.Error("a visitor who tried many kinds of payload was never refused")
	}
	for i := range 40 { // the same doubtful word again and again is somebody's habit
		if c := l.Do("198.18.0.2", "", "GET", fmt.Sprintf("/products?q=java.lang.Integer+%d", i), nil, "").Code; c == http.StatusForbidden {
			t.Fatalf("refused at repetition %d", i)
		}
	}
}
