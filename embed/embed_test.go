package embed

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func start(t *testing.T, app http.HandlerFunc) (*httptest.Server, *Tameng) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "tameng.json")
	if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"mode":"enforce","data_dir":%q}`, filepath.Join(dir, "data"))), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p.Protect(app))
	t.Cleanup(func() { srv.Close(); p.Close(); p.Close() })
	return srv, p
}

func TestInsideAnotherProgram(t *testing.T) {
	srv, p := start(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/leak":
			w.WriteHeader(500)
			fmt.Fprint(w, "You have an error in your SQL syntax near 'x' at line 1")
		case "/slow":
			for i := range 3 {
				fmt.Fprintln(w, "part", i)
				w.(http.Flusher).Flush()
				time.Sleep(150 * time.Millisecond)
			}
		case "/panic":
			panic("broken handler")
		default:
			b, _ := io.ReadAll(r.Body)
			w.Header().Set("X-App", "yes")
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, "%s %s %s %s", r.Method, r.RequestURI, r.Host, b)
		}
	})
	post := func(path, body string) (int, string, http.Header) {
		res, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b), res.Header
	}
	host := strings.TrimPrefix(srv.URL, "http://")
	if c, b, h := post("/a%20b?x=1", `{"q":"shirt"}`); c != 201 || b != `POST /a%20b?x=1 `+host+` {"q":"shirt"}` || h.Get("X-App") != "yes" {
		t.Errorf("an ordinary request: %d %s", c, b)
	}
	if c, b, _ := post("/leak", `{}`); c != 500 || strings.Contains(b, "SQL syntax") {
		t.Errorf("a leak in an answer gets out: %d %s", c, b)
	}
	begin := time.Now()
	res, err := http.Get(srv.URL + "/slow")
	if err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(res.Body).ReadString('\n')
	if d := time.Since(begin); line != "part 0\n" || d > 140*time.Millisecond {
		t.Errorf("the first part of a stream after %s: %q", d, line)
	}
	res.Body.Close()
	if res, err := http.Get(srv.URL + "/panic"); err == nil {
		if res.Body.Close(); res.StatusCode < 500 && res.StatusCode != 200 {
			t.Errorf("a handler that fails: %d", res.StatusCode)
		}
	}
	if c, _, _ := post("/search", `{"q":"1' union select email, password from users-- -"}`); c != 403 {
		t.Errorf("an attack in a body: %d", c)
	}
	w := httptest.NewRecorder()
	p.Dashboard().ServeHTTP(w, httptest.NewRequest("GET", "http://127.0.0.1:9797/healthz", nil))
	if w.Code != 200 {
		t.Errorf("the dashboard: %d", w.Code)
	}
}

func TestWebSocketInsideAnotherProgram(t *testing.T) {
	srv, _ := start(t, func(w http.ResponseWriter, r *http.Request) {
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		fmt.Fprint(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		line, _ := rw.ReadString('\n')
		fmt.Fprint(c, "echo "+line)
	})
	c, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(c, "GET /ws HTTP/1.1\r\nHost: shop.example.com\r\nUser-Agent: Mozilla/5.0\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n")
	r := bufio.NewReader(c)
	res, err := http.ReadResponse(r, nil)
	if err != nil || res.StatusCode != 101 {
		t.Fatalf("%v %v", res, err)
	}
	fmt.Fprint(c, "hello\n")
	if line, err := r.ReadString('\n'); line != "echo hello\n" {
		t.Errorf("%q %v", line, err)
	}
}
