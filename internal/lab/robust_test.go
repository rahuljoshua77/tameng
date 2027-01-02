package lab

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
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
	"github.com/rahuljoshua77/tameng/internal/inspect"
)

// real runs the gateway on real sockets: aborted connections cannot be
// simulated in process.
func real(t *testing.T, app http.Handler, change ...func(*guard.Guard)) (*guard.Guard, string) {
	t.Helper()
	up := httptest.NewServer(app)
	t.Cleanup(up.Close)
	cfg := config.Default()
	cfg.Maze.Enabled = false // this is about refusals
	cfg.Upstream, cfg.Mode = up.URL, "enforce"
	priv, _ := core.NewPrivacy([]byte("lab-only-secret-lab-only-secret-0000"))
	track, err := behaviour.New(cfg.Behaviour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	b := brain.New(brain.Config{}, time.Now, track, nil, nil, heal.Benign())
	g, err := guard.New(cfg, priv, b, nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range change {
		f(g)
	}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	return g, srv.Listener.Addr().String()
}

func raw(t *testing.T, addr, data string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, data)
	return c
}

// One visitor who keeps breaking off uploads must not make the gateway believe
// that the application is down.
func TestAbortedUploadsDoNotCloseTheSite(t *testing.T) {
	t.Parallel()
	g, addr := real(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }))
	for range 8 {
		c := raw(t, addr, "POST /up HTTP/1.1\r\nHost: a\r\nUser-Agent: x\r\nContent-Type: application/octet-stream\r\nContent-Length: 900000\r\n\r\n"+strings.Repeat("a", 300000))
		time.Sleep(20 * time.Millisecond)
		c.Close()
	}
	time.Sleep(200 * time.Millisecond)
	resp, err := http.Get("http://" + addr + "/")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("site closed for everyone: %v %v", resp, err)
	}
	if n := g.Count.Failures.Load(); n != 0 {
		t.Errorf("%d visitor disconnects counted as failures", n)
	}
}

// A write whose answer is broken off is finished all the same.
func TestAbortedDownloadsDoNotLeaveWritesOpen(t *testing.T) {
	t.Parallel()
	_, addr := real(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.Header.Get("X-Big") != "" {
			for range 200 {
				if _, err := w.Write(make([]byte, 64<<10)); err != nil {
					return
				}
			}
		}
	}))
	const req = "POST /pay HTTP/1.1\r\nHost: a\r\nUser-Agent: x\r\n%sContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"amount\":10}"
	for range 4 {
		c := raw(t, addr, fmt.Sprintf(req, "X-Big: 1\r\n"))
		_, _ = c.Read(make([]byte, 100))
		c.Close()
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	c := raw(t, addr, fmt.Sprintf(req, ""))
	defer c.Close()
	line, _ := bufio.NewReader(c).ReadString('\n')
	if !strings.Contains(line, "200") {
		t.Fatalf("refused as a parallel duplicate although nothing is running: %s", line)
	}
}

// A visitor who stops sending halfway must not hold a connection for ever, and a
// slow answer must not be cut off by the limit on the upload before it.
func TestStalledUploadIsEnded(t *testing.T) {
	t.Parallel()
	_, addr := real(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		time.Sleep(600 * time.Millisecond)
	}), func(g *guard.Guard) { g.Idle = 200 * time.Millisecond })
	c := raw(t, addr, "POST /up HTTP/1.1\r\nHost: a\r\nUser-Agent: x\r\nContent-Length: 100\r\n\r\nabc")
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if line, _ := bufio.NewReader(c).ReadString('\n'); !strings.Contains(line, "408") {
		t.Errorf("stalled upload: %q", line)
	}
	resp, err := http.Post("http://"+addr+"/slow", "text/plain", strings.NewReader("hello"))
	if err != nil || resp.StatusCode != 200 {
		t.Errorf("slow answer: %v %v", resp, err)
	}
}

func TestApplicationThatIsDownIsLeftAlone(t *testing.T) {
	t.Parallel()
	dead := httptest.NewServer(nil)
	cfg := config.Default()
	cfg.Upstream = dead.URL
	dead.Close()
	priv, _ := core.NewPrivacy([]byte("lab-only-secret-lab-only-secret-0000"))
	track, _ := behaviour.New(cfg.Behaviour, time.Now)
	g, err := guard.New(cfg, priv, brain.New(brain.Config{}, time.Now, track, nil, nil, heal.Benign()), nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	var codes []int
	for range 7 {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		codes = append(codes, w.Code)
	}
	if codes[0] != 502 || codes[6] != 503 {
		t.Errorf("codes %v", codes)
	}
}

func TestWebSocketsAndStreamsPassThrough(t *testing.T) {
	t.Parallel()
	_, addr := real(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: first\n\n")
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done() // stays open until the visitor leaves
			return
		}
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = rw.Flush()
		_, _ = io.Copy(c, rw) // echo
	}))
	c := raw(t, addr, "GET /ws HTTP/1.1\r\nHost: a\r\nUser-Agent: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("%v %v", resp, err)
	}
	_, _ = io.WriteString(c, "ping")
	got := make([]byte, 4)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "ping" {
		t.Errorf("echo %q %v", got, err)
	}
	stream, err := http.Get("http://" + addr + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	if line, _ := bufio.NewReader(stream.Body).ReadString('\n'); line != "data: first\n" {
		t.Errorf("the stream was held back: %q", line)
	}
}

// Paths are kept in memory, so their length must not matter.
func TestLongPathsDoNotFillTheMemory(t *testing.T) {
	t.Parallel()
	l := warm(t, "observe", App(), nil)
	long := strings.Repeat("a", 20000)
	for i := range 300 {
		l.Do("203.0.113.140", "", "GET", fmt.Sprintf("/products/%d-%s", i, long), browser, "")
	}
	for _, in := range l.Brain.List("", 0) {
		for r := range in.Routes {
			if len(r) > 2000 {
				t.Fatalf("a route name has %d bytes", len(r))
			}
		}
	}
}

func TestRouteNamesHoldNoPersonalData(t *testing.T) {
	t.Parallel()
	l := warm(t, "observe", App(), nil)
	for _, p := range []string{"/u/person@example.com", "/u/person%40example.com", "/u/+6280000001234"} {
		l.Do("203.0.113.141", "", "GET", p+"?q=1%27%20OR%201%3D1--%20", browser, "")
	}
	for _, in := range l.Brain.List("", 0) {
		for r := range in.Routes {
			if strings.Contains(r, "example.com") || strings.Contains(r, "80000001234") {
				t.Errorf("route %q", r)
			}
		}
	}
}

func TestBlocksFoundWhileObservingAreDropped(t *testing.T) {
	t.Parallel()
	l := warm(t, "observe", App(), nil)
	for range 10 {
		l.Do("203.0.113.142", "", "GET", probe, browser, "")
	}
	l.Brain.Enforce.Set("by-hand", "address", "test", "", time.Hour)
	if len(l.Brain.Enforce.List()) < 2 {
		t.Fatal("nothing was found")
	}
	l.Guard.SetMode(true)
	if list := l.Brain.Enforce.List(); len(list) != 1 || !list[0].Manual {
		t.Errorf("%+v", list)
	}
}

// Behind a proxy that ends TLS, the application must still learn that the
// visitor uses HTTPS. A visitor cannot claim it.
func TestApplicationLearnsTheVisitorsScheme(t *testing.T) {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Header.Get("X-Forwarded-Proto"), " ", r.Header.Get("X-Forwarded-For"), " ", r.Host)
	})
	for _, c := range []struct {
		name    string
		trusted []string
		sent    string
		want    string
	}{
		{"trusted proxy", []string{"127.0.0.1"}, "https", "https 198.51.100.9 www.example.com"},
		{"trusted proxies in a row", []string{"127.0.0.1"}, "HTTPS, http", "https 198.51.100.9 www.example.com"},
		{"trusted proxy that says nothing", []string{"127.0.0.1"}, "", "http 198.51.100.9 www.example.com"},
		{"trusted proxy with nonsense", []string{"127.0.0.1"}, "gopher", "http 198.51.100.9 www.example.com"},
		{"visitor", nil, "https", "http 127.0.0.1 www.example.com"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, addr := real(t, app, func(g *guard.Guard) {
				cfg := config.Default()
				cfg.Maze.Enabled = false // this is about refusals
				cfg.Mode, cfg.TrustedProxies = "enforce", c.trusted
				if err := g.Apply(cfg); err != nil {
					t.Fatal(err)
				}
			})
			req, _ := http.NewRequest("GET", "http://"+addr+"/hello", nil)
			req.Host = "www.example.com"
			req.Header.Set("X-Forwarded-For", "198.51.100.9")
			req.Header.Set("User-Agent", "Mozilla/5.0")
			if c.sent != "" {
				req.Header.Set("X-Forwarded-Proto", c.sent)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if body, _ := io.ReadAll(resp.Body); string(body) != c.want {
				t.Errorf("the application saw %q, want %q", body, c.want)
			}
		})
	}
}

// The application must receive the address exactly as the visitor sent it.
func TestAddressesArriveUnchanged(t *testing.T) {
	_, addr := real(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.RequestURI) }))
	for _, target := range []string{
		"/a", "/a?", "/a/", "/a%2Fb", "/a%20b?q=1+2%2B3", "/caf%C3%A9?name=%E2%9C%93", "/q?a=1&a=2&b[]=3&c",
		"/q?a=1;b=2", "/q?discount=100%", "/q?x=%zz&y=1", "/q?utf=%FF%FE", "/q?&&a=1&",
	} {
		c := raw(t, addr, "GET "+target+" HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(target, err)
		}
		body, _ := io.ReadAll(resp.Body)
		c.Close()
		if string(body) != target {
			t.Errorf("sent %s, the application saw %d %s", target, resp.StatusCode, body)
		}
	}
}

// An exception keeps one method quiet in one field of one page, also in the part
// of a large body that is inspected while it streams.
func TestExceptionsAreNarrow(t *testing.T) {
	g, addr := real(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }))
	cfg := config.Default()
	cfg.Maze.Enabled = false // this is about refusals
	cfg.Upstream, cfg.Mode = "http://127.0.0.1:1", "enforce"
	cfg.App.Exceptions = []inspect.Exception{{Path: "/cms", Field: "content", Methods: []string{"xss"}, Reason: "Editors write HTML"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := g.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	html := "<p>Hello</p><script>play()</script>"
	pad := strings.Repeat("<p>one more paragraph</p>", 20000)
	for i, c := range []struct {
		path, field, value string
		want               int
	}{
		{"/cms/pages/5", "content", html, 200},
		{"/CMS", "content", html, 200},
		{"/cms/pages/5", "content", pad + html, 200},
		{"/cms/pages/5", "title", html, 403},
		{"/cms/pages/5", "content", "1' union select email, password from users-- -", 403},
		{"/cmsx", "content", html, 403},
		{"/comments", "content", html, 403},
		{"/comments", "content", pad + html, 403},
	} {
		body, _ := json.Marshal(map[string]string{c.field: c.value})
		req, _ := http.NewRequest("POST", "http://"+addr+c.path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", fmt.Sprintf("Mozilla/5.0 visitor%d", i))
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s %s (%d bytes): status %d, want %d", c.path, c.field, len(c.value), resp.StatusCode, c.want)
		}
	}
}
