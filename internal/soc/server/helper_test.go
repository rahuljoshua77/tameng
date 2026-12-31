package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// site is a running server and somebody who talks to it.
type site struct {
	t    testing.TB
	s    *Server
	url  string
	stop func()
	http *http.Client
}

const password = "a long and good passphrase"

// Hundreds of logins happen here, and only one test is about what they cost.
func TestMain(m *testing.M) {
	core.TestingRounds(10)
	os.Setenv("TAMENG_SERVER_ADMIN_PASSWORD", password)
	os.Exit(m.Run())
}

func start(t testing.TB, change func(*Config)) *site {
	t.Helper()
	c := DefaultConfig()
	c.Listen, c.DataDir, c.TLS.Off, c.CheckpointSec, c.QueueMB = "127.0.0.1:0", t.TempDir(), true, 1, 64
	if change != nil {
		change(&c)
	}
	return run(t, c)
}

func run(t testing.TB, c Config) *site {
	t.Helper()
	if err := c.check(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s, err := Open(ctx, c, "test")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	stopped := false
	x := &site{t: t, s: s, url: "http://" + s.Address.String()}
	x.stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		if err := <-done; err != nil {
			t.Errorf("the server ended with an error: %v", err)
		}
	}
	t.Cleanup(x.stop)
	return x
}

// person logs in and returns a client with the session.
func (x *site) person(name, pass string) *client {
	x.t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &client{x: x, http: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
	if code, b := c.do("POST", "/login", map[string]string{"name": name, "password": pass}); code != 200 {
		x.t.Fatalf("login of %s: %d %s", name, code, b)
	}
	return c
}

// admin logs in as administrator, who has to change the first password.
func (x *site) admin() *client {
	x.t.Helper()
	c := x.person("admin", password)
	if code, b := c.do("POST", "/me/password", map[string]string{"old": password, "new": password + " 2"}); code != 204 {
		x.t.Fatalf("%d %s", code, b)
	}
	return x.person("admin", password+" 2")
}

func (x *site) key(admin *client, role string) *client {
	x.t.Helper()
	var out struct{ Token string }
	admin.must("POST", "/keys", map[string]any{"name": role, "role": role}, &out)
	return &client{x: x, name: role, token: out.Token, http: &http.Client{Timeout: 30 * time.Second}}
}

type client struct {
	x     *site
	http  *http.Client
	name  string
	token string
	head  map[string]string
}

func (c *client) do(method, path string, in any) (int, []byte) {
	c.x.t.Helper()
	var body io.Reader
	switch v := in.(type) {
	case nil:
	case string:
		body = strings.NewReader(v)
	case []byte:
		body = bytes.NewReader(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			c.x.t.Fatal(err)
		}
		body = bytes.NewReader(b)
	}
	r, err := http.NewRequest(method, c.x.url+"/api/v1"+path, body)
	if err != nil {
		c.x.t.Fatal(err)
	}
	if c.token != "" {
		r.Header.Set("Authorization", "Bearer "+c.token)
	} else {
		r.Header.Set("X-Tameng", "1")
	}
	for k, v := range c.head {
		r.Header.Set(k, v)
	}
	if h := r.Header.Get("Host"); h != "" {
		r.Host = h
	}
	res, err := c.http.Do(r)
	if err != nil {
		c.x.t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		c.x.t.Fatal(err)
	}
	return res.StatusCode, b
}

func (c *client) must(method, path string, in, out any) {
	c.x.t.Helper()
	code, b := c.do(method, path, in)
	if code/100 != 2 {
		c.x.t.Fatalf("%s %s: %d %s", method, path, code, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			c.x.t.Fatalf("%s %s: %v in %s", method, path, err, b)
		}
	}
}

// deliver sends the lines of an attack in the way in which they would arrive:
// what an agent sees only comes from the agent on that machine. It returns the
// name of the source.
func (x *site) deliver(admin, in *client, source, format, text string) string {
	x.t.Helper()
	var out struct{ Accepted int }
	n := len(strings.Split(strings.TrimSpace(text), "\n"))
	defer func() {
		x.t.Helper()
		if out.Accepted != n {
			x.t.Fatalf("%d of %d lines were accepted", out.Accepted, n)
		}
	}()
	if format != "tameng-agent" {
		in.must("POST", "/ingest?source="+source+"&format="+format, text, &out)
		return "http:" + in.name + "/" + source
	}
	var first struct{ Fields map[string]string }
	line, _, _ := strings.Cut(text, "\n")
	if err := json.Unmarshal([]byte(line), &first); err != nil {
		x.t.Fatal(err)
	}
	token, code := x.enroll(admin, first.Fields["host.name"])
	if code/100 != 2 {
		x.t.Fatalf("the agent could not join: %d", code)
	}
	var b strings.Builder
	for i, l := range strings.Split(strings.TrimSpace(text), "\n") {
		o, _ := json.Marshal(map[string]string{"key": fmt.Sprintf("%s-%d", source, i), "format": format, "data": l})
		b.Write(append(o, '\n'))
	}
	c := &client{x: x, http: http.DefaultClient, token: token, head: map[string]string{"Content-Type": "application/x-ndjson"}}
	c.must("POST", "/agent/events", b.String(), &out)
	return "agent:" + first.Fields["host.name"]
}

// settle waits until everything that was delivered is processed.
func (x *site) settle() {
	x.t.Helper()
	have := uint64(0)
	// A slow machine may take its time, as long as it moves.
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		n := x.s.pipe.Stats.Snapshot()
		if n.Processed+n.Failed+n.Repeated >= n.Received && x.s.q.State().Waiting == 0 && !x.s.pipe.Busy() {
			return
		}
		if done := n.Processed + n.Failed + n.Repeated; done > have {
			have, end = done, time.Now().Add(60*time.Second)
		}
	}
	x.t.Fatalf("not processed: %+v", x.s.pipe.Stats.Snapshot())
}

// until repeats a check. It only waits long when something is wrong.
func (x *site) until(what string, f func() bool) {
	x.t.Helper()
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if f() {
			return
		}
	}
	x.t.Fatalf("waited in vain: %s", what)
}

func (x *site) within(d time.Duration, f func() bool) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if f() {
			return true
		}
	}
	return false
}

type listOf[T any] struct {
	Items []T
	Total int
}

func jsonInto(b []byte, v any) error { return json.Unmarshal(b, v) }
