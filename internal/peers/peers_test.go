package peers

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
)

const (
	secret = "synthetic-secret-synthetic-secret-0000"
	shared = "synthetic-peer-key-synthetic-peer-0000"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type instance struct {
	*Peers
	enforce *decide.Enforcer
	url     string
}

func start(t *testing.T, c *clock, secret, key string) *instance {
	t.Helper()
	priv, err := core.NewPrivacy([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	e := decide.NewEnforcer(c.now)
	p := New(Config{Listen: "127.0.0.1:0", Key: key}, priv, e, c.now)
	srv := httptest.NewServer(p.Handler())
	t.Cleanup(srv.Close)
	return &instance{p, e, srv.URL}
}

func meet(all ...*instance) {
	for _, a := range all {
		for _, b := range all {
			if a != b {
				a.cfg.URLs = append(a.cfg.URLs, b.url)
			}
		}
	}
}

// talk lets every instance speak twice, so that news can come back.
func talk(c *clock, all ...*instance) {
	for range 2 {
		c.add(time.Second)
		for _, i := range all {
			i.Step(context.Background())
		}
	}
}

func TestBlocksAreShared(t *testing.T) {
	c := &clock{t: time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)}
	a, b, d := start(t, c, secret, shared), start(t, c, secret, shared), start(t, c, secret, shared)
	meet(a, b, d)
	who := decide.Who{Client: "c_1", Session: "s_1", Address: "a_1"}
	a.enforce.Add(who, decide.BlockEntry{Method: "sqli", Reason: "score 0.97", Ref: "ABC"})
	talk(c, a, b, d)
	for _, i := range []*instance{b, d} {
		got := i.enforce.Check("c_1")
		if got == nil || got.Origin != a.id || got.Ref != "ABC" {
			t.Fatalf("the block did not arrive: %+v", got)
		}
		if i.enforce.Check("s_1") == nil {
			t.Error("the block of the session did not arrive")
		}
	}

	// A mistake corrected on one instance is corrected on all of them, and it
	// does not come back from the one that made it.
	c.add(time.Minute)
	b.enforce.Release(func(x decide.BlockEntry) bool { return x.Key == "c_1" || x.Key == "s_1" })
	talk(c, a, b, d)
	c.add(fullSync + time.Second)
	talk(c, a, b, d)
	for n, i := range []*instance{a, b, d} {
		if i.enforce.Check("c_1", "s_1") != nil {
			t.Errorf("instance %d still blocks after the release", n)
		}
	}

	// The same visitor attacks again.
	c.add(time.Minute)
	d.enforce.Add(who, decide.BlockEntry{Method: "xss"})
	talk(c, a, b, d)
	if x := a.enforce.Check("c_1"); x == nil || x.Method != "xss" {
		t.Errorf("a new block after a release did not arrive: %+v", x)
	}
}

// A new instance learns everything at its start, also what is older.
func TestNewInstanceCatchesUp(t *testing.T) {
	c := &clock{t: time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)}
	a := start(t, c, secret, shared)
	a.enforce.Set("a_9", "address", "synthetic", "", 24*time.Hour)
	c.add(3 * time.Hour)
	b := start(t, c, secret, shared)
	b.cfg.URLs = []string{a.url} // only the new one knows the other
	talk(c, b)
	if b.enforce.Check("a_9") == nil {
		t.Error("the older block is missing")
	}
	if s := b.Status(); len(s) != 1 || s[0].Received != 1 || s[0].Problem != "" {
		t.Errorf("status %+v", s)
	}
}

func TestStrangersAreRefused(t *testing.T) {
	c := &clock{t: time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)}
	a := start(t, c, secret, shared)
	for name, other := range map[string]*instance{
		"another key":    start(t, c, secret, strings.Repeat("x", 40)),
		"another secret": start(t, c, strings.Repeat("y", 40), shared),
		"another time":   start(t, &clock{t: c.now().Add(time.Hour)}, secret, shared),
	} {
		other.enforce.Set("a_7", "address", "synthetic", "", 2*time.Hour)
		other.cfg.URLs = []string{a.url}
		other.Step(context.Background())
		if a.enforce.Check("a_7") != nil {
			t.Errorf("%s: a block was accepted", name)
		}
		if s := other.Status(); len(s) != 1 || s[0].Problem == "" {
			t.Errorf("%s: the problem is not reported: %+v", name, s)
		}
	}
	good, other := a.pack(a.message(time.Time{})), a.pack(a.message(time.Time{}))
	for name, x := range map[string]struct {
		body   []byte
		ticket string
	}{
		"nothing":                    {nil, ""},
		"no ticket":                  {good, ""},
		"an invented ticket":         {good, strings.Repeat("A", 90)},
		"the ticket of another":      {good, a.ticket(other)},
		"a message used as a ticket": {good, base64.RawURLEncoding.EncodeToString(good)},
	} {
		if code, text := send(t, a, x.body, x.ticket); code != http.StatusForbidden || text != "refused" {
			t.Errorf("%s: %d %q", name, code, text)
		}
	}
	// A message changed on its way is refused as a whole.
	m := a.pack(a.message(time.Time{}))
	m[len(m)-1] ^= 1
	if _, err := a.unpack(m); err == nil {
		t.Error("a changed message was accepted")
	}
}

// send gives a message to an instance and returns what it says.
func send(t *testing.T, to *instance, body []byte, ticket string) (int, string) {
	t.Helper()
	req, err := http.NewRequest("POST", to.url+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(header, ticket)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	text, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(text))
}

// Somebody on the network can record a message and send it again.
func TestARecordedMessageIsRefused(t *testing.T) {
	c := &clock{t: time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)}
	a, b := start(t, c, secret, shared), start(t, c, secret, shared)
	a.enforce.Add(decide.Who{Client: "c_1", Address: "a_1"}, decide.BlockEntry{Method: "sqli"})
	raw := a.pack(a.message(time.Time{}))
	ticket := a.ticket(raw)
	if code, _ := send(t, b, raw, ticket); code != 200 || b.enforce.Check("c_1") == nil {
		t.Fatalf("precondition: %d", code)
	}
	c.add(10 * time.Second)
	b.enforce.Release(func(decide.BlockEntry) bool { return true })
	for range 3 {
		c.add(50 * time.Second)
		if code, _ := send(t, b, raw, ticket); code != http.StatusForbidden {
			t.Errorf("the same message again: %d", code)
		}
	}
	if b.enforce.Check("c_1") != nil {
		t.Error("a recorded message brought back a block that was lifted")
	}
	// What is too old to be accepted need not be remembered.
	c.add(5 * time.Minute)
	raw = a.pack(a.message(time.Time{}))
	if send(t, b, raw, a.ticket(raw)); len(b.used) != 1 {
		t.Errorf("%d tickets in memory", len(b.used))
	}
}

// All blocks travel, or one instance would refuse a visitor whom another serves.
func TestManyBlocks(t *testing.T) {
	c := &clock{t: time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)}
	a, b := start(t, c, secret, shared), start(t, c, secret, shared)
	const many = 50_000
	reason := strings.Repeat("reason ", 20)
	for i := range many {
		a.enforce.Set(fmt.Sprintf("a_%032d", i), "address", reason, strings.Repeat("s", 120), 24*time.Hour)
	}
	b.cfg.URLs = []string{a.url}
	b.client.Timeout = time.Minute
	b.Step(context.Background())
	if n, s := len(b.enforce.List()), b.Status(); n != many || s[0].Problem != "" {
		t.Errorf("%d of %d blocks arrived: %+v", n, many, s[0])
	}
}

// Somebody without the key must not make this instance hold much memory.
func TestStrangersCannotFillTheMemory(t *testing.T) {
	c := &clock{t: time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)}
	a := start(t, c, secret, shared)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	junk := make([]byte, 1<<20)
	for range 20 {
		n, err := net.Dial("tcp", strings.TrimPrefix(a.url, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer n.Close()
		fmt.Fprintf(n, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", path, 15<<20)
		_ = n.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
		for range 14 {
			if _, err := n.Write(junk); err != nil {
				break // refused before it was sent
			}
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if used := (int64(after.HeapAlloc) - int64(before.HeapAlloc)) >> 20; used > 16 {
		t.Errorf("20 connections without the key hold %d MB", used)
	}
}

// The service of a cluster answers with the addresses of all instances,
// including the one that asks.
func TestOneNameForAllInstances(t *testing.T) {
	c := &clock{t: time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)}
	a := start(t, c, secret, shared)
	u, _ := url.Parse(a.url)
	a.cfg.URLs = []string{"http://tameng-peers.example:" + u.Port()}
	a.lookup = func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil }
	talk(c, a)
	if s := a.Status(); len(s) != 0 {
		t.Errorf("an instance lists itself: %+v", s)
	}
	a.lookup = func(context.Context, string) ([]string, error) { return nil, &net.DNSError{} }
	c.add(2 * time.Hour)
	a.Step(context.Background())
	if s := a.Status(); len(s) != 1 || s[0].Problem == "" {
		t.Errorf("a name that cannot be resolved is not reported: %+v", s)
	}
}

// Containers come and go. An address that the name no longer leads to must not
// stay on the dashboard as a problem for ever.
func TestReplacedInstanceIsForgotten(t *testing.T) {
	c := &clock{t: time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)}
	a, b := start(t, c, secret, shared), start(t, c, secret, shared)
	u, _ := url.Parse(b.url)
	a.cfg.URLs = []string{"http://tameng-peers.example:" + u.Port()}
	found := []string{"127.0.0.1", "127.0.0.9"}
	a.lookup = func(context.Context, string) ([]string, error) { return found, nil }
	a.Step(context.Background())
	if s := a.Status(); len(s) != 2 {
		t.Fatalf("both addresses should be listed: %+v", s)
	}
	found = found[:1]
	for range 12 {
		c.add(time.Minute)
		a.Step(context.Background())
	}
	if s := a.Status(); len(s) != 1 || s[0].Peer != "127.0.0.1:"+u.Port() || s[0].Problem != "" {
		t.Errorf("only the living instance should be left: %+v", s)
	}
}

func TestValidate(t *testing.T) {
	for _, bad := range []Config{
		{URLs: []string{"http://10.0.0.2:9798"}, Key: shared},
		{Listen: "9798", Key: shared},
		{Listen: "0.0.0.0:9798", Key: "short"},
		{Listen: "0.0.0.0:9798", URLs: []string{"10.0.0.2:9798"}, Key: shared},
		{Listen: "0.0.0.0:9798", URLs: []string{"http://10.0.0.2"}, Key: shared},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
	for _, good := range []Config{{}, {Listen: "0.0.0.0:9798", URLs: []string{"http://10.0.0.2:9798", "https://b.example:443"}, Key: shared}} {
		if err := good.Validate(); err != nil {
			t.Error(err)
		}
	}
}
