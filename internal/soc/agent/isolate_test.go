package agent

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/soc/wire"
)

// An agent that reaches the server through an HTTP proxy is isolated. The
// firewall must let through the one connection that the agent really uses.
func TestIsolationBehindAProxy(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{}`) }))
	defer srv.Close()
	connects := []string{}
	var connectsMu sync.Mutex
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "only CONNECT", 405)
			return
		}
		connectsMu.Lock()
		connects = append(connects, r.Host)
		connectsMu.Unlock()
		out, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		in, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			t.Error(err)
			_ = in.Close()
			_ = out.Close()
			return
		}
		if err := rw.Flush(); err != nil {
			t.Error(err)
			_ = in.Close()
			_ = out.Close()
			return
		}
		go func() { _, _ = io.Copy(out, rw); _ = out.Close() }()
		go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
	}))
	defer proxy.Close()
	dir := t.TempDir()
	nft := filepath.Join(dir, "nft")
	if err := os.WriteFile(nft, []byte("#!/bin/sh\ncat > "+dir+"/rules\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	c := DefaultConfig()
	c.Malware.On = false
	c.Server, c.Fingerprint, c.Allow = "https://soc.example.com:8443", fmt.Sprintf("%x", sha256.Sum256(srv.Certificate().Raw)), []string{"isolate_host"}
	a := testAgent(t, c, map[string]string{"nft": nft})
	// What HTTPS_PROXY does; the environment is read only once per process.
	u, _ := url.Parse(proxy.URL)
	a.link.http.Transport.(*http.Transport).Proxy = http.ProxyURL(u)
	if err := a.link.json(context.Background(), "POST", "/agent/hello", struct{}{}, nil); err != nil {
		t.Fatal(err)
	}
	said, err := a.act.isolate(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "rules"))
	var open []string
	for _, m := range regexp.MustCompile(`daddr (\S+) tcp dport (\S+) accept`).FindAllStringSubmatch(string(b), -1) {
		open = append(open, net.JoinHostPort(m[1], m[2]))
	}
	if len(open) != 1 || open[0] != u.Host || !strings.Contains(said, "proxy") || len(connects) != 2 {
		t.Errorf("CONNECT to %v through %s; the agent says %q; the firewall lets out only %v", connects, u.Host, said, open)
	}
}

// The firewall closes the way to the server after all. A machine that nobody can
// free any more would be lost.
func TestIsolationThatCutsOffTheServerIsTakenBack(t *testing.T) {
	dir := t.TempDir()
	var gone atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if gone.Load() {
			panic(http.ErrAbortHandler)
		}
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	nft := filepath.Join(dir, "nft")
	if err := os.WriteFile(nft, []byte("#!/bin/sh\ncat > "+dir+"/rules\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	c := DefaultConfig()
	c.Malware.On = false
	c.Server, c.Allow = srv.URL, []string{"isolate_host"}
	a := testAgent(t, c, map[string]string{"nft": nft})
	if err := a.link.json(context.Background(), "POST", "/agent/hello", struct{}{}, nil); err != nil {
		t.Fatal(err)
	}
	gone.Store(true)
	res := a.act.do(context.Background(), wire.Order{Kind: "isolate_host", Status: "running"})
	b, _ := os.ReadFile(filepath.Join(dir, "rules"))
	if _, on := a.act.state(); res.OK || on || strings.Contains(string(b), "chain output") || !strings.Contains(res.Result, "taken back") {
		t.Errorf("%+v, isolated %v\n%s", res, on, b)
	}
	if kept, _ := os.ReadFile(a.act.file()); strings.TrimSpace(string(kept)) != "false" {
		t.Errorf("after a restart it would be isolated: %s", kept)
	}
	gone.Store(false)
	if res := a.act.do(context.Background(), wire.Order{Kind: "isolate_host", Status: "running"}); !res.OK {
		t.Errorf("%+v", res)
	}
}
