package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/wire"
)

// identity is what the server gave this agent when it joined.
type identity struct {
	Server string `json:"server"`
	ID     string `json:"id"`
	Token  string `json:"token"`
}

// refused is an answer of the server that says no.
type refused struct {
	Status  int
	Message string
}

func (r *refused) Error() string {
	return fmt.Sprintf("the server answers %d: %s", r.Status, r.Message)
}

// link talks to the server.
type link struct {
	base string
	me   identity
	http *http.Client

	shift atomic.Int64 // milliseconds that the clock of the server is ahead of ours

	mu      sync.Mutex
	dialled string                    // the last one, also if it was not reached
	last    map[string]netip.AddrPort // what was dialled -> where it was reached, to find the server without DNS
	saved   string                    // the same as it is on the disk
}

func newLink(c *Config) *link {
	l := &link{base: c.Server + "/api/v1", last: map[string]netip.AddrPort{}}
	l.http = &http.Client{Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{TLSClientConfig: wire.TLS(c.Fingerprint), DialContext: l.dial, ForceAttemptHTTP2: true, MaxIdleConns: 4, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 15 * time.Second, Proxy: http.ProxyFromEnvironment}}
	return l
}

// dial remembers where the server was reached, because an isolated machine
// cannot ask a name server. Behind a proxy that is the address of the proxy.
func (l *link) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: 15 * time.Second}
	c, err := d.DialContext(ctx, network, addr)
	// Never held while dialling: the firewall asks server() with its own lock held.
	l.mu.Lock()
	l.dialled = addr
	last, known := l.last[addr]
	if err == nil {
		if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
			if at := a.AddrPort(); at.IsValid() {
				l.last[addr] = netip.AddrPortFrom(at.Addr().Unmap().WithZone(""), at.Port())
			}
		}
	}
	l.mu.Unlock()
	if err != nil && known && last.String() != addr {
		return d.DialContext(ctx, network, last.String())
	}
	return c, err
}

// server returns the addresses and ports that lead to the server.
func (l *link) server() (at []netip.AddrPort) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, x := range l.last {
		if !slices.Contains(at, x) {
			at = append(at, x)
		}
	}
	slices.SortFunc(at, netip.AddrPort.Compare)
	return at
}

// remember saves where the server was reached, and recall reads it again.
func (l *link) remember(path string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, err := json.Marshal(l.last)
	if err != nil || string(b) == l.saved {
		return err
	}
	if err := writeFile(path, b); err != nil {
		return err
	}
	l.saved = string(b)
	return nil
}

func (l *link) recall(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var saved map[string]netip.AddrPort
	if err := json.Unmarshal(b, &saved); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	at := saved[l.dialled] // never that of an old server or proxy
	if !at.IsValid() {
		return errors.New("the last address of the server is not known")
	}
	l.last[l.dialled] = at
	return nil
}

// proxied tells whether the way to the server leads through a proxy.
func (l *link) proxied() bool {
	r, err := http.NewRequest(http.MethodGet, l.base, nil)
	t, ok := l.http.Transport.(*http.Transport)
	if err != nil || !ok || t.Proxy == nil {
		return false
	}
	u, err := t.Proxy(r)
	return err == nil && u != nil
}

// again asks the server for something small over a new connection.
func (l *link) again(ctx context.Context, since int64) error {
	l.http.CloseIdleConnections()
	err := l.json(ctx, http.MethodGet, fmt.Sprintf("/enforce/decisions?since=%d", since), nil, nil)
	if r := (*refused)(nil); errors.As(err, &r) {
		return nil // it says no, but it is there
	}
	return err
}

func (l *link) call(ctx context.Context, method, path string, body []byte, kind string, out any) error {
	r, err := http.NewRequestWithContext(ctx, method, l.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if l.me.Token != "" {
		r.Header.Set("Authorization", "Bearer "+l.me.Token)
	}
	if kind == "gzip" {
		r.Header.Set("Content-Encoding", "gzip")
		r.Header.Set("Content-Type", "application/x-ndjson")
	} else if len(body) > 0 {
		r.Header.Set("Content-Type", "application/json")
	}
	res, err := l.http.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if err != nil {
		return err
	}
	if res.StatusCode/100 != 2 {
		var e struct {
			Error struct{ Message string }
		}
		if json.Unmarshal(b, &e) != nil || e.Error.Message == "" {
			e.Error.Message = http.StatusText(res.StatusCode)
		}
		return &refused{res.StatusCode, e.Error.Message}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

func (l *link) json(ctx context.Context, method, path string, in, out any) error {
	var b []byte
	if in != nil {
		var err error
		if b, err = json.Marshal(in); err != nil {
			return err
		}
	}
	return l.call(ctx, method, path, b, "json", out)
}

func (l *link) events(ctx context.Context, lines [][]byte) error {
	var z bytes.Buffer
	w, err := gzip.NewWriterLevel(&z, gzip.BestSpeed)
	if err != nil {
		return err
	}
	for _, x := range lines {
		if _, err := w.Write(append(x, '\n')); err != nil {
			return err
		}
	}
	if err := w.Close(); err != nil {
		return err
	}
	return l.call(ctx, "POST", "/agent/events", z.Bytes(), "gzip", nil)
}

func identityFile(dir string) string { return filepath.Join(dir, "identity.json") }

// Joined says whether the agent has an identity for its server.
func Joined(c Config) bool {
	id, err := loadIdentity(&c)
	return err == nil && id.Token != ""
}

func loadIdentity(c *Config) (id identity, err error) {
	b, err := os.ReadFile(identityFile(c.DataDir))
	if err != nil {
		return id, err
	}
	if err := json.Unmarshal(b, &id); err != nil {
		return id, fmt.Errorf("%s: %w", identityFile(c.DataDir), err)
	}
	if id.Server != c.Server {
		return identity{}, fmt.Errorf("this agent belongs to %s; join %s with a new enrollment token", id.Server, c.Server)
	}
	return id, nil
}

// Join asks the server for an identity with a token from the dashboard.
func Join(ctx context.Context, c Config, token, version string) error {
	l := newLink(&c)
	var out wire.Enrolled
	if err := l.json(ctx, "POST", "/agent/enroll", wire.Enroll{Token: strings.TrimSpace(token), Name: c.Name, OS: system().OS, Arch: system().Arch, Version: version, Capabilities: c.Allow}, &out); err != nil {
		return err
	}
	if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(identity{c.Server, out.ID, out.Token})
	if err != nil {
		return err
	}
	return writeFile(identityFile(c.DataDir), b)
}

// writeFile replaces a file as a whole, readable for the owner only.
func writeFile(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails after the rename, which is fine
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
