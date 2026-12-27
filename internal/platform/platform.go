// Package platform connects the gateway with a Tameng server: findings go
// there, and what the server wants to be refused comes back.
//
// The gateway itself only keeps pseudonyms. The server needs the real addresses
// to compare the gateway with other sources, so this is off until somebody
// configures it.
package platform

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/wire"
)

// Config names the server.
type Config struct {
	URL         string `json:"url"`         // https://soc.example.com:8443; "" = not connected
	Fingerprint string `json:"fingerprint"` // of its certificate, if no known authority has signed it
	Send        string `json:"send"`        // findings | all
	Block       bool   `json:"block"`       // refuse what the server has decided to block
	Key         string `json:"-"`           // TAMENG_PLATFORM_KEY, with the role gateway
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	if c.URL == "" {
		return nil
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" || strings.Trim(u.Path, "/") != "" || u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("platform.url: %q is not like https://soc.example.com:8443", c.URL)
	}
	if ip, _ := netip.ParseAddr(u.Hostname()); u.Scheme == "http" && u.Hostname() != "localhost" && !ip.IsLoopback() {
		return errors.New("platform.url: the server has to be reached over https")
	}
	if c.Fingerprint != "" {
		if c.Fingerprint, err = wire.CleanFingerprint(c.Fingerprint); err != nil {
			return fmt.Errorf("platform.fingerprint: %w", err)
		}
	}
	if c.Send != "findings" && c.Send != "all" {
		return errors.New("platform.send must be findings or all")
	}
	if c.Key == "" {
		return errors.New("TAMENG_PLATFORM_KEY is missing; create a key with the role gateway on the server")
	}
	return nil
}

// Request is what the gateway tells about a request.
type Request struct {
	Time       time.Time
	IP         string
	Method     string
	Host       string
	Path       string
	Agent      string
	Status     int
	Attack     string
	Rule       string
	Confidence float64
	Decision   string
	Evidence   string
	Reference  string
}

const (
	waiting = 20_000 // requests in memory while the server is away
	atOnce  = 1000
	ask     = 5 * time.Second
)

type refusals struct {
	nets []blocked
	ips  map[netip.Addr]time.Time
}

type blocked struct {
	net   netip.Prefix
	until time.Time
}

// Link is the connection. Everything it does happens in the background; a
// request never waits for the server.
type Link struct {
	conf Config
	http *http.Client
	ch   chan Request
	Lost atomic.Int64
	Sent atomic.Int64

	now  atomic.Pointer[refusals]
	all  map[string]wire.Decision
	seq  int64
	down string
}

// New returns nil when no server is configured.
func New(c Config) *Link {
	if c.URL == "" {
		return nil
	}
	l := &Link{conf: c, ch: make(chan Request, waiting), all: map[string]wire.Decision{}}
	l.http = &http.Client{Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{TLSClientConfig: wire.TLS(c.Fingerprint), DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext, ForceAttemptHTTP2: true, MaxIdleConns: 4, IdleConnTimeout: 90 * time.Second, Proxy: http.ProxyFromEnvironment}}
	l.now.Store(&refusals{})
	return l
}

// Send hands over a request. When too many wait, it is counted as lost.
func (l *Link) Send(r Request) {
	if l == nil || l.conf.Send == "findings" && r.Decision == "allow" {
		return
	}
	select {
	case l.ch <- r:
	default:
		if l.Lost.Add(1)%1000 == 1 {
			slog.Warn("requests are not reported to the server, too many are waiting", "lost", l.Lost.Load())
		}
	}
}

// Blocked says whether the server wants an address to be refused.
func (l *Link) Blocked(ip netip.Addr) (time.Time, bool) {
	r, now := l.now.Load(), time.Now()
	ip = ip.Unmap()
	if t, ok := r.ips[ip]; ok && (t.IsZero() || now.Before(t)) {
		return or(t, now), true
	}
	for _, n := range r.nets {
		if n.net.Contains(ip) && (n.until.IsZero() || now.Before(n.until)) {
			return or(n.until, now), true
		}
	}
	return time.Time{}, false
}

func or(t, now time.Time) time.Time {
	if t.IsZero() {
		return now.Add(24 * time.Hour)
	}
	return t
}

// Run works until the context ends, and then delivers what is left.
func (l *Link) Run(ctx context.Context) {
	if l == nil {
		return
	}
	done := make(chan struct{})
	go func() { defer close(done); l.follow(ctx) }()
	l.deliver(ctx)
	<-done
}

func (l *Link) state(err error) {
	if err == nil {
		if l.down != "" {
			slog.Info("the Tameng server can be reached again")
		}
		l.down = ""
	} else if err.Error() != l.down {
		l.down = err.Error()
		slog.Warn("the Tameng server cannot be reached; the gateway goes on by itself", "error", err)
	}
}

func (l *Link) deliver(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var batch []Request
	id, wait := "", time.Second
	send := func(ctx context.Context) {
		for len(batch) > 0 {
			n := min(len(batch), atOnce)
			if id == "" { // the same for each try, so that nothing is counted twice
				id = "gw-" + strconv.FormatInt(time.Now().UnixNano(), 36)
			}
			err := l.post(ctx, id, batch[:n])
			l.state(err)
			var no *answer
			if errors.As(err, &no) && (no.status == 400 || no.status == 413 || no.status == 422) {
				l.Lost.Add(int64(n)) // it would never be accepted
			} else if err != nil {
				select {
				case <-ctx.Done():
				case <-time.After(wait):
				}
				wait = min(2*wait, time.Minute)
				return
			} else {
				l.Sent.Add(int64(n))
			}
			batch, id, wait = batch[n:], "", time.Second
		}
		batch = nil
	}
	for {
		select {
		case r := <-l.ch:
			if batch = append(batch, r); len(batch) >= atOnce {
				send(ctx)
			}
		case <-t.C:
			send(ctx)
		case <-ctx.Done():
			for len(l.ch) > 0 {
				batch = append(batch, <-l.ch)
			}
			last, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			send(last)
			return
		}
	}
}

type answer struct {
	status int
	text   string
}

func (a *answer) Error() string { return fmt.Sprintf("the server answers %d %s", a.status, a.text) }

func (l *Link) do(r *http.Request, out any) error {
	r.Header.Set("Authorization", "Bearer "+l.conf.Key)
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
		return &answer{res.StatusCode, http.StatusText(res.StatusCode)}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

func (l *Link) post(ctx context.Context, id string, batch []Request) error {
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	e := json.NewEncoder(w)
	for _, r := range batch {
		x := map[string]any{"tameng": "gateway", "time": r.Time.UTC().Format(time.RFC3339Nano), "ip": r.IP, "method": r.Method, "url": (&url.URL{Path: r.Path}).String(), "host": r.Host, "status": r.Status, "agent": r.Agent, "decision": r.Decision, "reference": r.Reference}
		if r.Attack != "" {
			x["attack"], x["rule"], x["confidence"], x["evidence"] = r.Attack, r.Rule, r.Confidence, r.Evidence
		}
		if err := e.Encode(x); err != nil {
			return err
		}
	}
	if err := w.Close(); err != nil {
		return err
	}
	q, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(l.conf.URL, "/")+"/api/v1/ingest?format=tameng-gateway", &z)
	if err != nil {
		return err
	}
	q.Header.Set("Content-Encoding", "gzip")
	q.Header.Set("Content-Type", "application/x-ndjson")
	q.Header.Set("Idempotency-Key", id)
	return l.do(q, nil)
}

// follow fetches the decisions again and again. While the server is away the
// known ones stay until their time is over.
func (l *Link) follow(ctx context.Context) {
	if !l.conf.Block {
		return
	}
	t := time.NewTicker(ask)
	defer t.Stop()
	for {
		if err := l.fetch(ctx); err != nil && ctx.Err() == nil {
			slog.Debug("the decisions could not be fetched", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (l *Link) fetch(ctx context.Context) error {
	r, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%s/api/v1/enforce/decisions?since=%d", strings.TrimRight(l.conf.URL, "/"), l.seq), nil)
	if err != nil {
		return err
	}
	var out wire.Decisions
	if err := l.do(r, &out); err != nil {
		return err
	}
	if out.Full {
		clear(l.all)
	}
	for _, d := range out.Items {
		if delete(l.all, d.Value); d.Active && (d.Kind == "ip" || d.Kind == "network") {
			l.all[d.Value] = d
		}
	}
	l.seq = out.Last
	n := &refusals{ips: map[netip.Addr]time.Time{}}
	for k, d := range l.all {
		if !d.Until.IsZero() && time.Now().After(d.Until) {
			delete(l.all, k)
		} else if ip, err := netip.ParseAddr(d.Value); err == nil {
			n.ips[ip.Unmap()] = d.Until
		} else if p, err := netip.ParsePrefix(d.Value); err == nil {
			n.nets = append(n.nets, blocked{p, d.Until})
		}
	}
	l.now.Store(n)
	return nil
}
