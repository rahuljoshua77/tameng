// Package embed runs the gateway of Tameng inside another Go program, in front of
// its http.Handler. There is no second connection and no other port: requests and
// answers, with their bodies, pass through the same inspection as in the gateway.
//
//	t, err := embed.New("tameng.json")
//	if err != nil { ... }
//	defer t.Close()
//	http.ListenAndServe(":8080", t.Protect(mux))
package embed

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/admin"
	"github.com/rahuljoshua77/tameng/internal/ai"
	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/guard"
	"github.com/rahuljoshua77/tameng/internal/heal"
	"github.com/rahuljoshua77/tameng/internal/journal"
	"github.com/rahuljoshua77/tameng/internal/notify"
	"github.com/rahuljoshua77/tameng/internal/system"
)

// Tameng protects handlers of this program.
type Tameng struct {
	guard     *guard.Guard
	dashboard http.Handler
	learned   string
	close     func()
	once      sync.Once
}

// New starts Tameng with a configuration file, or with the defaults when path is
// "". The settings listen, upstream and tls_cert have no meaning here. The
// directory data_dir belongs to this program alone.
func New(path string) (*Tameng, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	cfg.Upstream = "http://inside.invalid" // never contacted
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	unlock, err := system.Lock(filepath.Join(cfg.DataDir, "lock"))
	if err != nil {
		return nil, errors.Join(errors.New("another Tameng uses "+cfg.DataDir), err)
	}
	ok := false
	defer func() {
		if !ok {
			unlock()
		}
	}()
	secret, err := config.Secret("TAMENG_SECRET", cfg.DataDir, "secret.key", 32)
	if err != nil {
		return nil, err
	}
	priv, err := core.NewPrivacy(secret)
	if err != nil {
		return nil, err
	}
	token, err := config.Secret("TAMENG_ADMIN_TOKEN", cfg.DataDir, "admin.token", 24)
	if err != nil {
		return nil, err
	}
	log, err := journal.Open(filepath.Join(cfg.DataDir, "journal"), cfg.RetentionDays, time.Now)
	if err != nil {
		return nil, err
	}
	defer func() { // Caddy may try again and again; the writer of a failed try ends
		if !ok {
			log.Close()
		}
	}()
	track, err := behaviour.New(cfg.Behaviour, time.Now)
	if err != nil {
		return nil, err
	}
	b := brain.New(cfg.Brain, time.Now, track, ai.NewClient(cfg.AI, time.Now), log, heal.Benign())
	b.Notify = notify.New(cfg.Notify)
	if err := b.Load(); err != nil {
		slog.Warn(err.Error())
	}
	g, err := guard.New(cfg, priv, b, log, time.Now)
	if err != nil {
		return nil, err
	}
	t := &Tameng{guard: g, learned: filepath.Join(cfg.DataDir, "learned.bin")}
	if err := g.Recall(t.learned); err != nil {
		slog.Warn(err.Error())
	}
	g.UseTransport(inside{})
	t.dashboard = (&admin.Server{Guard: g, Brain: b, Log: log, Token: token, Config: func() config.Config { return cfg }, Ready: func() bool { return true }, Version: "embedded",
		Update: func([]byte) error { return config.ErrReadOnly }}).Handler()

	ctx, cancel := context.WithCancel(context.Background())
	var work sync.WaitGroup
	for _, f := range []func(){
		func() { b.Run(ctx, time.Duration(cfg.AI.AuditMinutes)*time.Minute) },
		func() { b.Notify.Run(ctx) },
		func() { g.Watch(ctx, 5*time.Second) },
		func() { g.Fetch(ctx) },
		func() {
			for tick := time.NewTicker(5 * time.Minute); ; {
				select {
				case <-ctx.Done():
					tick.Stop()
					return
				case <-tick.C:
					t.save()
				}
			}
		},
	} {
		work.Add(1)
		go func() { defer work.Done(); f() }()
	}
	t.close = func() { cancel(); work.Wait(); t.save(); log.Close(); unlock() }
	ok = true
	return t, nil
}

func (t *Tameng) save() {
	if err := t.guard.Remember(t.learned); err != nil {
		slog.Error("what was learned could not be saved", "file", t.learned, "error", err)
	}
}

// Close saves what was learned. No request may be running any more.
func (t *Tameng) Close() { t.once.Do(t.close) }

// Dashboard is the page for the operator. Serve it on a port that only operators
// can reach. The token is in data_dir/admin.token.
func (t *Tameng) Dashboard() http.Handler { return t.dashboard }

// Protect puts Tameng in front of a handler.
func (t *Tameng) Protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.ServeHTTP(w, r, next) })
}

// ServeHTTP inspects a request, passes it to next if nothing speaks against it, and
// inspects the answer.
func (t *Tameng) ServeHTTP(w http.ResponseWriter, r *http.Request, next http.Handler) {
	t.guard.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), outer{}, &call{next, r.RemoteAddr, r.TLS})))
}

type outer struct{}

type call struct {
	next   http.Handler
	remote string
	tls    *tls.ConnectionState
}

// inside carries a request to the handler as if it were another machine.
type inside struct{}

func (inside) RoundTrip(out *http.Request) (*http.Response, error) {
	c, ok := out.Context().Value(outer{}).(*call)
	if !ok {
		return nil, errors.New("this request did not come through Protect")
	}
	in := out.Clone(out.Context())
	in.URL.Scheme, in.URL.Host = "", ""
	in.RequestURI, in.RemoteAddr, in.TLS = in.URL.RequestURI(), c.remote, c.tls
	if in.Body == nil {
		in.Body = http.NoBody
	}
	if strings.EqualFold(out.Header.Get("Upgrade"), "websocket") {
		return upgrade(c, in)
	}
	body, pipe := io.Pipe()
	w := &answer{head: http.Header{}, pipe: pipe, ready: make(chan struct{})}
	go func() {
		defer func() {
			err := error(nil)
			if e := recover(); e != nil {
				err = errors.New("the handler broke off")
				if e != http.ErrAbortHandler {
					slog.Error("a handler behind Tameng failed", "error", e)
				}
			}
			w.WriteHeader(http.StatusOK)
			_ = pipe.CloseWithError(err)
		}()
		c.next.ServeHTTP(w, in)
	}()
	select {
	case <-w.ready:
	case <-out.Context().Done():
		_ = body.CloseWithError(out.Context().Err())
		return nil, out.Context().Err()
	}
	res := &http.Response{Status: http.StatusText(w.code), StatusCode: w.code, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: w.sent, Body: body, ContentLength: -1, Request: out}
	return res, nil
}

// answer turns what a handler writes into a response that is read elsewhere.
type answer struct {
	head, sent http.Header
	pipe       *io.PipeWriter
	once       sync.Once
	code       int
	ready      chan struct{}
}

func (a *answer) Header() http.Header { return a.head }

func (a *answer) WriteHeader(code int) {
	if code >= 100 && code < 200 {
		return // early hints are not passed on
	}
	a.once.Do(func() {
		a.code, a.sent = code, a.head.Clone()
		close(a.ready)
	})
}

func (a *answer) Write(b []byte) (int, error) {
	a.once.Do(func() {
		if a.head.Get("Content-Type") == "" && len(b) > 0 {
			a.head.Set("Content-Type", http.DetectContentType(b))
		}
		a.code, a.sent = http.StatusOK, a.head.Clone()
		close(a.ready)
	})
	return a.pipe.Write(b)
}

// Flush has nothing to do: what is written is on its way.
func (a *answer) Flush() { a.WriteHeader(http.StatusOK) }

// upgrade gives a WebSocket handler one end of a connection.
func upgrade(c *call, in *http.Request) (*http.Response, error) {
	near, far := net.Pipe()
	h := &hijack{answer: answer{head: http.Header{}, ready: make(chan struct{})}, conn: far}
	_, h.pipe = io.Pipe()
	go func() {
		defer func() {
			if e := recover(); e != nil && e != http.ErrAbortHandler {
				slog.Error("a handler behind Tameng failed", "error", e)
			}
			if !h.taken {
				h.WriteHeader(http.StatusOK)
				_ = (&http.Response{StatusCode: h.code, ProtoMajor: 1, ProtoMinor: 1, Header: h.sent, Close: true}).Write(far)
				far.Close()
			}
		}()
		c.next.ServeHTTP(h, in)
	}()
	buf := bufio.NewReader(near)
	res, err := http.ReadResponse(buf, in)
	if err != nil {
		near.Close()
		return nil, err
	}
	if res.StatusCode == http.StatusSwitchingProtocols {
		res.Body = &both{buf, near}
	}
	return res, nil
}

type both struct {
	*bufio.Reader
	net.Conn
}

func (b *both) Read(p []byte) (int, error) { return b.Reader.Read(p) }

type hijack struct {
	answer
	conn  net.Conn
	taken bool
}

func (h *hijack) Write(b []byte) (int, error) { h.WriteHeader(http.StatusOK); return len(b), nil }

func (h *hijack) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h.taken = true
	return h.conn, bufio.NewReadWriter(bufio.NewReader(h.conn), bufio.NewWriter(h.conn)), nil
}
