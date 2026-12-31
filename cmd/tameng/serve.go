package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rahuljoshua77/tameng/internal/admin"
	"github.com/rahuljoshua77/tameng/internal/ai"
	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/firewall"
	"github.com/rahuljoshua77/tameng/internal/guard"
	"github.com/rahuljoshua77/tameng/internal/heal"
	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/journal"
	"github.com/rahuljoshua77/tameng/internal/logs"
	"github.com/rahuljoshua77/tameng/internal/notify"
	"github.com/rahuljoshua77/tameng/internal/peers"
	"github.com/rahuljoshua77/tameng/internal/platform"
	"github.com/rahuljoshua77/tameng/internal/system"
)

// finishTime is how long running requests get after a stop signal. Kubernetes
// kills a pod after 30 seconds unless told otherwise.
const finishTime = 20 * time.Second

// serve runs until a stop signal. path is the configuration file, or "" when
// there is none to watch or to write.
func serve(cfg config.Config, path string) error {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	unlock, err := system.Lock(filepath.Join(cfg.DataDir, "lock"))
	if err != nil {
		return fmt.Errorf("another Tameng already uses %s; give each one its own data_dir (%w)", cfg.DataDir, err)
	}
	defer unlock()
	priv, err := privacy(cfg)
	if err != nil {
		return err
	}
	token, err := config.Secret("TAMENG_ADMIN_TOKEN", cfg.DataDir, "admin.token", 24)
	if err != nil {
		return err
	}
	log, err := journal.Open(filepath.Join(cfg.DataDir, "journal"), cfg.RetentionDays, time.Now)
	if err != nil {
		return err
	}
	track, err := behaviour.New(cfg.Behaviour, time.Now)
	if err != nil {
		return err
	}
	client := ai.NewClient(cfg.AI, time.Now)
	b := brain.New(cfg.Brain, time.Now, track, client, log, heal.Benign())
	b.Notify = notify.New(cfg.Notify)
	if err := b.Load(); err != nil {
		slog.Warn(err.Error())
	}
	g, err := guard.New(cfg, priv, b, log, time.Now)
	if err != nil {
		return err
	}
	learned := filepath.Join(cfg.DataDir, "learned.bin")
	if err := g.Recall(learned); err != nil {
		slog.Warn(err.Error())
	}
	if cfg.VerifyCrawlers {
		g.UseResolver(net.DefaultResolver)
	}
	if len(cfg.Logs.Files) > 0 || cfg.Logs.Syslog != "" {
		g.Logs = logs.NewReader(g.Witness)
	}
	if cfg.Firewall {
		g.UseFirewall(firewall.New(firewall.Operator()))
	}
	if terminal(os.Stdout) { // elsewhere it would put addresses into a log
		g.OnBlock = announce(cfg)
	}
	others := peers.New(cfg.Peers, priv, b.Enforce, time.Now)
	server := platform.New(cfg.Platform)
	if server != nil {
		g.OnSeen = func(s guard.Seen) { server.Send(platform.Request(s)) }
		if cfg.Platform.Block {
			g.Elsewhere = server.Blocked
		}
	}
	var current atomic.Pointer[config.Config]
	current.Store(&cfg)
	apply := func(c config.Config) error {
		live := c
		// A mode that was set on the dashboard and could not be saved stays until
		// the configured one changes. Otherwise any other setting would end it.
		if c.Mode == current.Load().Mode {
			live.Mode = map[bool]string{true: "enforce", false: "observe"}[g.Enforcing()]
		}
		if err := g.Apply(live); err != nil {
			return err
		}
		current.Store(&c)
		return nil
	}
	var stopping atomic.Bool
	a := &admin.Server{Guard: g, Brain: b, Log: log, Peers: others, Token: token, Expose: os.Getenv("TAMENG_ADMIN_EXPOSE") == "yes",
		Config: func() config.Config { return *current.Load() },
		Ready:  func() bool { return !stopping.Load() }, Version: versionString(),
		Update: func(patch []byte) error {
			c, err := config.Update(path, patch)
			if err != nil {
				return err
			}
			return apply(c)
		}}

	front := &http.Server{Handler: g, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 32 << 10,
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)}
	back := &http.Server{Handler: a.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second}
	scheme := "http"
	if cfg.TLSCert != "" {
		c := &certificate{cert: cfg.TLSCert, key: cfg.TLSKey}
		if _, err := c.get(nil); err != nil {
			return fmt.Errorf("tls_cert and tls_key: %w", err)
		}
		front.TLSConfig, scheme = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: c.get}, "https"
	}

	doors := []*door{{setting: "admin", addr: cfg.Admin, server: back}}
	if cfg.Listen != config.Off {
		doors = append(doors, &door{setting: "listen", addr: cfg.Listen, server: front})
	}
	if cfg.AuthListen != "" {
		doors = append(doors, &door{setting: "auth_listen", addr: cfg.AuthListen, server: inner(g.Ask())})
	}
	if others != nil {
		doors = append(doors, &door{setting: "peers.listen", addr: cfg.Peers.Listen, server: inner(others.Handler())})
	}
	inspect.Warm()
	// Bind every port before serving, so a half-started gateway is impossible.
	for i, d := range doors {
		if err := d.open(); err != nil {
			for _, d := range doors[:i] {
				d.l.Close()
			}
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fail := make(chan error, len(doors))
	for _, d := range doors {
		go func() { fail <- d.serve() }()
	}

	// Background work outlives the last request, so nothing it learned is lost.
	bg, endBackground := context.WithCancel(context.Background())
	var work sync.WaitGroup
	for _, f := range []func(){
		func() { b.Run(bg, time.Duration(cfg.AI.AuditMinutes)*time.Minute) },
		func() { b.Notify.Run(bg) },
		func() { g.Watch(bg, 5*time.Second) },
		func() { g.Fetch(bg) },
		func() { g.Drop(bg) },
		func() { others.Run(bg) },
		func() { server.Run(bg) },
		func() { g.Logs.Run(bg, cfg.Logs) },
		func() { keep(bg, g, learned) },
	} {
		work.Add(1)
		go func() { defer work.Done(); f() }()
	}
	if path != "" {
		go watch(bg, path, apply)
	}
	// Commands such as "tameng unblock" find a running Tameng with this.
	where := filepath.Join(cfg.DataDir, addressFile)
	if err := core.WriteFile(where, []byte(cfg.Admin+"\n")); err != nil {
		slog.Warn("commands on this machine will not find this Tameng", "error", err)
	}
	defer os.Remove(where)

	if cfg.Listen != config.Off {
		fmt.Printf("Gateway    %s://%s  to  %s\n", scheme, cfg.Listen, cfg.Upstream)
	}
	if cfg.AuthListen != "" {
		fmt.Printf("Answers    http://%s for nginx, Traefik or Caddy\n", cfg.AuthListen)
	}
	for _, f := range cfg.Logs.Files {
		fmt.Printf("Reads      %s\n", f)
	}
	if cfg.Logs.Syslog != "" {
		fmt.Printf("Reads      system log messages sent to %s\n", cfg.Logs.Syslog)
	}
	for _, e := range cfg.Blocklists {
		fmt.Printf("Writes     %s\n", e.File)
	}
	if cfg.Firewall {
		fmt.Printf("Firewall   on: this machine drops what blocked addresses send\n")
	} else if cfg.Listen == config.Off && len(cfg.Blocklists) == 0 && len(cfg.Connectors) == 0 {
		fmt.Printf("Firewall   off: attackers are shown, and nobody is kept out. Add -firewall to block them\n")
	}
	if server != nil {
		fmt.Printf("Reports to %s\n", cfg.Platform.URL)
	}
	fmt.Printf("Dashboard  http://%s\nToken      %s\n", cfg.Admin, tokenHint(cfg))
	if cfg.Mode == "observe" {
		fmt.Println("Mode       observe: everything is forwarded, nothing is refused")
	} else {
		fmt.Println("Mode       enforce: dangerous requests are refused")
	}
	if client.Ready() {
		fmt.Printf("AI         %s, skeptic %s\n", cfg.AI.Triage[0], cfg.AI.Skeptic[0])
	} else {
		fmt.Println("AI         off (OPENROUTER_API_KEY is not set). The rules still work.")
	}

	select {
	case <-ctx.Done():
		stop() // a second signal ends the process at once
		stopping.Store(true)
		slog.Info("stopping", "delay_seconds", cfg.ShutdownDelay)
		// A load balancer needs a moment to notice; until then requests still come.
		time.Sleep(time.Duration(cfg.ShutdownDelay) * time.Second)
	case err = <-fail:
	}
	limit, cancel := context.WithTimeout(context.Background(), finishTime)
	defer cancel()
	if front.Shutdown(limit) != nil {
		slog.Warn("some requests were still running and were cut off")
		_ = front.Close()
	}
	for _, d := range doors {
		_ = d.server.Shutdown(limit)
	}
	endBackground()
	work.Wait()
	log.Close()
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// keep saves what was learned every few minutes and at the end.
func keep(ctx context.Context, g *guard.Guard, path string) {
	tick := time.NewTicker(5 * time.Minute)
	defer tick.Stop()
	for more := true; more; {
		select {
		case <-ctx.Done():
			more = false
		case <-tick.C:
		}
		if err := g.Remember(path); err != nil {
			slog.Error("what was learned could not be saved", "file", path, "error", err)
		}
	}
}

// A door is a port that Tameng listens on.
type door struct {
	setting, addr string
	server        *http.Server
	l             net.Listener
}

func (d *door) open() (err error) {
	if d.l, err = net.Listen("tcp", d.addr); err != nil {
		return fmt.Errorf("cannot listen on %s, change %q in the configuration: %w", d.addr, d.setting, err)
	}
	return nil
}

func (d *door) serve() error {
	if d.server.TLSConfig != nil {
		return d.server.ServeTLS(d.l, "", "")
	}
	return d.server.Serve(d.l)
}

// inner is a server for our own machines.
func inner(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 90 * time.Second,
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)}
}

func tokenHint(cfg config.Config) string {
	if os.Getenv("TAMENG_ADMIN_TOKEN") != "" {
		return "from TAMENG_ADMIN_TOKEN"
	}
	return "in " + filepath.Join(cfg.DataDir, "admin.token")
}

// watch applies a changed file. A broken file is reported and the last good
// settings stay in force.
func watch(ctx context.Context, path string, apply func(config.Config) error) {
	last := modified(path)
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			now := modified(path)
			if now.IsZero() || now.Equal(last) {
				continue
			}
			last = now
			cfg, err := config.Load(path)
			if err == nil {
				err = apply(cfg)
			}
			if err != nil {
				slog.Error("new configuration refused, still using the old one", "error", err)
			} else {
				slog.Info("configuration reloaded", "mode", cfg.Mode)
			}
		}
	}
}

func modified(path string) time.Time {
	if st, err := os.Stat(path); err == nil {
		return st.ModTime()
	}
	return time.Time{}
}

// certificate reads the files again after they change, so that a renewal needs
// no restart. When the new files are unusable the old certificate stays.
type certificate struct {
	cert, key string
	mu        sync.Mutex
	checked   time.Time
	stamp     time.Time
	loaded    *tls.Certificate
}

func (c *certificate) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loaded != nil && time.Since(c.checked) < 10*time.Second {
		return c.loaded, nil
	}
	c.checked = time.Now()
	if stamp := modified(c.cert); c.loaded == nil || !stamp.Equal(c.stamp) {
		pair, err := tls.LoadX509KeyPair(c.cert, c.key)
		if err != nil && c.loaded == nil {
			return nil, err
		}
		if err != nil {
			slog.Error("the new certificate cannot be used, keeping the old one", "error", err)
			return c.loaded, nil
		}
		c.loaded, c.stamp = &pair, stamp
	}
	return c.loaded, nil
}
