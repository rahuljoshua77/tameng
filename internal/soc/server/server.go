package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/api"
	"github.com/rahuljoshua77/tameng/internal/soc/enrich"
	"github.com/rahuljoshua77/tameng/internal/soc/incident"
	"github.com/rahuljoshua77/tameng/internal/soc/ingest"
	"github.com/rahuljoshua77/tameng/internal/soc/intel"
	"github.com/rahuljoshua77/tameng/internal/soc/parse"
	"github.com/rahuljoshua77/tameng/internal/soc/queue"
	"github.com/rahuljoshua77/tameng/internal/soc/respond"
	"github.com/rahuljoshua77/tameng/internal/soc/rules"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
	"github.com/rahuljoshua77/tameng/internal/soc/tail"
	"github.com/rahuljoshua77/tameng/internal/soc/ui"
	"github.com/rahuljoshua77/tameng/internal/soc/vuln"
	"github.com/rahuljoshua77/tameng/internal/system"
)

// Server is the running platform.
type Server struct {
	conf    Config
	version string
	st      *store.Store
	q       *queue.Queue
	pipe    *ingest.Pipeline
	enrich  *enrich.Enricher
	in      *ingest.Intake
	intel   *intel.Manager
	catalog *rules.Catalog
	respond *respond.Manager
	vulns   *vuln.Manager
	api     *api.API
	cert    *certificate
	files   *tail.Follower
	unlock  func()
	started time.Time

	watch watch
	set   atomic.Pointer[api.Settings]

	// Address is where the interface can be reached, known after Open.
	Address net.Addr
	// FirstPassword is set when the first administrator was just created.
	FirstPassword string

	ln net.Listener
}

const firstUser = "admin"

// Open prepares everything. After it has returned without an error, Run can
// only fail because of the outside world.
func Open(ctx context.Context, conf Config, version string) (s *Server, err error) {
	s = &Server{conf: conf, version: version, started: time.Now()}
	defer func() {
		if err != nil {
			s.close()
		}
	}()
	if err := os.MkdirAll(conf.DataDir, 0o700); err != nil {
		return s, err
	}
	// The default is a relative path, so that the place of the keys and the
	// database depends on where the program was started. Say where it is.
	if abs, err := filepath.Abs(conf.DataDir); err == nil {
		slog.Info("the data of the server is kept in", "dir", abs)
	}
	if s.unlock, err = system.Lock(filepath.Join(conf.DataDir, "lock")); err != nil {
		return s, fmt.Errorf("another server uses %s: %w", conf.DataDir, err)
	}
	key, err := masterKey(conf.DataDir)
	if err != nil {
		return s, err
	}
	if s.st, err = store.Open(filepath.Join(conf.DataDir, "db"), key); err != nil {
		return s, fmt.Errorf("the database: %w", err)
	}
	if err := s.st.Check(ctx); err != nil {
		return s, fmt.Errorf("the database is damaged, restore a backup: %w", err)
	}
	if err := s.loadSettings(ctx); err != nil {
		return s, err
	}
	pos, state, err := ingest.Resume(ctx, s.st)
	if err != nil {
		return s, err
	}
	if s.q, err = queue.Open(filepath.Join(conf.DataDir, "queue"), conf.QueueMB<<20, pos); err != nil {
		return s, fmt.Errorf("the queue: %w", err)
	}
	x := enrich.New()
	s.enrich = x
	if conf.GeoCSV != "" {
		if err := readGeo(x, conf.GeoCSV); err != nil {
			return s, fmt.Errorf("geo_csv: %w", err)
		}
	}
	s.intel = intel.NewManager(s.st, conf.private, conf.provider)
	if err := s.intel.Reload(ctx); err != nil {
		return s, err
	}
	x.Intel = s.intel.Index
	s.catalog = rules.NewCatalog(s.st, x)
	if err := s.catalog.Load(ctx, version); err != nil {
		return s, fmt.Errorf("the rules: %w", err)
	}
	s.pipe = ingest.NewPipeline(s.st, s.q, x, incident.NewManager(s.st, s.catalog.Version), s.catalog.Set(), s.catalog.Decoders(), conf.every())
	if err := s.pipe.Load(pos, state); err != nil {
		// The events are safe. What is lost is what counting rules had in mind.
		slog.Error("the memory of the rules is lost, they start again", "error", err)
	}
	if err := s.catalog.Publish(ctx, s.pipe); err != nil {
		return s, err
	}
	s.in = ingest.NewIntake(s.pipe)
	s.respond = respond.NewManager(s.st, respond.Options{Never: conf.protected, Client: respond.HookClient(conf.private, 15*time.Second), PublicURL: conf.PublicURL, Own: api.Addresses})
	s.respond.Pause(s.set.Load().AutoPaused)
	s.pipe.Changed = func(ctx context.Context, c incident.Change) {
		if c.New || c.Raised || c.Reopened {
			what := "opened"
			if c.Raised {
				what = "raised"
			} else if c.Reopened {
				what = "reopened"
			}
			if err := s.respond.Announce(ctx, what, c.Incident); err != nil {
				slog.Error("a notification could not be stored", "incident", c.Incident.ID, "error", err)
			}
		}
		s.respond.Consider(c.Incident.ID)
	}
	s.vulns = vuln.NewManager(s.st, vuln.Options{Dir: filepath.Join(conf.DataDir, "vuln"), KEV: conf.Vulns.KEVURL, EPSS: conf.Vulns.EPSSURL, Client: intel.Client(conf.private, 2*time.Minute), Tell: s.tellExploited})
	s.api = &api.API{Store: s.st, Catalog: s.catalog, Pipe: s.pipe, Intake: s.in, Queue: s.q, Intel: s.intel, Respond: s.respond, Vulns: s.vulns, Health: s, Version: version, Trusted: conf.proxies, Hosts: conf.hosts(), Plain: conf.TLS.Off, UI: ui.Handler()}
	s.pipe.Seen = s.api.Show
	if len(conf.Files) > 0 {
		if s.files, err = tail.New(conf.Files, filepath.Join(conf.DataDir, "files.json")); err != nil {
			return s, fmt.Errorf("files: %w", err)
		}
		for _, f := range conf.Files {
			if err := s.knows(f.Format); err != nil {
				return s, fmt.Errorf("files: %s: %w", f.Path, err)
			}
		}
	}
	if !conf.TLS.Off {
		if s.cert, err = loadCertificate(&conf); err != nil {
			return s, fmt.Errorf("the certificate: %w", err)
		}
	}
	if err := s.firstAdmin(ctx); err != nil {
		return s, err
	}
	if s.ln, err = net.Listen("tcp", conf.Listen); err != nil {
		return s, err
	}
	s.Address = s.ln.Addr()
	s.watch.init()
	return s, nil
}

func (s *Server) knows(format string) error {
	format = strings.TrimPrefix(format, parse.Own)
	if _, err := s.catalog.Decode("", format, "x"); err != nil && err.Error() == "there is no decoder called "+format {
		return err
	}
	return nil
}

func readGeo(x *enrich.Enricher, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	g, err := enrich.ReadGeo(f)
	if err != nil {
		return err
	}
	x.Geo.Store(g)
	return nil
}

// firstAdmin creates somebody who can log in. The password is shown once and
// has to be changed at the first login.
func (s *Server) firstAdmin(ctx context.Context) error {
	us, err := s.st.Users(ctx)
	if err != nil || len(us) > 0 {
		return err
	}
	p := os.Getenv("TAMENG_SERVER_ADMIN_PASSWORD")
	own := p != ""
	if own {
		if err := api.GoodPassword(firstUser, p); err != nil {
			return fmt.Errorf("TAMENG_SERVER_ADMIN_PASSWORD: %w", err)
		}
	} else {
		p = randomText(20)
	}
	h, err := api.HashPassword(p)
	if err != nil {
		return err
	}
	if _, err := s.st.AddUser(ctx, firstUser, "admin", h, true); err != nil {
		return err
	}
	if !own {
		s.FirstPassword = p
	}
	// Nothing is blocked without a person until somebody decides otherwise.
	if _, err := s.st.SavePolicy(ctx, store.Policy{Name: "Propose to block attackers", Enabled: true, Mode: "propose", UpdatedBy: "tameng",
		Spec: json.RawMessage(`{"rules":[],"min_level":"high","min_confidence":0.6,"action":"block_ip","minutes":60,"max_per_hour":100}`)}); err != nil {
		return err
	}
	return s.st.Audit(ctx, store.Entry{Actor: "tameng", Action: "user.created", Object: firstUser, Detail: "first start"})
}

// Fingerprint identifies the certificate, or is empty without TLS.
func (s *Server) Fingerprint() string {
	if s.cert == nil {
		return ""
	}
	return s.cert.fingerprint()
}

// Run works until the context ends, and then finishes what was begun.
func (s *Server) Run(ctx context.Context) error {
	defer s.close()
	// Parts end in this order: first nothing new comes in, then the queue is
	// emptied as far as possible, and the state is stored last.
	inputs, stopInputs := context.WithCancel(ctx)
	defer stopInputs()
	work, stopWork := context.WithCancel(context.WithoutCancel(ctx))
	defer stopWork()
	fatal := make(chan error, 8)
	var ins, works sync.WaitGroup
	run := func(wg *sync.WaitGroup, f func()) {
		wg.Add(1)
		go func() { defer wg.Done(); f() }()
	}

	srv := &http.Server{Handler: s.api.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10,
		// Broken handshakes and the like, which anybody can cause.
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)}
	run(&ins, func() {
		var err error
		if s.cert != nil {
			srv.TLSConfig = s.cert.config()
			err = srv.ServeTLS(s.ln, "", "")
		} else {
			err = srv.Serve(s.ln)
		}
		if !errors.Is(err, http.ErrServerClosed) {
			fatal <- fmt.Errorf("the interface: %w", err)
		}
	})
	if c := s.conf.Syslog; c.UDP != "" || c.TCP != "" {
		sys := ingest.NewSyslog(s.in, s.conf.syslogFrom)
		if c.UDP != "" {
			a, err := sys.UDP(inputs, c.UDP)
			if err != nil {
				_ = srv.Close()
				return fmt.Errorf("syslog.udp: %w", err)
			}
			slog.Info("receiving syslog", "udp", a.String())
		}
		if c.TCP != "" {
			conf := srv.TLSConfig
			if c.TLS {
				conf = s.cert.config()
			} else {
				conf = nil
			}
			a, err := sys.TCP(inputs, c.TCP, conf)
			if err != nil {
				_ = srv.Close()
				return fmt.Errorf("syslog.tcp: %w", err)
			}
			slog.Info("receiving syslog", "tcp", a.String(), "tls", c.TLS)
		}
		run(&ins, func() { <-inputs.Done(); sys.Wait() })
	}
	if s.files != nil {
		run(&ins, func() {
			if err := s.files.Run(inputs, s.lines); err != nil {
				fatal <- fmt.Errorf("files: %w", err)
			}
		})
	}
	piped := make(chan error, 1)
	pipeCtx, stopPipe := context.WithCancel(context.WithoutCancel(ctx))
	defer stopPipe()
	go func() { piped <- s.pipe.Run(pipeCtx) }()
	run(&works, func() { s.respond.Run(work) })
	run(&works, func() { s.respond.Deliver(work) })
	run(&works, func() { s.intel.Run(work) })
	run(&works, func() { s.vulns.Run(work) })
	run(&works, func() { s.guard(work) })
	run(&works, func() { s.housekeeping(work) })

	var failed error
	select {
	case <-ctx.Done():
	case failed = <-fatal:
	case failed = <-piped:
		failed = errors.Join(errors.New("the processing of events has ended"), failed)
		piped <- nil
	}
	slog.Info("stopping")
	s.api.Close()
	stopInputs()
	end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(end); err != nil {
		_ = srv.Close()
	}
	ins.Wait()
	for (s.q.State().Waiting > 0 || s.pipe.Busy()) && end.Err() == nil && failed == nil { // what stays is processed after the next start
		time.Sleep(20 * time.Millisecond)
	}
	stopPipe()
	err := <-piped
	stopWork()
	works.Wait()
	return errors.Join(failed, err)
}

// lines takes over what the server reads itself from files on its machine.
func (s *Server) lines(ctx context.Context, l []tail.Line) error {
	host, err := os.Hostname()
	if err != nil {
		host = "server"
	}
	recs := make([]ingest.Record, 0, len(l))
	now := time.Now().UTC()
	for _, x := range l {
		recs = append(recs, ingest.Record{Source: "file:" + x.Path, Host: host, Format: x.Format, File: x.Path, Key: x.Key, Received: now, Zone: now.Local().Format("-07:00"), Data: x.Data})
	}
	return s.in.Add(recs...)
}

func (s *Server) close() {
	if s.ln != nil {
		_ = s.ln.Close() // it was closed already after a normal end
	}
	if s.q != nil {
		if err := s.q.Close(); err != nil {
			slog.Error("the queue could not be closed", "error", err)
		}
	}
	if s.st != nil {
		if err := s.st.Close(); err != nil {
			slog.Error("the database could not be closed", "error", err)
		}
	}
	if s.unlock != nil {
		s.unlock()
	}
}

// --- settings

var defaultSettings = api.Settings{EventDays: 30, IncidentDays: 365, AuditDays: 365, SilenceMinutes: 0, Lookups: true}

func (s *Server) loadSettings(ctx context.Context) error {
	v, err := s.st.Setting(ctx, "settings")
	if err != nil {
		return err
	}
	x := defaultSettings
	if v != "" {
		if err := json.Unmarshal([]byte(v), &x); err != nil {
			return fmt.Errorf("the settings in the database: %w", err)
		}
	}
	s.set.Store(&x)
	return nil
}

// Settings returns the settings in force.
func (s *Server) Settings(context.Context) (api.Settings, error) { return *s.set.Load(), nil }

// Change stores and applies settings.
func (s *Server) Change(ctx context.Context, x api.Settings) error {
	b, err := json.Marshal(x)
	if err != nil {
		return err
	}
	if err := s.st.SetSetting(ctx, "settings", string(b)); err != nil {
		return err
	}
	s.set.Store(&x)
	s.respond.Pause(x.AutoPaused)
	return nil
}

// Config returns the configuration for the dashboard. It contains no secrets,
// because those come from the environment or are sealed in the database.
func (s *Server) Config() any {
	keys := map[string]bool{}
	for id, name := range providerKeys {
		keys[id] = os.Getenv(name) != ""
	}
	conf := s.conf
	for _, l := range []*[]string{&conf.TrustedProxies, &conf.Syslog.From, &conf.Protected, &conf.Intel.PrivateNetworks} {
		if *l == nil {
			*l = []string{} // a list that is not set is shown as an empty one, not as null
		}
	}
	if conf.Files == nil {
		conf.Files = []tail.Watch{}
	}
	return map[string]any{"file": conf, "reputation_keys": keys, "fingerprint": s.Fingerprint(), "master_key_from_environment": os.Getenv("TAMENG_SERVER_KEY") != ""}
}

// Healthy asks the server on this machine whether it is ready.
func Healthy(c Config) error {
	host, port, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return err
	}
	if ip, _ := netip.ParseAddr(host); host == "" || ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	scheme := "https"
	if c.TLS.Off {
		scheme = "http"
	}
	// The certificate is for the name that others use, and nothing secret is sent.
	t := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}} //nolint:gosec
	res, err := (&http.Client{Timeout: 3 * time.Second, Transport: t}).Get(scheme + "://" + net.JoinHostPort(host, port) + "/readyz")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if b, _ := io.ReadAll(io.LimitReader(res.Body, 1000)); res.StatusCode != http.StatusOK {
		return fmt.Errorf("not ready: %s", bytes.TrimSpace(b))
	}
	return nil
}
