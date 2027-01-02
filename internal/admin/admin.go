// Package admin serves the operator dashboard and its API. Everything shown
// here was written by attackers, so the page builds text nodes only and the
// policy forbids inline script.
package admin

import (
	"cmp"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
	"github.com/rahuljoshua77/tameng/internal/guard"
	"github.com/rahuljoshua77/tameng/internal/heal"
	"github.com/rahuljoshua77/tameng/internal/journal"
	"github.com/rahuljoshua77/tameng/internal/peers"
)

//go:embed ui
var files embed.FS

// Server is the admin interface.
type Server struct {
	Guard  *guard.Guard
	Brain  *brain.Brain
	Log    *journal.Journal
	Peers  *peers.Peers // nil when this is the only instance
	Token  []byte
	Expose bool // inside a container the Host check cannot require loopback
	// Config returns the settings in force; Update stores changed live settings
	// in the configuration file and applies them.
	Config func() config.Config
	Update func(patch []byte) error
	Ready  func() bool // false while shutting down
	// Version is shown on the dashboard.
	Version string

	mu       sync.Mutex
	sessions map[string]time.Time
	fails    []time.Time

	switching sync.Mutex // orders the changes of the protection switches
}

const cookie = "tameng_admin"

// Handler returns the routes.
func (s *Server) Handler() http.Handler {
	s.sessions = map[string]time.Time{}
	ui, _ := fs.Sub(files, "ui")
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(ui))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if s.Ready != nil && !s.Ready() {
			http.Error(w, "stopping", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ready\n")
	})
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(cookie); err == nil && r.Header.Get("X-Tameng") == "1" {
			s.mu.Lock()
			delete(s.sessions, c.Value)
			s.mu.Unlock()
		}
		reply(w, http.StatusOK, map[string]bool{"ok": true})
	})
	api := func(pattern string, f func(*http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if !s.authed(r) {
				reply(w, http.StatusUnauthorized, map[string]string{"error": "Not signed in."})
				return
			}
			// A custom header cannot be sent cross-site without CORS approval.
			if r.Method != http.MethodGet && r.Header.Get("X-Tameng") != "1" {
				reply(w, http.StatusForbidden, map[string]string{"error": "The X-Tameng header is missing."})
				return
			}
			v, err := f(r)
			if err != nil {
				reply(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			reply(w, http.StatusOK, v)
		})
	}
	api("GET /api/overview", s.overview)
	api("GET /api/series", s.series)
	api("GET /api/events", func(*http.Request) (any, error) { return s.Guard.Series.Events(100), nil })
	api("GET /api/setup", s.setup)
	api("GET /api/incidents", func(r *http.Request) (any, error) {
		return s.Brain.List(r.URL.Query().Get("status"), 300), nil
	})
	api("GET /api/campaigns", func(*http.Request) (any, error) { return s.Brain.Campaigns(100), nil })
	api("GET /api/exposures", func(*http.Request) (any, error) { return s.Brain.Exposures(), nil })
	api("POST /api/decoys", func(r *http.Request) (any, error) {
		var in struct {
			Place string `json:"place"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&in); err != nil {
			return nil, errors.New("set place, for example android-app")
		}
		key, err := guard.Planted(s.Guard.Keys(), in.Place)
		return map[string]string{"credential": key}, err
	})
	api("POST /api/incidents/{id}/resolve", func(r *http.Request) (any, error) {
		var in struct {
			Attack *bool `json:"attack"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&in); err != nil || in.Attack == nil {
			return nil, errors.New("set attack to true or false")
		}
		return map[string]bool{"ok": true}, s.Brain.Resolve(r.PathValue("id"), *in.Attack)
	})
	api("GET /api/incidents/{id}/capture", s.capture)
	api("GET /api/blocks", func(*http.Request) (any, error) { return s.Brain.Enforce.List(), nil })
	api("POST /api/blocks", s.block)
	api("DELETE /api/blocks/{key}", func(r *http.Request) (any, error) {
		key := r.PathValue("key")
		n := len(s.Brain.Enforce.Release(func(b decide.BlockEntry) bool { return b.Key == key }))
		if n == 0 {
			return nil, errors.New("that block no longer exists")
		}
		s.Guard.Changed()
		s.Log.Add(journal.Entry{Event: "operator", Client: key, Note: "block lifted"})
		return map[string]int{"released": n}, nil
	})
	api("GET /api/staff", func(*http.Request) (any, error) { return s.Brain.Track.Staff(), nil })
	api("POST /api/staff", s.permit)
	api("DELETE /api/staff/{key}", func(r *http.Request) (any, error) {
		key := r.PathValue("key")
		if !s.Brain.Track.Revoke(key) {
			return nil, errors.New("that permission no longer exists")
		}
		s.Log.Add(journal.Entry{Event: "operator", Session: key, Note: "permission to open other accounts' records withdrawn"})
		return map[string]bool{"ok": true}, nil
	})
	api("GET /api/patches", func(*http.Request) (any, error) {
		l := s.Brain.Patches.List()
		sort.Slice(l, func(i, j int) bool { return l[i].ID > l[j].ID })
		return l, nil
	})
	api("POST /api/patches/{id}/reject", func(r *http.Request) (any, error) {
		id := r.PathValue("id")
		if s.Brain.Patches.Reject(func(p heal.Patch) bool { return p.ID == id }, "cancelled by the operator") == 0 {
			return nil, errors.New("patch not found or no longer active")
		}
		s.Log.Add(journal.Entry{Event: "operator", Note: id + " cancelled"})
		return map[string]bool{"ok": true}, nil
	})
	api("GET /api/rules", func(*http.Request) (any, error) {
		type row struct {
			decide.RuleTrust
			Rule      string  `json:"rule"`
			Precision float64 `json:"precision"`
		}
		out := []row{}
		for k, v := range s.Brain.Trust.Snapshot() {
			out = append(out, row{v, k, v.Precision()})
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Limited != out[j].Limited {
				return out[i].Limited
			}
			return out[i].Precision < out[j].Precision
		})
		return out, nil
	})
	api("GET /api/known", func(*http.Request) (any, error) {
		type row struct {
			ID         string  `json:"id"`
			Title      string  `json:"title"`
			Method     string  `json:"method"`
			Confidence float64 `json:"confidence"`
			On         bool    `json:"on"`
		}
		out := []row{}
		off, _ := s.Guard.Protection()
		on := off.Compile()
		for _, k := range s.Guard.Rules() {
			out = append(out, row{k.ID, k.Title, k.Method, k.Confidence, on.On("known."+k.ID, k.Method)})
		}
		n, files := s.Guard.Feeds()
		return map[string]any{"rules": out, "built_in": n, "files": files, "peers": s.Peers.Status()}, nil
	})
	api("POST /api/rules/{id}/restore", func(r *http.Request) (any, error) {
		if !s.Brain.Trust.Restore(r.PathValue("id")) {
			return nil, errors.New("that rule is not limited")
		}
		s.Log.Add(journal.Entry{Event: "operator", Rules: []string{r.PathValue("id")}, Note: "rule restored"})
		return map[string]bool{"ok": true}, nil
	})
	api("GET /api/catalog", func(*http.Request) (any, error) {
		_, _, seen, _ := s.Brain.Counts()
		return map[string]any{"methods": core.Catalog(), "seen": seen}, nil
	})
	api("GET /api/config", func(*http.Request) (any, error) { return s.Config().LiveSettings(), nil })
	api("PATCH /api/config", func(r *http.Request) (any, error) {
		patch, err := io.ReadAll(io.LimitReader(r.Body, 256<<10))
		if err != nil {
			return nil, err
		}
		if err := s.Update(patch); err != nil {
			return nil, err
		}
		var keys map[string]json.RawMessage
		if _ = json.Unmarshal(patch, &keys); keys["maze"] != nil {
			s.Guard.ForgetMaze() // what the Maze page had saved beside the configuration no longer counts
		}
		if keys["protection"] != nil {
			s.Guard.ForgetProtection()
		}
		s.Log.Add(journal.Entry{Event: "operator", Note: "settings changed: " + keysOf(patch)})
		return s.Config().LiveSettings(), nil
	})
	api("POST /api/mode", func(r *http.Request) (any, error) {
		var in struct {
			Enforce *bool `json:"enforce"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&in); err != nil || in.Enforce == nil {
			return nil, errors.New("set enforce to true or false")
		}
		// Without this the protection would silently end at the next restart.
		mode, saved := map[bool]string{true: "enforce", false: "observe"}[*in.Enforce], true
		if s.Update == nil || s.Update([]byte(`{"mode":"`+mode+`"}`)) != nil {
			saved = false
			s.Guard.SetMode(*in.Enforce)
		}
		s.Log.Add(journal.Entry{Event: "operator", Note: "mode " + mode})
		return map[string]bool{"enforce": *in.Enforce, "saved": saved}, nil
	})
	s.mazeRoutes(api)
	s.protectionRoutes(api)
	mux.HandleFunc("GET /metrics", s.metrics)
	return s.outer(mux)
}

func keysOf(patch []byte) string {
	var m map[string]json.RawMessage
	_ = json.Unmarshal(patch, &m)
	return strings.Join(slices.Sorted(maps.Keys(m)), ", ")
}

// target reads which address or account a request names. Only the pseudonym is
// kept.
func (s *Server) target(address, account string) (key, scope string, err error) {
	if (address == "") == (account == "") {
		return "", "", errors.New("name either an address or an account")
	}
	if account != "" {
		return guard.AccountKey(s.Guard.Keys(), account), "account", nil
	}
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return "", "", errors.New("address must be a single IP address")
	}
	return guard.AddressKey(s.Guard.Keys(), ip), "address", nil
}

// block lets another system, such as a fraud check, stop somebody.
func (s *Server) block(r *http.Request) (any, error) {
	var in struct {
		Address string `json:"address"`
		Account string `json:"account"`
		Minutes int    `json:"minutes"`
		Reason  string `json:"reason"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		return nil, errors.New("send a JSON object")
	}
	key, scope, err := s.target(in.Address, in.Account)
	if err != nil {
		return nil, err
	}
	d := time.Duration(in.Minutes) * time.Minute
	if in.Minutes < 1 || in.Minutes > int(decide.MaxManual/time.Minute) {
		return nil, fmt.Errorf("minutes must be between 1 and %d", int(decide.MaxManual/time.Minute))
	}
	reason := core.Evidence(in.Reason)
	if reason == "" {
		return nil, errors.New("give a reason")
	}
	sealed := ""
	if ip, err := netip.ParseAddr(in.Address); err == nil {
		sealed = s.Guard.Sealed(ip)
	}
	b := s.Brain.Enforce.Set(key, scope, reason, sealed, d)
	s.Guard.Changed()
	s.Log.Add(journal.Entry{Event: "operator", Client: key, Note: "blocked by hand: " + reason})
	return b, nil
}

// permit registers an account whose job is to open records of others.
func (s *Server) permit(r *http.Request) (any, error) {
	var in struct {
		Account string `json:"account"`
		Days    int    `json:"days"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil || in.Account == "" {
		return nil, errors.New("name an account")
	}
	if in.Days < 1 || in.Days > 365 {
		return nil, errors.New("days must be between 1 and 365")
	}
	key := guard.AccountKey(s.Guard.Keys(), in.Account)
	until := time.Now().AddDate(0, 0, in.Days)
	s.Brain.Track.Permit(key, until)
	s.Log.Add(journal.Entry{Event: "operator", Session: key, Note: "permitted to open other accounts' records"})
	return map[string]any{"key": key, "until": until}, nil
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) outer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if !s.Expose && !loopbackHost(r.Host) { // DNS rebinding
			http.Error(w, "unknown host", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func loopbackHost(hostport string) bool {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		h = hostport
	}
	a, err := netip.ParseAddr(strings.Trim(h, "[]"))
	return h == "localhost" || err == nil && a.IsLoopback()
}

func (s *Server) authed(r *http.Request) bool {
	if t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return subtle.ConstantTimeCompare([]byte(t), s.Token) == 1
	}
	c, err := r.Cookie(cookie)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.sessions[c.Value]
	if ok && time.Now().After(until) {
		delete(s.sessions, c.Value)
		return false
	}
	return ok
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in)
	// The right token always gets in: with a limit for everybody, a stranger who
	// guesses could keep the operator out. The length of the token stops guessing.
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(in.Token)), s.Token) != 1 {
		s.mu.Lock()
		s.fails = slices.DeleteFunc(s.fails, func(t time.Time) bool { return time.Since(t) >= time.Minute })
		tooMany := len(s.fails) >= 10
		if !tooMany {
			s.fails = append(s.fails, time.Now())
		}
		s.mu.Unlock()
		if tooMany {
			reply(w, http.StatusTooManyRequests, map[string]string{"error": "Too many attempts. Wait one minute."})
			return
		}
		reply(w, http.StatusUnauthorized, map[string]string{"error": "Wrong token."})
		return
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	s.mu.Lock()
	maps.DeleteFunc(s.sessions, func(_ string, until time.Time) bool { return time.Now().After(until) })
	s.sessions[id] = time.Now().Add(12 * time.Hour)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https", MaxAge: 12 * 3600})
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) overview(*http.Request) (any, error) {
	c := &s.Guard.Count
	status, levels, _, campaigns := s.Brain.Counts()
	// One visitor usually has an entry for the browser and one for the login.
	blocked := map[string]bool{}
	for _, b := range s.Brain.Enforce.List() {
		blocked[cmp.Or(b.Incident, b.Key)] = true
	}
	actors, routes, mature := s.Brain.Track.Stats()
	up, upErr, _ := s.Guard.Upstream.State()
	off, _ := s.Guard.Protection()
	return map[string]any{
		"enforce": s.Guard.Enforcing(), "started": s.Guard.Started(),
		"requests": c.Requests.Load(), "allowed": c.Allowed.Load(), "observed": c.Observed.Load(), "slowed": c.Slowed.Load(),
		"denied": c.Denied.Load(), "blocked": c.Blocked.Load(), "withheld": c.Withheld.Load(), "decoys": c.Decoys.Load(), "trapped": c.Trapped.Load(), "mazed": c.Mazed.Load(), "failures": c.Failures.Load(),
		"campaigns": campaigns, "exposures": len(s.Brain.Exposures()), "open": status[brain.Open], "levels": levels,
		"false_positives": status[brain.FalsePositive] + status[brain.AutoReleased], "confirmed": status[brain.Confirmed], "blocks": len(blocked),
		"actors": actors, "routes": routes, "mature": mature, "upstream": up, "upstream_error": upErr, "maze": s.Guard.MazeInside(),
		"modules_off": len(off.DisabledModules), "rules_off": len(off.DisabledRules),
		"ai": s.Brain.AI.Usage(), "journal_dropped": s.Log.Dropped.Load(),
		"through": s.Config == nil || s.Config().Listen != config.Off, "witnessed": c.Witnessed.Load(), "challenged": c.Challenged.Load(),
	}, nil
}

// ranges lists the time ranges of the charts with the length of one step.
var ranges = map[string][2]time.Duration{"15m": {15 * time.Minute, 10 * time.Second}, "1h": {time.Hour, 40 * time.Second},
	"6h": {6 * time.Hour, 4 * time.Minute}, "24h": {24 * time.Hour, 15 * time.Minute}}

func (s *Server) series(r *http.Request) (any, error) {
	v, ok := ranges[r.URL.Query().Get("range")]
	if !ok {
		return nil, errors.New("range must be 15m, 1h, 6h or 24h")
	}
	return s.Guard.Series.Read(time.Now(), s.Guard.Started(), v[0], v[1]), nil
}

// setup reports what Tameng has seen of the application so far, so that the
// dashboard can tell which integration steps are done.
func (s *Server) setup(*http.Request) (any, error) {
	c := &s.Guard.Count
	_, routes, mature := s.Brain.Track.Stats()
	up, upErr, _ := s.Guard.Upstream.State()
	out := map[string]any{"version": s.Version, "requests": c.Requests.Load(), "sessions": c.Sessions.Load(), "identified": c.Identified.Load(),
		"logins": c.Logins.Load(), "unlisted_proxy": s.Guard.UnlistedProxy(), "enforce": s.Guard.Enforcing(), "started": s.Guard.Started(),
		"routes": routes, "mature": mature, "upstream_state": up, "upstream_error": upErr, "ai": s.Brain.AI.Usage().State != "off", "webhook": s.Brain.Notify != nil}
	if s.Config != nil {
		cfg := s.Config()
		out["listen"], out["upstream"], out["tls"], out["asks"] = cfg.Listen, cfg.Upstream, cfg.TLSCert != "", cfg.AuthListen
	}
	return out, nil
}

// metrics needs the bearer token as well: counts reveal how an attack is going.
func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	if !s.authed(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	c := &s.Guard.Count
	for _, m := range []struct {
		name string
		v    int64
	}{{"requests", c.Requests.Load()}, {"allowed", c.Allowed.Load()}, {"observed", c.Observed.Load()}, {"slowed", c.Slowed.Load()}, {"denied", c.Denied.Load()},
		{"blocked", c.Blocked.Load()}, {"responses_withheld", c.Withheld.Load()}, {"decoys_served", c.Decoys.Load()}, {"maze_visitors", c.Trapped.Load()}, {"maze_pages", c.Mazed.Load()}, {"waiting_room_pages", c.Waited.Load()}, {"log_events", c.Witnessed.Load()}, {"challenges", c.Challenged.Load()}, {"inspection_failures", c.Failures.Load()},
		{"upstream_5xx", c.Upstream5xx.Load()}, {"journal_dropped", s.Log.Dropped.Load()}} {
		fmt.Fprintf(w, "# TYPE tameng_%s_total counter\ntameng_%s_total %d\n", m.name, m.name, m.v)
	}
	fmt.Fprintf(w, "# TYPE tameng_active_blocks gauge\ntameng_active_blocks %d\n", len(s.Brain.Enforce.List()))
	u := s.Brain.AI.Usage()
	var enforcing, up int
	if s.Guard.Enforcing() {
		enforcing = 1
	}
	if state, _, _ := s.Guard.Upstream.State(); state == "closed" {
		up = 1
	}
	fmt.Fprintf(w, "# TYPE tameng_enforcing gauge\ntameng_enforcing %d\n# TYPE tameng_upstream_up gauge\ntameng_upstream_up %d\n", enforcing, up)
	if n := s.Brain.Notify; n != nil {
		fmt.Fprintf(w, "# TYPE tameng_webhook_sent_total counter\ntameng_webhook_sent_total %d\n# TYPE tameng_webhook_lost_total counter\ntameng_webhook_lost_total %d\n", n.Sent.Load(), n.Lost.Load())
	}
	s.Guard.Inspect.Write(w, "tameng_inspection_seconds")
	s.Guard.Answers.Write(w, "tameng_response_inspection_seconds")
	fmt.Fprintf(w, "# TYPE tameng_ai_spend_usd_today gauge\ntameng_ai_spend_usd_today %g\n", u.Spent)
}
