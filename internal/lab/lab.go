package lab

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/ai"
	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/guard"
	"github.com/rahuljoshua77/tameng/internal/heal"
)

// Clock is a manual clock.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *Clock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *Clock) Advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// Lab is a complete gateway in front of the demo app, on simulated time.
type Lab struct {
	Clock *Clock
	Guard *guard.Guard
	Brain *brain.Brain
	ips   map[string]string
	dir   string
	start func() error // builds a gateway from what is on the disk
}

// New starts a lab in the given mode. aiCfg may be nil.
func New(mode string, upstream http.Handler, aiCfg *ai.Config) (*Lab, error) {
	return start("", mode, upstream, aiCfg)
}

// NewIn is New with a directory, so that the gateway can be restarted.
func NewIn(dir, mode string, upstream http.Handler) (*Lab, error) {
	return start(dir, mode, upstream, nil)
}

func start(dir, mode string, upstream http.Handler, aiCfg *ai.Config) (*Lab, error) {
	l := &Lab{Clock: &Clock{t: time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)}, ips: map[string]string{}, dir: dir}
	cfg := config.Default()
	// What is measured here is who gets refused. In the maze nobody is, so the
	// tests of the maze switch it on themselves.
	cfg.Maze.Enabled = false
	cfg.Upstream, cfg.Mode = "http://site.invalid", mode
	cfg.App.OwnHosts = []string{"shop.example.com", "example.com", "*.example.com"}
	if dir != "" {
		cfg.Brain.StatePath = filepath.Join(dir, "state.json")
	}
	priv, err := core.NewPrivacy([]byte("lab-only-secret-lab-only-secret-0000"))
	if err != nil {
		return nil, err
	}
	l.start = func() error {
		track, err := behaviour.New(cfg.Behaviour, l.Clock.Now)
		if err != nil {
			return err
		}
		var client *ai.Client
		if aiCfg != nil {
			client = ai.NewClient(*aiCfg, l.Clock.Now)
		}
		l.Brain = brain.New(brain.Config{StatePath: cfg.Brain.StatePath}, l.Clock.Now, track, client, nil, heal.Benign())
		if err := l.Brain.Load(); err != nil {
			return err
		}
		l.Guard, err = guard.New(cfg, priv, l.Brain, nil, l.Clock.Now)
		if err != nil {
			return err
		}
		l.Guard.NoSleep()
		l.Guard.UseTransport(inProcess{upstream})
		if dir == "" {
			return nil
		}
		return l.Guard.Recall(filepath.Join(dir, "learned.bin"))
	}
	return l, l.start()
}

// Restart ends the gateway in order and starts it again.
func (l *Lab) Restart() {
	if err := l.Brain.Save(); err != nil {
		panic(err)
	}
	if err := l.Guard.Remember(filepath.Join(l.dir, "learned.bin")); err != nil {
		panic(err)
	}
	if err := l.start(); err != nil {
		panic(err)
	}
}

// inProcess calls the upstream directly. Thousands of requests over loopback
// spend nearly all their time waking threads.
type inProcess struct{ h http.Handler }

func (t inProcess) RoundTrip(r *http.Request) (*http.Response, error) {
	in := r.Clone(r.Context())
	in.RequestURI = r.URL.RequestURI()
	if in.Body == nil {
		in.Body = http.NoBody
	}
	w := httptest.NewRecorder()
	t.h.ServeHTTP(w, in)
	resp := w.Result()
	resp.Request = r
	resp.ContentLength = int64(w.Body.Len()) // unknown length would start a flush timer each time
	return resp, nil
}

// Step is one request, or several when Repeat is set.
type Step struct {
	Actor   string            `json:"actor"`
	Session string            `json:"session"`
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Repeat  int               `json:"repeat"`
	GapMS   int               `json:"gap_ms"`
}

// Scenario is a labelled sequence of steps.
type Scenario struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Class string `json:"class"`
	Title string `json:"title,omitempty"`
	Why   string `json:"why"`
	Steps []Step `json:"steps"`
}

// ReadScenarios loads a JSON array of scenarios.
func ReadScenarios(path string) ([]Scenario, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Scenario
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, s := range out {
		if s.Label != "attack" && s.Label != "benign" {
			return nil, fmt.Errorf("%s: unknown label %q in %s", path, s.Label, s.ID)
		}
	}
	return out, nil
}

// ip gives every actor label its own address from the ranges reserved for
// documentation and benchmarking.
func (l *Lab) ip(label string) string {
	if ip, ok := l.ips[label]; ok {
		return ip
	}
	n := len(l.ips) + 1
	ip := fmt.Sprintf("198.%d.%d.%d", 18+n/65000%2, n/250%256, n%250+1)
	l.ips[label] = ip
	return ip
}

// Do sends one request through the gateway in process.
func (l *Lab) Do(ip, session, method, target string, headers map[string]string, body string) *httptest.ResponseRecorder {
	u, err := url.ParseRequestURI(target)
	if err != nil {
		u = &url.URL{Path: "/"}
	}
	r := httptest.NewRequest(method, "/", strings.NewReader(body))
	r.URL, r.RequestURI, r.Host = u, target, "shop.example.com"
	r.RemoteAddr = net.JoinHostPort(ip, "40000")
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	if session != "" {
		if c := r.Header.Get("Cookie"); c != "" {
			r.Header.Set("Cookie", c+"; session="+session)
		} else {
			r.Header.Set("Cookie", "session="+session)
		}
	}
	w := httptest.NewRecorder()
	l.Guard.ServeHTTP(w, r)
	return w
}

// stoppedByGateway tells a refusal of Tameng from one of the application.
func stoppedByGateway(w *httptest.ResponseRecorder) bool {
	body := w.Body.String()
	return w.Code == http.StatusForbidden && (strings.Contains(body, `"ref":`) || strings.Contains(body, "Code: <code>"))
}

// status is what a scenario gets to see: 403 only when the gateway refused.
func status(w *httptest.ResponseRecorder) int {
	if w.Code == http.StatusForbidden && !stoppedByGateway(w) {
		return http.StatusUnauthorized
	}
	return w.Code
}

// Result of one scenario.
type Result struct {
	Scenario Scenario
	Requests int
	Refused  int // answered by the gateway with 403
	Why      []string
}

// Stopped means a person would have noticed: at least one request was refused.
func (r Result) Stopped() bool { return r.Refused > 0 }

// Play runs a scenario. prefix keeps actors of different runs apart.
func (l *Lab) Play(s Scenario, prefix string) Result {
	res := Result{Scenario: s}
	start, carried := l.Clock.Now(), 0
	for _, st := range s.Steps {
		for i := 1; i <= max(1, st.Repeat); i++ {
			fill := func(x string) string { return strings.ReplaceAll(x, "{i}", fmt.Sprint(i)) }
			h := map[string]string{}
			for k, v := range st.Headers {
				h[k] = fill(v)
			}
			actor := fill(st.Actor)
			w := l.Do(l.ip(prefix+s.ID+"/"+actor), fill(st.Session), st.Method, fill(st.Path), h, fill(st.Body))
			res.Requests++
			if stoppedByGateway(w) {
				res.Refused++
				if w.Header().Get("Retry-After") != "" {
					carried++
				}
			}
			l.Clock.Advance(time.Duration(max(st.GapMS, 1)) * time.Millisecond)
		}
	}
	for _, in := range l.Brain.List("", 0) {
		if in.Last.Before(start) {
			continue
		}
		for _, f := range in.Findings {
			res.Why = append(res.Why, fmt.Sprintf("%s %.2f in %s: %s", f.Rule, f.Confidence, f.Where, f.Evidence))
		}
	}
	if carried > 0 {
		res.Why = append(res.Why, fmt.Sprintf("requests that hit an active block: %d", carried))
	}
	return res
}

var agents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
	"Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
}

// WarmUp replays an ordinary day: forty users browse, buy, comment, log in
// and read their own records. Profiles and ownership are learned from this.
func (l *Lab) WarmUp() {
	rng := rand.New(rand.NewPCG(1, 2))
	for round := range 12 {
		for u := 1; u <= 40; u++ {
			ordinary(rng, round, u, l.ip(fmt.Sprintf("warm/%d", u)), func(ip, session, method, target string, h map[string]string, body string) (int, string) {
				return l.Do(ip, session, method, target, h, body).Code, ""
			})
			l.Clock.Advance(time.Duration(2+rng.IntN(20)) * time.Second)
		}
	}
}

// ordinary is one visit by one user of the sample site.
func ordinary(rng *rand.Rand, round, u int, ip string, do send) {
	words := []string{"Arrived quickly", "Semangat terus", "Looks great", "Sukses selalu", "Salam dari kami"}
	sess := fmt.Sprintf("user%d", u)
	h := map[string]string{"User-Agent": agents[u%len(agents)], "Accept": "text/html,application/json", "Accept-Language": "id-ID,id;q=0.9"}
	jh := map[string]string{"Content-Type": "application/json"}
	for k, v := range h {
		jh[k] = v
	}
	get := func(p string) { do(ip, sess, "GET", p, h, "") }
	post := func(m, p, b string) { do(ip, sess, m, p, jh, b) }
	get("/")
	get("/products")
	get(fmt.Sprintf("/products/example-%s", []string{"lamp", "chair", "shelf", "table", "kettle"}[rng.IntN(5)]))
	get(fmt.Sprintf("/api/v1/products?page=%d&limit=%d&sort=terbaru", 1+rng.IntN(5), []int{10, 20, 50}[rng.IntN(3)]))
	get(fmt.Sprintf("/api/v1/products/%d", 1+rng.IntN(500)))
	get(fmt.Sprintf("/api/v1/products/%d", 1+rng.IntN(60)))
	get(fmt.Sprintf("/api/v1/orders/%d", u*10+rng.IntN(10)))
	get(fmt.Sprintf("/api/v1/users/%d", u))
	get("/search?q=" + []string{"lamp", "folding+table", "kettle"}[rng.IntN(3)])
	get("/redirect?next=/products")
	post("POST", fmt.Sprintf("/api/v1/products/%d/comments", 1+rng.IntN(60)), fmt.Sprintf(`{"message":%q}`, words[rng.IntN(len(words))]))
	post("POST", "/api/v1/orders", fmt.Sprintf(`{"product_id":%d,"amount":%d,"message":%q,"gift":%v}`, 1+rng.IntN(60), 10000*(1+rng.IntN(50)), words[rng.IntN(len(words))], rng.IntN(2) == 0))
	if round%4 == 0 {
		post("POST", "/api/v1/login", fmt.Sprintf(`{"email":"user%d@example.com","password":"correct-horse"}`, u))
		post("PATCH", "/api/v1/users/me", fmt.Sprintf(`{"name":"Pengguna Contoh %d","bio":"Suka kopi"}`, u))
	}
	if round%3 == 0 {
		post("POST", "/graphql", `{"query":"{ products(limit: 5) { id title } }"}`)
	}
}

// Report summarises a run.
type Report struct {
	Benign, BenignStopped     int
	Requests, RefusedRequests int
	Attack, AttackStopped     int
	Wrong                     []Result // benign scenarios that were stopped
	Missed                    []Result // attack scenarios that were not
}

// Evaluate replays scenarios on a warmed gateway in enforce mode.
func Evaluate(list []Scenario) (Report, error) {
	var rep Report
	l, err := New("enforce", App(), nil)
	if err != nil {
		return rep, err
	}
	l.WarmUp()
	if n := l.Guard.Count.Denied.Load() + l.Guard.Count.Blocked.Load(); n > 0 {
		return rep, fmt.Errorf("normal warm-up traffic was refused %d times", n)
	}
	for _, s := range list {
		r := l.Play(s, "")
		if s.Label == "benign" {
			rep.Benign++
			rep.Requests += r.Requests
			rep.RefusedRequests += r.Refused
			if r.Stopped() {
				rep.BenignStopped++
				rep.Wrong = append(rep.Wrong, r)
			}
		} else {
			rep.Attack++
			if r.Stopped() {
				rep.AttackStopped++
			} else {
				rep.Missed = append(rep.Missed, r)
			}
		}
		l.Clock.Advance(time.Minute)
	}
	sort.Slice(rep.Wrong, func(i, j int) bool { return rep.Wrong[i].Scenario.ID < rep.Wrong[j].Scenario.ID })
	return rep, nil
}
