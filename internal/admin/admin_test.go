package admin

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/journal"
	"github.com/rahuljoshua77/tameng/internal/lab"
	"time"
)

func setup(t *testing.T) (*lab.Lab, func(method, path, body string, edit func(*http.Request)) *httptest.ResponseRecorder) {
	t.Helper()
	l, err := lab.New("enforce", lab.App(), nil)
	if err != nil {
		t.Fatal(err)
	}
	log, err := journal.Open(t.TempDir(), 1, l.Clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(log.Close)
	cfg := config.Default()
	h := (&Server{Guard: l.Guard, Brain: l.Brain, Log: log, Token: []byte("test-token-test-token-test"),
		Config: func() config.Config { return cfg },
		Update: func(patch []byte) error {
			if strings.Contains(string(patch), "mode") {
				return config.ErrReadOnly
			}
			return json.Unmarshal(patch, &cfg)
		}}).Handler()
	return l, func(method, path, body string, edit func(*http.Request)) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "127.0.0.1:9797"
		if edit != nil {
			edit(r)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
}

func bearer(r *http.Request) {
	r.Header.Set("Authorization", "Bearer test-token-test-token-test")
	r.Header.Set("X-Tameng", "1")
}

func TestAccess(t *testing.T) {
	_, do := setup(t)
	for _, p := range []string{"/api/overview", "/api/incidents", "/api/blocks", "/api/staff", "/api/patches", "/api/rules", "/api/catalog", "/api/config", "/api/maze", "/api/protection", "/metrics"} {
		if w := do("GET", p, "", nil); w.Code != 401 {
			t.Errorf("%s without a token: %d", p, w.Code)
		}
		if w := do("GET", p, "", bearer); w.Code != 200 {
			t.Errorf("%s with a token: %d %s", p, w.Code, w.Body)
		}
	}
	if w := do("GET", "/", "", func(r *http.Request) { r.Host = "attacker.example" }); w.Code != 421 {
		t.Errorf("a foreign host was accepted: %d", w.Code)
	}
	// A valid session without the custom header is what a forged form looks like.
	w := do("POST", "/api/login", `{"token":"test-token-test-token-test"}`, nil)
	if w.Code != 200 || len(w.Result().Cookies()) != 1 {
		t.Fatal(w.Code, w.Body)
	}
	c := w.Result().Cookies()[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Error("the cookie is not protected well enough")
	}
	if w := do("POST", "/api/mode", `{"enforce":false}`, func(r *http.Request) { r.AddCookie(c) }); w.Code != 403 {
		t.Errorf("CSRF: %d", w.Code)
	}
	if w := do("POST", "/api/mode", `{"enforce":false}`, func(r *http.Request) { r.AddCookie(c); r.Header.Set("X-Tameng", "1") }); w.Code != 200 {
		t.Errorf("a legitimate operator was refused: %d", w.Code)
	}
}

func TestLoginGuessingIsLimited(t *testing.T) {
	_, do := setup(t)
	last := 0
	for range 11 {
		last = do("POST", "/api/login", `{"token":"guess"}`, nil).Code
	}
	if last != 429 {
		t.Fatal(last)
	}
}

func TestOperatorActions(t *testing.T) {
	l, do := setup(t)
	for range 10 {
		l.Do("203.0.113.9", "", "GET", "/search?q=1%27%20OR%201%3D1--%20", map[string]string{"User-Agent": "test"}, "")
	}
	blocks := l.Brain.Enforce.List()
	if len(blocks) != 1 {
		t.Fatalf("%d blocks", len(blocks))
	}
	if w := do("DELETE", "/api/blocks/"+blocks[0].Key, "", bearer); w.Code != 200 || len(l.Brain.Enforce.List()) != 0 {
		t.Fatal(w.Code, w.Body)
	}
	id := l.Brain.List(brain.Open, 1)[0].ID
	if w := do("POST", "/api/incidents/"+id+"/resolve", `{}`, bearer); w.Code != 400 {
		t.Errorf("an empty decision was accepted: %d", w.Code)
	}
	if w := do("POST", "/api/incidents/"+id+"/resolve", `{"attack":true}`, bearer); w.Code != 200 {
		t.Error(w.Code, w.Body)
	}
	if w := do("POST", "/api/incidents/"+id+"/resolve", `{"attack":false}`, bearer); w.Code != 400 {
		t.Errorf("a second decision was accepted: %d", w.Code)
	}
}

// Everything the page shows can be written by an attacker.
func TestPageCannotRunInjectedMarkup(t *testing.T) {
	_, do := setup(t)
	if csp := do("GET", "/", "", nil).Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe") {
		t.Error(csp)
	}
	_ = fs.WalkDir(files, ".", func(p string, d fs.DirEntry, _ error) error {
		if d.IsDir() || !strings.HasSuffix(p, ".js") {
			return nil
		}
		f, _ := files.Open(p)
		raw, _ := io.ReadAll(f)
		for _, bad := range []string{".innerHTML", ".outerHTML", "insertAdjacentHTML", "document.write", "eval("} {
			if strings.Contains(string(raw), bad) {
				t.Errorf("%s uses %s", p, bad)
			}
		}
		return nil
	})
}

// Other systems may block and permit people by the ids they know.
func TestIntegrationAPI(t *testing.T) {
	l, do := setup(t)
	ua := map[string]string{"User-Agent": "test"}
	get := func(ip, session string) int { return l.Do(ip, session, "GET", "/products", ua, "").Code }
	if get("203.0.113.10", "user7") != 200 || get("203.0.113.11", "user8") != 200 {
		t.Fatal("precondition failed")
	}
	for _, wrong := range []string{``, `{}`, `{"account":"user7","minutes":10}`, `{"account":"user7","reason":"x"}`, `{"account":"user7","address":"203.0.113.10","minutes":10,"reason":"x"}`,
		`{"address":"203.0.113.0/24","minutes":10,"reason":"x"}`, `{"account":"user7","minutes":99999999,"reason":"x"}`} {
		if w := do("POST", "/api/blocks", wrong, bearer); w.Code != 400 {
			t.Errorf("%s: %d", wrong, w.Code)
		}
	}
	w := do("POST", "/api/blocks", `{"account":"user7","minutes":10,"reason":"chargeback, person@example.com"}`, bearer)
	if w.Code != 200 || strings.Contains(w.Body.String(), "user7") || strings.Contains(w.Body.String(), "person@") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if get("203.0.113.12", "user7") != 403 || get("203.0.113.11", "user8") != 200 {
		t.Error("an account block must follow the account and nobody else")
	}
	if w := do("POST", "/api/blocks", `{"address":"203.0.113.11","minutes":10,"reason":"x"}`, bearer); w.Code != 200 || get("203.0.113.11", "") != 403 {
		t.Error("address not blocked", w.Code)
	}
	if w := do("POST", "/api/staff", `{"account":"support-1","days":30}`, bearer); w.Code != 200 || len(l.Brain.Track.Staff()) != 1 {
		t.Error(w.Code, w.Body)
	}
	if w := do("PATCH", "/api/config", `{"decoys":false}`, bearer); w.Code != 200 || !strings.Contains(w.Body.String(), `"decoys":false`) {
		t.Error(w.Code, w.Body)
	}
	// The mode still changes when it cannot be stored, but the caller is told.
	if w := do("POST", "/api/mode", `{"enforce":false}`, bearer); w.Code != 200 || !strings.Contains(w.Body.String(), `"saved":false`) || l.Guard.Enforcing() {
		t.Error(w.Code, w.Body)
	}
	if w := do("GET", "/readyz", "", nil); w.Code != 200 {
		t.Error(w.Code)
	}
	if m := do("GET", "/metrics", "", bearer).Body.String(); !strings.Contains(m, "tameng_enforcing 0") || !strings.Contains(m, "tameng_inspection_seconds_count") {
		t.Error(m)
	}
}

func TestAStrangerCannotLockTheOperatorOut(t *testing.T) {
	_, do := setup(t)
	for range 10 {
		do("POST", "/api/login", `{"token":"guess"}`, func(r *http.Request) {
			r.RemoteAddr = "192.0.2.66:4000"
			r.Header.Set("Origin", "https://evil.example")
		})
	}
	if w := do("POST", "/api/login", `{"token":"test-token-test-token-test"}`, func(r *http.Request) { r.RemoteAddr = "127.0.0.1:5000" }); w.Code != 200 {
		t.Errorf("the operator with the right token gets %d %s", w.Code, w.Body)
	}
}

// Sessions that have ended must not stay in memory, and an operator must be able
// to end one.
func TestSessionsEnd(t *testing.T) {
	l, err := lab.New("enforce", lab.App(), nil)
	if err != nil {
		t.Fatal(err)
	}
	log, err := journal.Open(t.TempDir(), 1, l.Clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cfg := config.Default()
	s := &Server{Guard: l.Guard, Brain: l.Brain, Log: log, Token: []byte("test-token-test-token-test"), Config: func() config.Config { return cfg }}
	h := s.Handler()
	call := func(method, path, body string, c *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "127.0.0.1:9797"
		r.Header.Set("X-Tameng", "1")
		if c != nil {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for range 200 {
		call("POST", "/api/login", `{"token":"test-token-test-token-test"}`, nil)
	}
	s.mu.Lock()
	for k := range s.sessions {
		s.sessions[k] = time.Now().Add(-time.Hour)
	}
	s.mu.Unlock()
	c := call("POST", "/api/login", `{"token":"test-token-test-token-test"}`, nil).Result().Cookies()[0]
	if n := len(s.sessions); n > 1 {
		t.Errorf("%d sessions in memory, 1 is valid", n)
	}
	call("POST", "/api/logout", `{}`, c)
	if w := call("GET", "/api/overview", "", c); w.Code != 401 {
		t.Errorf("there is no way to sign out: the session still gets %d", w.Code)
	}
}

func TestTheCookieIsSecureBehindTLS(t *testing.T) {
	_, do := setup(t)
	w := do("POST", "/api/login", `{"token":"test-token-test-token-test"}`, func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "https") })
	if c := w.Result().Cookies()[0]; !c.Secure {
		t.Error("the session cookie lacks Secure")
	}
}

func TestEveryRouteNeedsASession(t *testing.T) {
	_, do := setup(t)
	for _, p := range []string{"GET /api/overview", "GET /api/series", "GET /api/events", "GET /api/setup", "GET /api/incidents", "GET /api/campaigns", "GET /api/exposures", "POST /api/decoys", "POST /api/incidents/INC-00001/resolve", "GET /api/blocks", "POST /api/blocks",
		"DELETE /api/blocks/x", "GET /api/staff", "POST /api/staff", "DELETE /api/staff/x", "GET /api/patches", "POST /api/patches/VP-0001/reject", "GET /api/rules", "GET /api/known", "POST /api/rules/x/restore",
		"GET /api/catalog", "GET /api/config", "PATCH /api/config", "GET /api/protection", "PATCH /api/protection", "DELETE /api/protection/override", "POST /api/mode", "GET /metrics"} {
		m, path, _ := strings.Cut(p, " ")
		for name, edit := range map[string]func(*http.Request){"nothing": nil, "header only": func(r *http.Request) { r.Header.Set("X-Tameng", "1") },
			"empty bearer": func(r *http.Request) { r.Header.Set("Authorization", "Bearer "); r.Header.Set("X-Tameng", "1") }, "invented cookie": func(r *http.Request) {
				r.AddCookie(&http.Cookie{Name: cookie, Value: "x"})
				r.Header.Set("X-Tameng", "1")
			}} {
			if w := do(m, path, "{}", edit); w.Code != 401 {
				t.Errorf("%s with %s: %d", p, name, w.Code)
			}
		}
	}
}

// The page about a campaign: several visitors that are one attacker, what ties
// them together, and nothing that names a person.
func TestCampaignsAndDecoys(t *testing.T) {
	l, do := setup(t)
	var made struct{ Credential string }
	if w := do("POST", "/api/decoys", `{"place":"Android App"}`, bearer); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &made) != nil || !strings.HasPrefix(made.Credential, "android-app_") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, wrong := range []string{``, `{}`, `{"place":"!"}`, `{"place":"` + strings.Repeat("x", 300) + `"}`} {
		if w := do("POST", "/api/decoys", wrong, bearer); w.Code != 400 {
			t.Errorf("%s: %d", wrong, w.Code)
		}
	}
	if w := l.Do("203.0.113.41", "", "GET", "/api/v1/products", map[string]string{"User-Agent": "tool/9", "X-Api-Key": made.Credential}, ""); w.Code != 403 {
		t.Errorf("the decoy is used, and the answer is %d", w.Code)
	}
	for i := range 3 {
		l.Do("203.0.113.40", "", "GET", "/api/v1/products?page=1'+union+select+1,2--+-", map[string]string{"User-Agent": fmt.Sprintf("tool%d/1.0", i)}, "")
	}
	var list []brain.Campaign
	w := do("GET", "/api/campaigns", "", bearer)
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list) != 1 || len(list[0].Clients) < 2 || len(list[0].Links) == 0 {
		t.Fatalf("%v %s", err, w.Body)
	}
	if strings.Contains(w.Body.String(), "203.0.113.40") {
		t.Errorf("a campaign names an address: %s", w.Body)
	}
	if w := do("GET", "/api/exposures", "", bearer); w.Code != 200 || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if w := do("GET", "/api/overview", "", bearer); !strings.Contains(w.Body.String(), `"campaigns":1`) {
		t.Errorf("%s", w.Body)
	}
}
