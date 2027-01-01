package guard

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/journal"
)

const (
	placeCookie = "tameng_place"
	userCookie  = "tameng_user"
	// UserHeader tells the application who has signed in at the gateway. A
	// visitor cannot send it.
	UserHeader  = "X-Tameng-User"
	signInPath  = "/_tameng/sign-in"
	signOutPath = "/_tameng/sign-out"

	askAgain   = 15 * time.Second // between two looks at the queue
	goneAfter  = time.Minute      // without a look, somebody has left the queue
	maxWaiting = 200_000
	perPlace   = 3 // addresses or browsers that may use one place, for people on the move
)

const pageCSS = `body{font:16px/1.6 system-ui,sans-serif;max-width:32rem;margin:18vh auto;padding:0 1.25rem;color:#1c2420;background:#fff}h1{font-size:1.3rem}label{display:block;margin:.8rem 0}input{display:block;width:100%;box-sizing:border-box;font:inherit;padding:.5rem;border:1px solid #7a857f;border-radius:4px}button{font:inherit;padding:.5rem 1.2rem;border:0;border-radius:4px;background:#1f6f54;color:#fff}.no{color:#a02c1c}b{font-size:1.6rem}`

// ownPage writes a page of the gateway itself. Nothing in it can run.
func (g *Guard) ownPage(w http.ResponseWriter, code int, title, body string) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	fmt.Fprintf(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta name="robots" content="noindex"><title>%s</title><style>%s</style><h1>%s</h1>%s</html>`, html.EscapeString(title), pageCSS, html.EscapeString(title), body)
}

func ownCookie(r *http.Request, st *state, name, value string, life time.Duration) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: int(life.Seconds()), HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: scheme(r, st.peerTrusted) == "https"}
}

// below reports whether a request leads to one of the paths or to something under
// it, in any spelling that an application might accept: other letters, encoded
// characters, dots, and parameters inside the path.
func below(r *http.Request, paths []string) bool {
	if len(paths) == 0 {
		return false
	}
	raw := r.URL.EscapedPath()
	seen := []string{strings.ToLower(inspect.CanonicalPath(raw))}
	if low := strings.ToLower(raw); strings.Contains(low, ";") || strings.Contains(low, "%3b") {
		parts := strings.Split(strings.ReplaceAll(low, "%3b", ";"), "/")
		for i := range parts {
			parts[i], _, _ = strings.Cut(parts[i], ";")
		}
		seen = append(seen, strings.ToLower(inspect.CanonicalPath(strings.Join(parts, "/"))))
	}
	for _, s := range seen { // Windows leaves out dots and blanks at the end of a name
		parts := strings.Split(s, "/")
		for i := range parts {
			parts[i] = strings.TrimRight(parts[i], ". \x00")
		}
		seen = append(seen, strings.Join(parts, "/"))
	}
	return slices.ContainsFunc(paths, func(p string) bool {
		p = strings.ToLower(strings.TrimRight(p, "/"))
		return slices.ContainsFunc(seen, func(s string) bool { return s == p || strings.HasPrefix(s, p+"/") })
	})
}

// --- the waiting room

type waitingRoom struct {
	mu    sync.Mutex
	seats map[string]*seat
	queue []*seat          // in the order of their arrival
	owner map[string]*seat // by client: who throws the cookie away gets the same place again
	from  map[string]int   // by address
	swept time.Time
}

// share is how many places one address may take, inside and in the queue. An
// office gets several, and nobody gets all.
func share(active int) int { return max(5, active/10) }

func (w *waitingRoom) drop(s *seat) {
	delete(w.seats, s.id)
	if w.owner[s.first] == s {
		delete(w.owner, s.first)
	}
	if w.from[s.address]--; w.from[s.address] <= 0 {
		delete(w.from, s.address)
	}
}

type seat struct {
	id      string
	number  uint64
	last    time.Time
	users   []string
	first   string // the client it was given to, and its address
	address string
	waiting bool
}

func (s *seat) admits(client string) bool {
	if slices.Contains(s.users, client) {
		return true
	}
	if len(s.users) >= perPlace {
		return false
	}
	s.users = append(s.users, client)
	return true
}

// sweep frees the places of visitors who have left.
func (w *waitingRoom) sweep(now time.Time, idle time.Duration) {
	if now.Sub(w.swept) < 2*time.Second {
		return
	}
	w.swept = now
	for _, s := range w.seats {
		if !s.waiting && now.Sub(s.last) > idle || s.waiting && now.Sub(s.last) > goneAfter {
			w.drop(s)
		}
	}
	w.queue = slices.DeleteFunc(w.queue, func(s *seat) bool { return w.seats[s.id] != s || !s.waiting })
}

// enter says whether a visitor may go on, with a new id for the cookie if there is
// one, and otherwise how many are in front.
func (w *waitingRoom) enter(id, client, address string, page bool, active int, idle time.Duration, now time.Time) (ok bool, fresh string, ahead int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seats == nil {
		w.seats, w.owner, w.from = map[string]*seat{}, map[string]*seat{}, map[string]int{}
	}
	w.sweep(now, idle)
	s := w.seats[id]
	if s != nil && !s.admits(client) {
		s = nil // a place that is passed around
	}
	if s == nil && page {
		if s = w.owner[client]; s != nil {
			fresh = s.id
		}
	}
	if s != nil && !s.waiting {
		s.last = now
		return true, fresh, 0
	}
	free := active - (len(w.seats) - len(w.queue))
	if s == nil {
		if !page {
			return free > len(w.queue), "", len(w.queue)
		}
		if len(w.queue) >= maxWaiting || w.from[address] >= share(active) {
			return false, "", len(w.queue)
		}
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		s = &seat{id: hex.EncodeToString(b), users: []string{client}, first: client, address: address, waiting: free <= len(w.queue)}
		if s.waiting {
			if n := len(w.queue); n > 0 {
				s.number = w.queue[n-1].number + 1
			}
			w.queue = append(w.queue, s)
		}
		w.seats[s.id], w.owner[client], fresh = s, s, s.id
		w.from[address]++
	}
	s.last = now
	if !s.waiting {
		return true, fresh, 0
	}
	at := sort.Search(len(w.queue), func(i int) bool { return w.queue[i].number >= s.number })
	if at < free {
		s.waiting = false
		w.queue = slices.Delete(w.queue, at, at+1)
		return true, fresh, 0
	}
	return false, fresh, at
}

// Waiting returns how many visitors are on the site and how many wait.
func (g *Guard) Waiting() (inside, waiting int) {
	w := &g.waiting
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.seats) - len(w.queue), len(w.queue)
}

// waits answers a visitor for whom there is no room.
func (g *Guard) waits(w http.ResponseWriter, r *http.Request, st *state) bool {
	c := st.set.waiting
	if c.Active == 0 || !st.set.enforce || st.exempt || st.crawler > 0 || !below(r, c.Paths) {
		return false
	}
	page := opensPage(r)
	idle := time.Duration(c.Minutes) * time.Minute
	ok, fresh, ahead := g.waiting.enter(st.place, st.who.Client, st.who.Address, page, c.Active, idle, g.now())
	if fresh != "" {
		w.Header().Add("Set-Cookie", ownCookie(r, st, placeCookie, fresh, 24*time.Hour).String())
	}
	if ok || !page && (r.Method == http.MethodGet || r.Method == http.MethodHead) && static(r.URL.Path) {
		return false
	}
	g.Count.Waited.Add(1)
	w.Header().Set("Retry-After", strconv.Itoa(int(askAgain.Seconds())))
	if !page {
		w.Header().Set("Cache-Control", "no-store")
		g.page(w, r, http.StatusServiceUnavailable, st.ref)
		return true
	}
	w.Header().Set("Refresh", strconv.Itoa(int(askAgain.Seconds())))
	text := c.Message
	if text == "" {
		text = "Many people are visiting right now. You are in the queue, and this page lets you in by itself. Please leave it open."
	}
	g.ownPage(w, http.StatusServiceUnavailable, "One moment, please", fmt.Sprintf(`<p>%s</p><p>In front of you: <b>%d</b></p>`, html.EscapeString(text), ahead))
	return true
}

func static(path string) bool {
	i := strings.LastIndexByte(path, '.')
	return i >= 0 && slices.Contains([]string{".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif", ".ico", ".woff", ".woff2", ".ttf", ".map"}, strings.ToLower(path[i:]))
}

// --- signing in

// userSeal binds a session to the name, its end and the password: whoever gets a
// new password is signed out everywhere.
func (g *Guard) userSeal(name, end, password string) string {
	text := name + "|" + end + "|" + password
	return strings.TrimPrefix(g.priv.Pseudonym("ua", text), "ua_") + strings.TrimPrefix(g.priv.Pseudonym("ub", text), "ub_")
}

// signedIn returns the name in a cookie. When its time is over, it still tells that
// this browser has known the password.
func (g *Guard) signedIn(st *state, cookie string) (name string, over bool) {
	p := strings.Split(cookie, "~")
	if len(p) != 3 {
		return "", false
	}
	end, err := strconv.ParseInt(p[1], 36, 64)
	if err != nil {
		return "", false
	}
	for _, u := range st.set.signIn.Users {
		if u.Name == p[0] && core.Equal(g.userSeal(u.Name, p[1], u.Password), p[2]) {
			return u.Name, g.now().Unix() >= end
		}
	}
	return "", false
}

var (
	perAddress = inspect.NewLimit(10, 15*time.Minute)
	perName    = inspect.NewLimit(50, 15*time.Minute)
)

// noUser is checked when nobody has that name, so that the answer takes as long
// as for a wrong password. It is the hash of "nobody" and no secret. It is
// written out because working it out would delay every start of the program.
const noUser = "pbkdf2-sha256$600000$dGFtZW5nLW5vLXVzZXItMA$t4ZQmwCttfJX2+3f1XuhWa36aKPuhc7+8SFsgYPB0XM"

// signs handles the addresses of the gateway itself.
func (g *Guard) signs(w http.ResponseWriter, r *http.Request, st *state) bool {
	if len(st.set.signIn.Paths) == 0 || r.URL.Path != signInPath && r.URL.Path != signOutPath {
		return false
	}
	from := r.Header.Get("Sec-Fetch-Site")
	if o := r.Header.Get("Origin"); r.Method != http.MethodPost || from != "" && from != "same-origin" || o != "" && !strings.EqualFold(strings.TrimPrefix(strings.TrimPrefix(o, "https://"), "http://"), r.Host) {
		g.page(w, r, http.StatusForbidden, st.ref) // another site must not sign anybody in or out
		return true
	}
	if r.URL.Path == signOutPath {
		http.SetCookie(w, ownCookie(r, st, userCookie, "", -time.Second))
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return true
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8<<10))
	form, _ := url.ParseQuery(string(body))
	name, password, next := form.Get("name"), form.Get("password"), form.Get("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\r\n\t") {
		next = "/"
	}
	_, wait, tooMany := g.rates.Hit("sign-in address", st.who.Address, perAddress)
	// Many addresses can guess for one name. Only browsers that have never signed in
	// have to wait then, or anybody could lock out the owner of the name. The key
	// is a pseudonym of fixed length: a name can be 8 KB long, and what somebody
	// types there may be a password, which must not fill or stay in memory.
	if !strings.EqualFold(st.known, name) {
		if _, w2, o := g.rates.Hit("sign-in name", g.priv.Pseudonym("n", strings.ToLower(name)), perName); o {
			wait, tooMany = max(wait, w2), true
		}
	}
	if tooMany {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		g.signInPage(w, http.StatusTooManyRequests, next, "Too many attempts. Please try again later.")
		return true
	}
	// A name that does not exist costs the same time as a wrong password, and only
	// a few are checked at once, because each check keeps a processor busy.
	stored, known := noUser, false
	for _, u := range st.set.signIn.Users {
		if strings.EqualFold(u.Name, name) {
			stored, known, name = u.Password, true, u.Name
		}
	}
	select {
	case g.checking <- struct{}{}:
	case <-r.Context().Done():
		return true
	}
	good := core.CheckPassword(stored, password) && known
	<-g.checking
	if !good {
		g.log.Add(journal.Entry{Event: "system", Client: st.who.Client, Ref: st.ref, Note: "sign-in at the gateway failed"})
		g.signInPage(w, http.StatusUnauthorized, next, "The name or the password is wrong.")
		return true
	}
	g.rates.Forget("sign-in address", st.who.Address)
	life := time.Duration(st.set.signIn.Hours) * time.Hour
	end := strconv.FormatInt(g.now().Add(life).Unix(), 36)
	http.SetCookie(w, ownCookie(r, st, userCookie, name+"~"+end+"~"+g.userSeal(name, end, stored), 90*24*time.Hour))
	who := g.priv.Pseudonym("u", strings.ToLower(strings.TrimSpace(name))) // as for a login at the application
	g.log.Add(journal.Entry{Event: "operator", Client: st.who.Client, Ref: st.ref, Note: "signed in at the gateway: " + who})
	slog.Info("somebody signed in at the gateway", "user", who)
	http.Redirect(w, r, next, http.StatusSeeOther)
	return true
}

func (g *Guard) signInPage(w http.ResponseWriter, code int, next, problem string) {
	if problem != "" {
		problem = `<p class="no">` + html.EscapeString(problem) + `</p>`
	}
	g.ownPage(w, code, "Please sign in", problem+`<form method="post" action="`+signInPath+`"><input type="hidden" name="next" value="`+html.EscapeString(next)+
		`"><label>Name<input name="name" autocomplete="username" required autofocus></label><label>Password<input name="password" type="password" autocomplete="current-password" required></label><button>Sign in</button></form>`)
}

// asksToSignIn stops a request that needs a name.
func (g *Guard) asksToSignIn(w http.ResponseWriter, r *http.Request, st *state) bool {
	if st.user != "" || !below(r, st.set.signIn.Paths) {
		return false
	}
	st.own = true
	if opensPage(r) {
		g.signInPage(w, http.StatusUnauthorized, r.URL.RequestURI(), "")
	} else {
		w.Header().Set("Cache-Control", "no-store")
		g.page(w, r, http.StatusUnauthorized, st.ref)
	}
	return true
}
