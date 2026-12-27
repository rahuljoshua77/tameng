package lab

import (
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A shape is how a site takes a login and how it answers. The right password of
// everybody is "correct-" and the name.
type shape struct {
	name, path, body string // the first %s is the account, the second the password
	json             bool
	answer           func(w http.ResponseWriter, right bool)
	silent           bool // nobody but the site's own pages can tell a failure from a success
}

func page(text string) string {
	return "<!doctype html><html><head><title>Example</title></head><body>" + text + "</body></html>"
}

const askAgain = `<form method="post"><input name="user"><input type="password" name="password"><button>Log in</button></form>`

func sendPage(w http.ResponseWriter, text string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, page(text))
}

func sendOn(w http.ResponseWriter, to string) {
	w.Header().Set("Location", to)
	w.WriteHeader(http.StatusFound)
}

func says(yes, no string) func(http.ResponseWriter, bool) {
	return func(w http.ResponseWriter, right bool) {
		w.Header().Set("Content-Type", "application/json")
		if right {
			_, _ = io.WriteString(w, yes)
		} else {
			_, _ = io.WriteString(w, no)
		}
	}
}

const call = `<?xml version="1.0"?><methodCall><methodName>wp.getPosts</methodName><params><param><value><int>1</int></value></param><param><value><string>%s</string></value></param><param><value><string>%s</string></value></param></params></methodCall>`

var shapes = []shape{
	{name: "status 401", path: "/api/login", body: `{"email":"%s@example.com","password":"%s"}`, json: true, answer: func(w http.ResponseWriter, right bool) {
		if !right {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}},
	{name: "WordPress", path: "/wp-login.php", body: "log=%s&pwd=%s", answer: func(w http.ResponseWriter, right bool) {
		if right {
			sendOn(w, "/wp-admin/")
		} else {
			sendPage(w, `<div id="login_error">Unknown username.</div><form name="loginform" method="post"><input type="text" name="log"><input type="password" name="pwd" class="input"></form>`)
		}
	}},
	{name: "Laravel: back to the form", path: "/login", body: "email=%s%%40example.com&password=%s", answer: func(w http.ResponseWriter, right bool) {
		if right {
			sendOn(w, "https://site.example/home")
		} else {
			sendOn(w, "https://site.example/login")
		}
	}},
	{name: "Spring: back with an error", path: "/login", body: "username=%s&password=%s", answer: func(w http.ResponseWriter, right bool) {
		if right {
			sendOn(w, "/")
		} else {
			sendOn(w, "/login?error")
		}
	}},
	{name: "Django: the form again", path: "/accounts/login/", body: "username=%s&password=%s", answer: func(w http.ResponseWriter, right bool) {
		if right {
			sendOn(w, "/accounts/profile/")
		} else {
			sendPage(w, askAgain)
		}
	}},
	{name: "a page in both cases", path: "/masuk.php", body: "nama_pengguna=%s&kata_sandi=%s", answer: func(w http.ResponseWriter, right bool) {
		if right {
			sendPage(w, "<h1>Selamat datang</h1>")
		} else {
			sendPage(w, askAgain)
		}
	}},
	{name: "a page without a form in both cases", path: "/login.php", body: "user=%s&pass=%s", silent: true, answer: func(w http.ResponseWriter, right bool) {
		if right {
			sendPage(w, "<h1>Welcome</h1>")
		} else {
			sendPage(w, `<p>That did not work. <a href="login.html">Back</a></p>`)
		}
	}},
	{name: "200 with success: false", path: "/api/login", body: `{"email":"%s@example.com","password":"%s"}`, json: true,
		answer: says(`{"success":true,"data":{"token":"abc"}}`, `{"success":false,"message":"Wrong password"}`)},
	{name: "200 with a status in Indonesian", path: "/api/masuk", body: `{"no_hp":"%s","pin":"%s"}`, json: true,
		answer: says(`{"status":"berhasil","data":{"token":"abc"}}`, `{"status":"gagal","pesan":"PIN salah"}`)},
	{name: "200 with a code inside", path: "/api/auth", body: `{"username":"%s","password":"%s"}`, json: true,
		answer: says(`{"meta":{"code":200},"data":{"token":"abc"}}`, `{"meta":{"code":"401"},"data":null}`)},
	{name: "200 with an error", path: "/api/auth", body: `{"username":"%s","password":"%s"}`, json: true,
		answer: says(`{"error":null,"token":"abc"}`, `{"error":{"id":"E17"},"token":null}`)},
	{name: "200 with words of its own", path: "/api/auth", body: `{"username":"%s","password":"%s"}`, json: true, silent: true,
		answer: says(`{"rc":"00","desc":"OK"}`, `{"rc":"05","desc":"Tidak sesuai"}`)},
	{name: "XML-RPC", path: "/xmlrpc.php", body: call, answer: func(w http.ResponseWriter, right bool) {
		w.Header().Set("Content-Type", "text/xml; charset=UTF-8")
		if right {
			_, _ = io.WriteString(w, `<?xml version="1.0"?><methodResponse><params><param><value><array><data/></array></value></param></params></methodResponse>`)
		} else {
			_, _ = io.WriteString(w, "<?xml version=\"1.0\"?>\n<methodResponse>\n  <fault>\n<value><struct><member><name>faultCode</name><value><int>403</int></value></member></struct></value></fault></methodResponse>")
		}
	}},
}

// open returns a site of this shape behind Tameng, and a function that logs in.
func (s shape) open(t *testing.T) (*Lab, func(ip, agent, user, password string) int) {
	t.Helper()
	l, err := New("enforce", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		text := string(raw)
		if plain, err := url.QueryUnescape(text); err == nil && !s.json {
			text = plain
		}
		right := false
		for u := range 100 {
			if strings.Contains(text, fmt.Sprintf("person%d<", u)) || strings.Contains(text, fmt.Sprintf("person%d&", u)) || strings.Contains(text, fmt.Sprintf("person%d@", u)) || strings.Contains(text, fmt.Sprintf(`person%d"`, u)) {
				right = strings.Contains(text, fmt.Sprintf("correct-%d-", u))
			}
		}
		if r.Method == http.MethodGet {
			sendPage(w, askAgain)
			return
		}
		s.answer(w, right)
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	return l, func(ip, agent, user, password string) int {
		h := map[string]string{"User-Agent": agent, "Accept": "text/html,application/json", "Accept-Language": "id-ID", "Content-Type": formCT}
		if s.json {
			h["Content-Type"] = jsonCT
		} else if strings.HasPrefix(s.body, "<?xml") {
			h["Content-Type"] = "text/xml"
		}
		return l.Do(ip, "", "POST", s.path, h, fmt.Sprintf(s.body, user, password)).Code
	}
}

func correct(u int) string { return fmt.Sprintf("correct-%d-x", u) }

// Whatever a site answers, somebody who tries one password after the other is
// stopped. Sending everything twice, or a request that the site refuses for
// another reason in between, is no way around it.
func TestGuessesAreCountedWhateverTheSiteAnswers(t *testing.T) {
	t.Parallel()
	for _, s := range shapes {
		for way, twice := range map[string]bool{"once": false, "twice": true} {
			_, login := s.open(t)
			refused := 0
			for i := range 100 {
				guess := i
				if twice {
					guess = i / 2
				}
				if login("203.0.113.63", agents[0], "person7", fmt.Sprintf("guess-%d", guess)) == 403 {
					refused++
				}
			}
			if refused < 70 {
				t.Errorf("%s, every guess %s: %d of 100 refused", s.name, way, refused)
			}
		}
	}
}

// One password on many accounts. When nobody can tell a failure from a success,
// this looks like an office where everybody logs in.
func TestOnePasswordForManyAccounts(t *testing.T) {
	t.Parallel()
	for _, s := range shapes {
		if s.silent && s.json {
			continue
		}
		_, login := s.open(t)
		for u := range 5 { // others have logged in before
			login(fmt.Sprintf("198.51.100.%d", u+1), agents[u%len(agents)], fmt.Sprintf("person%d", u), correct(u))
		}
		refused := 0
		for u := range 60 {
			if login("203.0.113.64", agents[0], fmt.Sprintf("person%d", 100+u), "Welcome1") == 403 {
				refused++
			}
		}
		if refused < 30 {
			t.Errorf("%s: %d of 60 accounts refused", s.name, refused)
		}
	}
}

// Forty people log in from one office every morning for a week. One in seven
// mistypes the password at first.
func TestAnOfficeLogsInEveryMorning(t *testing.T) {
	t.Parallel()
	for _, s := range shapes {
		l, login := s.open(t)
		rnd := rand.New(rand.NewPCG(1, 2))
		refused, all := 0, 0
		try := func(u int, password string) {
			if all++; login("203.0.113.65", agents[u%len(agents)], fmt.Sprintf("person%d", u), password) != 403 {
				return
			}
			if refused++; refused == 1 {
				t.Logf("%s: login %d refused:%s", s.name, all, why(l))
			}
		}
		for range 7 {
			for u := range 40 {
				if rnd.IntN(7) == 0 {
					try(u, "mistyped-"+fmt.Sprint(rnd.IntN(1000)))
					l.Clock.Advance(4 * time.Second)
				}
				try(u, correct(u))
				l.Clock.Advance(time.Duration(5+rnd.IntN(60)) * time.Second)
			}
			l.Clock.Advance(23 * time.Hour)
		}
		if refused > 0 || len(l.Brain.Enforce.List()) > 0 {
			t.Errorf("%s: %d of %d logins refused, %d blocks", s.name, refused, all, len(l.Brain.Enforce.List()))
		}
	}
}

// Every WordPress site needs its login page, and apps use its interface with the
// password in every call.
func TestWordPressWorks(t *testing.T) {
	t.Parallel()
	var word, rpc shape
	for _, s := range shapes {
		switch s.name {
		case "WordPress":
			word = s
		case "XML-RPC":
			rpc = s
		}
	}
	l, login := word.open(t)
	if w := l.Do("203.0.113.66", "", "GET", "/wp-login.php", browser, ""); w.Code != 200 || !strings.Contains(w.Body.String(), "password") {
		t.Errorf("the login page: %d %.80s", w.Code, w.Body)
	}
	if c := login("203.0.113.66", agents[0], "person3", correct(3)); c != http.StatusFound {
		t.Errorf("the login: %d", c)
	}
	l, login = rpc.open(t)
	for i := range 200 {
		if c := login("203.0.113.67", "wp-iphone/25.1", "person3", correct(3)); c != 200 {
			t.Fatalf("call %d of the app: %d%s", i+1, c, why(l))
		}
		l.Clock.Advance(time.Second)
	}
	many := func(password func(int) string) int {
		var b strings.Builder
		b.WriteString(`<?xml version="1.0"?><methodCall><methodName>system.multicall</methodName><params><param><value><array><data>`)
		for i := range 40 {
			fmt.Fprintf(&b, `<value><struct><member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member><member><name>params</name><value><array><data><value><string>person3</string></value><value><string>%s</string></value></data></array></value></member></struct></value>`, password(i))
		}
		b.WriteString(`</data></array></value></param></params></methodCall>`)
		return l.Do("203.0.113.68", "", "POST", "/xmlrpc.php", map[string]string{"User-Agent": "wp-iphone/25.1", "Content-Type": "text/xml"}, b.String()).Code
	}
	if c := many(func(int) string { return correct(3) }); c != 200 {
		t.Errorf("forty calls of an app at once: %d%s", c, why(l))
	}
	if c := many(func(i int) string { return fmt.Sprint("guess-", i) }); c != 403 {
		t.Errorf("forty passwords in one request: %d", c)
	}
}

// Somebody who guesses the password of one account is stopped, whether the browser
// stays the same or changes with every attempt.
func TestGuessesFromOneAddressAreStopped(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]int{"one browser": 180, "another browser each time": 150} {
		l := warm(t, "enforce", App(), nil)
		refused := 0
		for i := range 200 {
			h := jsonHeaders()
			if want == 150 {
				h["User-Agent"] = fmt.Sprintf("Mozilla/5.0 (X11; Linux x86_64) Firefox/%d.0", i)
			}
			if w := l.Do("203.0.113.41", "", "POST", "/api/v1/login", h, fmt.Sprintf(`{"email":"user7@example.com","password":"guess-%d"}`, i)); w.Code == 403 {
				refused++
			}
			l.Clock.Advance(time.Second)
		}
		if refused < want {
			t.Errorf("%s: %d of 200 guesses were refused", name, refused)
		}
	}
}

// The same guesses in JSON that a strict parser refuses.
func TestGuessingBehindAByteOrderMark(t *testing.T) {
	t.Parallel()
	l := warm(t, "enforce", App(), nil)
	refused := 0
	for i := range 60 {
		if w := l.Do("203.0.113.50", "", "POST", "/api/v1/login", jsonHeaders(), "\ufeff"+fmt.Sprintf(`{"email":"user7@example.com","password":"guess-%d"}`, i)); w.Code == 403 {
			refused++
		}
		l.Clock.Advance(time.Second)
	}
	if refused < 40 {
		t.Errorf("%d of 60 guesses refused", refused)
	}
}

// The account may be named after more text than Tameng holds back.
func TestPaddedGuessesAreCounted(t *testing.T) {
	t.Parallel()
	l := warm(t, "enforce", App(), nil)
	pad := strings.Repeat("harmless words ", 18000)
	refused := 0
	for i := range 40 {
		if w := l.Do("203.0.113.51", "", "POST", "/api/v1/login", jsonHeaders(), fmt.Sprintf(`{"note":%q,"email":"user7@example.com","password":"guess-%d"}`, pad, i)); w.Code == 403 {
			refused++
		}
		l.Clock.Advance(time.Second)
	}
	if refused < 20 {
		t.Errorf("%d of 40 guesses refused", refused)
	}
}

// Frameworks name the fields of a login in many ways.
func TestLoginsInOrdinaryShapesAreCounted(t *testing.T) {
	t.Parallel()
	form := map[string]string{"User-Agent": agents[0], "Accept": "text/html", "Accept-Language": "id-ID", "Content-Type": formCT}
	basic := map[string]string{"User-Agent": agents[0], "Accept": "application/json", "Accept-Language": "id-ID"}
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	for _, c := range []struct {
		name, method, path string
		h                  map[string]string
		body               string
	}{
		{"plain JSON (control)", "POST", "/login", jsonHeaders(), `{"email":"user7@example.com","password":"guess-%d"}`},
		{"Rails: user[email]", "POST", "/login", form, "user[email]=user7%%40example.com&user[password]=guess-%d"},
		{"Rails: /users/sign_in", "POST", "/users/sign_in", form, "user[email]=user7%%40example.com&user[password]=guess-%d"},
		{"JSON API: data.attributes.email", "POST", "/login", jsonHeaders(), `{"data":{"attributes":{"email":"user7@example.com","password":"guess-%d"}}}`},
		{"path with a suffix", "POST", "/login.json", jsonHeaders(), `{"email":"user7@example.com","password":"guess-%d"}`},
		{"name in Indonesian", "POST", "/login", form, "nama_pengguna=user7&kata_sandi=guess-%d"},
		{"a one-time code", "POST", "/verify-otp", jsonHeaders(), `{"phone":"0800-0000-1234","otp":"%06d"}`},
		{"basic auth", "GET", "/reports", basic, ""},
	} {
		l, err := New("enforce", app, nil)
		if err != nil {
			t.Fatal(err)
		}
		refused := 0
		for i := range 60 {
			h, body := map[string]string{}, c.body
			for k, v := range c.h {
				h[k] = v
			}
			if body == "" {
				r, _ := http.NewRequest("GET", "/", nil)
				r.SetBasicAuth("user7", fmt.Sprintf("guess-%d", i))
				h["Authorization"] = r.Header.Get("Authorization")
			} else {
				body = fmt.Sprintf(body, i)
			}
			if l.Do("203.0.113.63", "", c.method, c.path, h, body).Code == 403 {
				refused++
			}
			l.Clock.Advance(time.Second)
		}
		if refused < 20 {
			t.Errorf("%s: %d of 60 guesses refused", c.name, refused)
		}
	}
}
