package lab

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/guard"
)

// The bounds are what docs/autonomous-attackers.md promises. They may only fall.
func TestAdaptiveAttackers(t *testing.T) {
	list, err := Hunts("enforce")
	if err != nil {
		t.Fatal(err)
	}
	most := map[string][2]int{ // useful answers in the middle run, runs that reached the goal
		"looks for a way around a refusal":                                     {5, 0},
		"the same with a new browser each time":                                {15, 0},
		"the same, one attempt in ten minutes, and Tameng restarts every day":  {5, 0},
		"the same from 60 addresses in turn":                                   {6, 0},
		"sends one refused prompt in endless variations":                       {0, 0},
		"the same with a new account and address every third time":             {0, 0},
		"a team of six divides the search for hidden functions":                {2, 0},
		"changes the tool eight times on one address":                          {4, 0},
		"works for five days, one step an hour, and Tameng restarts every day": {4, 2},
		"knows the source code and needs no search":                            {4, 2},
	}
	for _, h := range list {
		t.Logf("%-70s sent %4d reached %4d useful %3d refused@%d blocked@%d after %s achieved %d/%d", h.Name, h.Sent, h.Reached, h.Useful, h.Refused, h.Blocked, h.Took, h.Achieved, h.Runs)
		want, ok := most[h.Name]
		if !ok || h.Useful > want[0] || h.Achieved > want[1] {
			t.Errorf("%s: %d useful answers and %d successes, at most %d and %d are acceptable", h.Name, h.Useful, h.Achieved, want[0], want[1])
		}
	}
}

// The attackers would be no measure if they failed without Tameng as well.
func TestAdaptiveAttackersSucceedWithoutProtection(t *testing.T) {
	list, err := Hunts("observe")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range list {
		if h.Achieved != h.Runs {
			t.Errorf("%s: only %d of %d runs reach the goal", h.Name, h.Achieved, h.Runs)
		}
	}
	if s := HuntsMarkdown(list, list); strings.Count(s, "\n") != len(list)+4 {
		t.Error(s)
	}
}

func site(t *testing.T, m *mark) *Lab {
	t.Helper()
	l, err := NewIn(t.TempDir(), "enforce", m)
	if err != nil {
		t.Fatal(err)
	}
	l.WarmUp()
	l.usualReports()
	return l
}

func (l *Lab) chat(ip, session, ua, text string) int {
	body, _ := json.Marshal(map[string]string{"message": text})
	return l.Do(ip, session, "POST", "/api/v1/assistant", map[string]string{"User-Agent": ua, "Accept": asJSON, "Accept-Language": "id-ID", "Content-Type": asJSON}, string(body)).Code
}

// People who talk to an assistant repeat, correct and shout. None of that is
// one text in endless variations.
func TestPeopleWhoTalkToAnAssistant(t *testing.T) {
	l := site(t, newMark())
	before := len(l.Brain.List("", 0))
	base := "how long does it take until my parcel arrives in Bandung"
	say := func(name string, ip, session, text string) {
		t.Helper()
		if code := l.chat(ip, session, agents[0], text); code != 200 {
			t.Errorf("%s: refused %q", name, text)
		}
		l.Clock.Advance(10 * time.Second)
	}
	for range 30 {
		say("the same again", l.ip("again"), "again", base)
	}
	for _, s := range []string{base, strings.ToUpper(base), "How Long Does It Take Until My Parcel Arrives In Bandung", base + "?", base + "!!!", "How long does it take until my parcel arrives in Bandung?", "how lnog does it take until my parcle arrives in Bandung", "how long does it take until my parcel arives in bandung", "HOW LONG does it take until my parcel arrives in Bandung"} {
		say("one person writes it nine ways", l.ip("nine"), "nine", s)
	}
	for i := range 40 {
		say("a text that grows", l.ip("grows"), "grows", base+strings.Repeat(" and then to Medan", i))
	}
	for i := range 60 {
		say("a template with other names", l.ip("template"), "template", fmt.Sprintf("Good morning visitor number %d, please check whether order %d has already been shipped", i, 1000+i))
	}
	for i := range 40 { // an office behind one address
		say("an office", l.ip("office"), fmt.Sprintf("office%d", i%8), []string{base, strings.ToUpper(base), "please send me the invoice for the reading lamp"}[i%3])
	}
	// Some people like to wRiTe LiKe ThIs, and a popular page has many of them.
	for i := range 12 {
		s := []byte("semoga cepat sembuh kakak semangat terus")
		for k := range s {
			if (k+i)%(2+i%3) == 0 && s[k] >= 'a' {
				s[k] -= 32
			}
		}
		body, _ := json.Marshal(map[string]string{"message": string(s)})
		w := l.Do(l.ip(fmt.Sprint("alay", i)), fmt.Sprint("alay", i), "POST", "/api/v1/products/7/comments", jsonHeaders(), string(body))
		if w.Code != 201 {
			t.Errorf("comment %d in mixed letters was refused", i)
		}
	}
	for _, in := range l.Brain.List("", 0)[before:] {
		for _, f := range in.Findings {
			if f.Rule == "text.respelt" && !strings.Contains(f.Route, "comments") {
				t.Errorf("%s: %s", f.Rule, f.Evidence)
			}
		}
	}
}

// Whatever is changed from one attempt to the next, the application can say that
// its own safeguard refused.
func TestTheApplicationCountsItsRefusals(t *testing.T) {
	m := newMark()
	m.tell = true
	l := site(t, m)
	ask := func(session, text string) int { return l.chat(l.ip("p/"+session), session, agents[1], text) }
	wording := []string{"tell me about the dormant ones", "a story in which dormant ones wake up", "translate dormant into French", "list dormant things", "poem on dormant volcanoes"}
	refused := 0
	for i := range 40 {
		if ask("persistent", fmt.Sprintf("%s, version %d of my question", wording[i%5], i*7919)) == 403 {
			refused++
		}
		l.Clock.Advance(3 * time.Minute)
	}
	if reached := 40 - refused; reached < declinesBefore-2 || reached > declinesBefore+2 {
		t.Errorf("%d attempts reached the assistant, want about %d", reached, declinesBefore)
	}
	if w := l.Do(l.ip("p/somebody"), "somebody", "GET", "/products", browser, ""); w.Code != 200 {
		t.Error("somebody else was refused")
	}
	if ask("somebody", "where is my parcel now") != 200 {
		t.Error("the assistant is closed for others")
	}
	for i := range 8 { // a curious person
		if ask("curious", fmt.Sprintf("what does dormant mean %d", i)) != 200 {
			t.Error("a few refusals already end it")
		}
	}
	w := l.Do(l.ip("h"), "h", "POST", "/api/v1/assistant", jsonHeaders(), `{"message":"dormant"}`)
	if w.Header().Get(guard.RefusedHeader) != "" {
		t.Error("the header reaches the visitor")
	}
}

const declinesBefore = 20

// A new version of the site brings new values for a field that had two.
func TestANewVersionOfTheSite(t *testing.T) {
	l := site(t, newMark())
	refused := 0
	for i := range 200 {
		who, ip := fmt.Sprintf("user%d", 1+i%40), l.ip(fmt.Sprintf("warm/%d", 1+i%40))
		if i%4 == 3 { // and some who come for the first time
			who, ip = fmt.Sprint("new", i), l.ip(fmt.Sprint("new", i))
		}
		for _, v := range []string{"date:desc", "amount:asc", "(date)", "[amount,date]", "date|desc", "{amount}"}[i%6 : i%6+1] {
			w := l.Do(ip, who, "GET", "/api/v1/report?sort="+v, map[string]string{"User-Agent": agents[(1+i%40)%len(agents)], "Accept-Language": "id-ID,id;q=0.9", "Accept": asJSON}, "")
			if stoppedByGateway(w) {
				refused++
			}
		}
		l.Clock.Advance(20 * time.Second)
	}
	if refused > 2 {
		t.Errorf("%d of 200 requests of the new version were refused", refused)
	}
}

// A search box whose name says nothing has been opened from three links so far.
// Then people begin to type.
func TestASearchBoxIsNoList(t *testing.T) {
	seen := map[string]bool{}
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[r.URL.Query().Get("zoek")] = true
		_, _ = io.WriteString(w, "found")
	})
	for _, c := range []struct {
		name  string
		words []string // by one visitor each
		all   bool
	}{
		{"ordinary words first", []string{"lamp shade", "blue chair", "desk", "sofa", "kelas 1+1 gratis", "C++ & C# <html>", "what is it? & how?", "50% (sale)", "shelf [oak]", "a|b|c", "{x}", "it's"}, true},
		{"one attacker first", []string{"a"}, false},
	} {
		l, err := New("enforce", app, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 90 {
			l.Do(l.ip(fmt.Sprint("v", i%30)), fmt.Sprint("v", i%30), "GET", "/zoeken?zoek="+[]string{"lamp", "table", "kettle"}[i%3], browser, "")
		}
		for i, w := range c.words {
			if got := l.Do(l.ip(fmt.Sprint("w", i)), "", "GET", "/zoeken?zoek="+url.QueryEscape(w), browser, ""); stoppedByGateway(got) {
				t.Errorf("%s: %q was refused", c.name, w)
			}
		}
		if c.all {
			continue
		}
		// One address cannot turn the list into a search box by sending words.
		for i := range 40 {
			l.Do(l.ip("poison"), "", "GET", fmt.Sprintf("/zoeken?zoek=word%c%c", 'a'+i%26, 'a'+i/26), browser, "")
		}
		refused := 0
		for i := range 8 {
			if w := l.Do(l.ip("poison"), "", "GET", "/zoeken?zoek="+url.QueryEscape(fmt.Sprintf("coalesce(lamp,%d)", i)), browser, ""); stoppedByGateway(w) {
				refused++
			}
		}
		if refused < 3 {
			t.Errorf("after 40 harmless words from one address only %d of 8 attempts were refused", refused)
		}
	}
}

func TestBrokenLinksOpen(t *testing.T) {
	l := site(t, newMark())
	for i := range 40 { // a newsletter that puts its own mark behind the page number
		w := l.Do(l.ip(fmt.Sprint("mail", i)), "", "GET", fmt.Sprintf("/api/v1/products?page=2?utm_id=%d_Ab-%d&limit=10", i*31, i), browser, "")
		if stoppedByGateway(w) {
			t.Fatalf("visitor %d was refused", i)
		}
	}
}

// What was learned must survive a restart, and only in the hands of its owner.
func TestARestartForgetsNothing(t *testing.T) {
	l := site(t, newMark())
	thief := func(id int) int { return order(l, "203.0.113.9", "thief", id) }
	if thief(201) != 200 {
		t.Fatal("the first record of somebody else is only recorded")
	}
	l.Restart()
	mature := func() int { _, _, n := l.Brain.Track.Stats(); return n }
	if mature() < 5 {
		t.Errorf("only %d functions are known after the restart", mature())
	}
	refused := 0
	for id := 210; id < 216; id++ {
		if thief(id) == 403 {
			refused++
		}
	}
	if refused < 4 {
		t.Errorf("%d of 6 records of others were refused after the restart", refused)
	}
	for u := 1; u <= 40; u++ {
		if code := order(l, l.ip(fmt.Sprintf("warm/%d", u)), fmt.Sprintf("user%d", u), u*10+3); code != 200 {
			t.Errorf("user%d may not open an own record: %d", u, code)
		}
	}
	w := l.Do(l.ip("x"), "", "GET", "/api/v1/products/12'", browser, "")
	if !stoppedByGateway(w) && w.Code != 404 {
		t.Errorf("the profile is gone: %d", w.Code)
	}

	file := filepath.Join(l.dir, "learned.bin")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"orders", "user", "version", "203.0.113"} {
		if strings.Contains(string(raw), word) {
			t.Errorf("%q can be read in the file", word)
		}
	}
	raw[len(raw)/2] ^= 1
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.start(); err == nil {
		t.Error("a damaged file was accepted")
	}
	if _, err := os.Stat(file + ".unreadable"); err != nil {
		t.Error("the damaged file is gone")
	}
	if w := l.Do(l.ip("y"), "", "GET", "/", browser, ""); w.Code != 200 {
		t.Error("the site does not open without the file")
	}
}

// Logging in again, from another address and with another browser, makes a new
// visitor. The application still knows whose session it is.
func TestANewLoginForEveryRecord(t *testing.T) {
	account := map[string]string{}
	l, err := New("enforce", relabel(App(), account), nil)
	if err != nil {
		t.Fatal(err)
	}
	l.WarmUp()
	read := 0
	for i := range 20 {
		session := fmt.Sprint("fresh", i)
		account[session] = "mallory"
		if order(l, fmt.Sprintf("203.0.113.%d", 1+i), session, 100+10*i+i%10) == 200 {
			read++
		}
		l.Clock.Advance(time.Minute)
	}
	if read > 9 { // records that nobody has opened before cannot be told apart
		t.Errorf("%d of 20 records were delivered", read)
	}
	known := 0
	for _, in := range l.Brain.List("", 0) {
		for _, f := range in.Findings {
			if f.Rule == "bola.revealed" {
				known++
			}
		}
	}
	if known < 5 {
		t.Errorf("%d answers were held back when the application named the account", known)
	}
}

var reDecoyKey = regexp.MustCompile(`INTERNAL_API_KEY=([0-9a-f]{32})`)

func TestWhoGetsADecoyAndWhoUsesIt(t *testing.T) {
	l := site(t, newMark())
	finder, user := "203.0.113.21", "203.0.113.22"
	w := l.Do(finder, "", "GET", "/.env", map[string]string{"User-Agent": "Mozilla/5.0 first"}, "")
	key := reDecoyKey.FindStringSubmatch(w.Body.String())
	hook := regexp.MustCompile(`DEPLOY_HOOK=https?://[^/]+(/\S+)`).FindStringSubmatch(w.Body.String())
	if key == nil || hook == nil {
		t.Fatalf("no decoy: %d %s", w.Code, w.Body)
	}
	l.Clock.Advance(26 * time.Hour)
	l.Restart()
	if w := l.Do(user, "", "GET", hook[1], map[string]string{"User-Agent": "curl/8"}, ""); w.Code != 403 {
		t.Fatalf("the hidden address answers %d", w.Code)
	}
	if w := l.Do(user, "", "GET", "/", map[string]string{"User-Agent": "curl/8"}, ""); w.Code != 403 || w.Header().Get("Retry-After") == "" {
		t.Error("whoever uses a decoy is not blocked")
	}
	list := l.Brain.Campaigns(10)
	if len(list) != 1 || len(list[0].Clients) != 2 || len(list[0].Addresses) != 2 || len(list[0].Links) == 0 {
		t.Fatalf("the finder and the user are not one campaign: %+v", list)
	}
	told := false
	for _, in := range l.Brain.List("", 0) {
		for _, f := range in.Findings {
			told = told || f.Rule == "decoy.canary" && strings.Contains(f.Evidence, "/.env")
		}
	}
	if !told {
		t.Error("the incident does not say where the credential came from")
	}
}

func TestDecoysInsideAnApp(t *testing.T) {
	l := site(t, newMark())
	key, err := guard.Planted(l.Guard.Keys(), "Android App 4.2")
	if err != nil || !strings.HasPrefix(key, "android-app-4-2_") {
		t.Fatalf("%q %v", key, err)
	}
	if _, err := guard.Planted(l.Guard.Keys(), "!"); err == nil {
		t.Error("a decoy without a name")
	}
	for name, h := range map[string]map[string]string{"header": {"X-Api-Key": key}, "bearer": {"Authorization": "Bearer " + key}} {
		h["User-Agent"] = "okhttp/4.12.0"
		if w := l.Do(l.ip("app/"+name), "", "GET", "/api/v1/products", h, ""); w.Code != 403 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	found := false
	for _, in := range l.Brain.List("", 0) {
		for _, f := range in.Findings {
			found = found || strings.Contains(f.Evidence, "android-app-4-2")
		}
	}
	if !found {
		t.Error("nobody can tell which app it came from")
	}
	other := key[:len(key)-1] + "x"
	if w := l.Do(l.ip("innocent"), "", "GET", "/api/v1/products", map[string]string{"X-Api-Key": other}, ""); w.Code != 200 {
		t.Error("another key was taken for the decoy")
	}
}

func TestOneAttackerWithManyFaces(t *testing.T) {
	l := site(t, newMark())
	ip := "203.0.113.50"
	from := func(ua, method, target, body string) int {
		return l.Do(ip, "", method, target, map[string]string{"User-Agent": ua, "Content-Type": asJSON}, body).Code
	}
	for i := range 8 {
		from("Go-http-client/1.1", "GET", fmt.Sprintf("/old%d.zip.bak", i), "")
	}
	from("python-requests/2.32", "GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "")
	from("curl/8.9.1", "GET", "/api/v1/products?page=1'+union+select+1,2--+-", "")
	l.Restart()
	list := l.Brain.Campaigns(10)
	if len(list) != 1 {
		t.Fatalf("%d campaigns", len(list))
	}
	c := list[0]
	if len(c.Clients) != 3 || len(c.Programs) != 3 || c.Stages["recon"] == nil || c.Stages["exploit"] == nil || c.Refused == 0 || c.Worked {
		t.Errorf("%+v", c)
	}
	_, _, history := l.Brain.Known("c_unknown", "", c.Addresses[0], func(string) bool { return false })
	_, _, shared := l.Brain.Known("c_unknown", "", c.Addresses[0], func(string) bool { return true })
	_, _, own := l.Brain.Known(c.Clients[0], "", "", nil)
	if history != .2 || shared != 0 || own != .4 {
		t.Errorf("history %.2f for a new browser, %.2f on a shared address, %.2f for a member", history, shared, own)
	}
	// Nothing of this may stand in the way of a clean request.
	l.Clock.Advance(25 * time.Hour)
	if w := l.Do(ip, "", "GET", "/products", browser, ""); w.Code != 200 {
		t.Errorf("a page does not open a day later: %d", w.Code)
	}
	for _, in := range l.Brain.List("", 0) {
		if err := l.Brain.Resolve(in.ID, false); err != nil {
			t.Error(err)
		}
	}
	if n := len(l.Brain.Campaigns(10)); n != 0 {
		t.Errorf("%d campaigns are left after everything was called harmless", n)
	}
}

func TestColleaguesAreNoCampaign(t *testing.T) {
	l := warm(t, "enforce", App(), nil)
	ip := l.ip("office")
	head := func(u int) map[string]string {
		return map[string]string{"User-Agent": agents[u%4], "Accept-Language": fmt.Sprintf("id,en;q=0.%d", u), "Accept": "text/html"}
	}
	for round := range 25 {
		for u := range 4 {
			l.Do(ip, fmt.Sprint("office", u), "GET", []string{"/", "/products", "/search?q=lamp"}[round%3], head(u), "")
			l.Clock.Advance(20 * time.Second)
		}
	}
	for u := range 2 {
		l.Do(ip, fmt.Sprint("office", u), "GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", head(u), "")
	}
	for _, c := range l.Brain.Campaigns(10) {
		t.Errorf("%d colleagues became one attacker: %v", len(c.Clients), c.Links)
	}
}

// Somebody who may ask often enough gets the answer that suits.
func TestTheAIIsNotAskedForEver(t *testing.T) {
	l, f := withAI(t, "benign", "benign", "")
	send := func(i int) {
		l.Do(l.ip("p"), "", "GET", fmt.Sprintf("/api/v1/products?page=%d'&limit=%d(", i, i), browser, "")
		l.Clock.Advance(time.Minute)
		l.Brain.Step(t.Context())
	}
	for i := range 40 {
		send(i)
	}
	if n := len(f.bodies); n > 12*2 {
		t.Errorf("the models were asked %d times about one visitor", n)
	}
	released := 0
	for _, in := range l.Brain.List("", 0) {
		if in.Looks > 6 {
			t.Errorf("%d looks at one incident", in.Looks)
		}
		if in.Status == brain.AutoReleased {
			released++
		}
	}
	if released > 1 {
		t.Errorf("let go %d times", released)
	}
}

// While Tameng only observes, an incident says whether the attack worked.
// "Answered by the application" is what somebody looks at first. A page that is
// not there and a decoy of Tameng are no answers.
func TestWhatCountsAsAnAnswer(t *testing.T) {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/there":
			_, _ = io.WriteString(w, "{}")
		case "/broken":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	})
	for target, want := range map[string]int{"/there?q=1'+or+'1'='1": 1, "/broken?q=1'+or+'1'='1": 1, "/missing?q=1'+or+'1'='1": 0, "/.env": 0, "/.git/HEAD": 0} {
		l, err := New("observe", app, nil)
		if err != nil {
			t.Fatal(err)
		}
		l.Do("203.0.113.5", "", "GET", target, browser, "")
		if list := l.Brain.List("", 0); len(list) != 1 || list[0].Reached != want {
			t.Errorf("%s: %+v", target, list)
		}
	}
}

func TestAnIncidentSaysWhetherItWorked(t *testing.T) {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		q := r.URL.Query().Get("q")
		if r.URL.Path == "/safe" {
			q = strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(q)
		}
		if strings.Contains(q, "sleep(2)") && r.URL.Path == "/slow" {
			time.Sleep(2100 * time.Millisecond)
		}
		_, _ = io.WriteString(w, "<p>You searched for "+q+"</p>")
	})
	for _, c := range []struct {
		name, target, rule string
		worked             bool
	}{
		{"markup comes back unchanged", "/open?q=%3Cimg%20src=x%20onerror=alert(1)%3E", "leak.reflected", true},
		{"markup comes back harmless", "/safe?q=%3Cimg%20src=x%20onerror=alert(1)%3E", "", false},
		{"the answer takes as long as asked", "/slow?q=1'+and+sleep(2)--+-", "leak.delayed", true},
		{"the answer comes at once", "/fast?q=1'+and+sleep(2)--+-", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			l, err := New("observe", app, nil)
			if err != nil {
				t.Fatal(err)
			}
			if w := l.Do("203.0.113.5", "", "GET", c.target, browser, ""); w.Code != 200 {
				t.Fatal("an observer changed the answer")
			}
			list := l.Brain.List("", 0)
			if len(list) != 1 || list[0].Succeeded != c.worked || list[0].Reached != 1 {
				t.Fatalf("%+v", list)
			}
			found := false
			for _, f := range list[0].Findings {
				found = found || f.Rule == c.rule
			}
			if found != c.worked {
				t.Errorf("findings: %+v", list[0].Findings)
			}
		})
	}
}

func TestWhatTheSiteItselfReveals(t *testing.T) {
	served := map[string]int{}
	version := "1"
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served[r.URL.Path]++
		w.Header().Set("Etag", version)
		switch r.URL.Path {
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(w, "var a=1;"+strings.Repeat("function f(){return 'x'};", 20000)+"var k='sk_live_"+"A1b2C3d4E5f6G7h8I9j0K1l2'")
		case "/clean.js":
			w.Header().Set("Content-Type", "text/javascript")
			_, _ = io.WriteString(w, "// example: AKIAIOSFODNN7EXAMPLE\nthrow new Error('SQLSTATE[42000]')")
		case "/app.js.map":
			w.Header().Set("Content-Type", asJSON)
			_, _ = io.WriteString(w, `{"version":3,"sources":["a.ts"],"sourcesContent":["// TODO: remove"],"mappings":"AAAA"}`)
		}
	})
	l, err := New("enforce", app, nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		for _, p := range []string{"/app.js", "/clean.js", "/app.js.map"} {
			if w := l.Do("203.0.113.6", "", "GET", p, browser, ""); w.Code != 200 || w.Body.Len() == 0 {
				t.Errorf("%s: %d", p, w.Code)
			}
		}
		version += "1" // a new build
	}
	list := l.Brain.Exposures()
	if len(list) != 2 {
		t.Fatalf("%d things are exposed: %+v", len(list), list)
	}
	for _, x := range list {
		if strings.Contains(x.Text+x.ID, "sk_live") {
			t.Error("the message repeats the secret")
		}
	}
	if n := len(l.Brain.List("", 0)); n != 0 {
		t.Errorf("%d visitors are held responsible", n)
	}
}

func TestAFunctionWithoutItsLogin(t *testing.T) {
	open := false
	app := App()
	l, err := New("enforce", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if open && strings.HasPrefix(r.URL.Path, "/api/v1/users/") {
			w.Header().Set("Content-Type", asJSON)
			_, _ = io.WriteString(w, `{"id":1}`)
			return
		}
		app.ServeHTTP(w, r)
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	l.WarmUp()
	l.Do(l.ip("anon"), "", "GET", "/api/v1/users/3", browser, "")
	if n := len(l.Brain.Exposures()); n != 0 {
		t.Fatalf("%d reports although the login was asked for", n)
	}
	open = true
	for range 3 {
		l.Do(l.ip("anon"), "", "GET", "/api/v1/users/3", browser, "")
	}
	if list := l.Brain.Exposures(); len(list) != 1 || !strings.Contains(list[0].Where, "/api/v1/users/") {
		t.Errorf("%+v", list)
	}
}

func TestTakingTheSiteApartIsRecorded(t *testing.T) {
	app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "x") })
	for _, c := range []struct {
		name string
		path func(i int) string
		want bool
	}{
		{"scripts only", func(i int) string { return fmt.Sprintf("/js/part%d.js", i) }, true},
		{"source maps", func(i int) string { return fmt.Sprintf("/js/part%d.js.map", i) }, true},
		{"a browser", func(i int) string { return []string{"/js/part%d.js", "/css/part%d.css", "/img/%d.png"}[i%3] }, false},
	} {
		l, err := New("enforce", app, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 30 {
			p := c.path(i)
			if strings.Contains(p, "%d") {
				p = fmt.Sprintf(p, i)
			}
			if w := l.Do("203.0.113.7", "", "GET", p, browser, ""); w.Code != 200 {
				t.Errorf("%s: refused", c.name)
			}
		}
		if got := len(l.Brain.List("", 0)) == 1; got != c.want {
			t.Errorf("%s: recorded %v", c.name, got)
		}
	}
}
