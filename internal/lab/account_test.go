package lab

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/brain"
)

// relabel lets a test use session values that change while the account stays the
// same, as real cookies do.
func relabel(next http.Handler, accounts map[string]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("session"); err == nil && accounts[c.Value] != "" {
			r.Header.Set("Cookie", "session="+accounts[c.Value])
		}
		next.ServeHTTP(w, r)
	})
}

func TestLoggingInAgainKeepsYourOwnRecords(t *testing.T) {
	t.Parallel()
	l := warm(t, "enforce", relabel(App(), map[string]string{"new-session": "user5"}), nil)
	l.Clock.Advance(24 * time.Hour)
	for _, p := range []string{"50", "51", "52", "53", "54"} {
		if w := l.Do("203.0.113.120", "new-session", "GET", "/api/v1/orders/"+p, browser, ""); w.Code != 200 {
			t.Fatalf("own order %s refused after logging in again: %d", p, w.Code)
		}
	}
}

// Without the account header or a token subject the gateway cannot know whether
// a new session is the same person, so it may only take note.
func TestUnknownAccountsAreOnlyObserved(t *testing.T) {
	t.Parallel()
	l := warm(t, "enforce", silentApp(), nil)
	for i := 50; i < 60; i++ {
		if w := l.Do("203.0.113.121", "user9", "GET", "/api/v1/orders/"+strconv.Itoa(i), browser, ""); w.Code != 200 {
			t.Fatalf("refused without knowing the account: %d", w.Code)
		}
	}
	if len(l.Brain.List("", 0)) == 0 {
		t.Fatal("not recorded at all")
	}
}

// Changing the session value on every request must not reset the count.
func TestRotatingSessionsDoNotHideAccessToOthersRecords(t *testing.T) {
	t.Parallel()
	accounts := map[string]string{}
	for i := range 8 {
		accounts["rotate-"+strconv.Itoa(i)] = "user9"
	}
	count := func(session func(int) string) (refused int) {
		l := warm(t, "enforce", relabel(App(), accounts), nil)
		for i := range 8 {
			if l.Do("203.0.113.122", session(i), "GET", "/api/v1/orders/"+strconv.Itoa(50+i), browser, "").Code == 403 {
				refused++
			}
		}
		return refused
	}
	steady := count(func(int) string { return "user9" })
	rotating := count(func(i int) string { return "rotate-" + strconv.Itoa(i) })
	if steady < 5 || rotating < steady-1 {
		t.Fatalf("steady session refused %d times, rotating session %d times", steady, rotating)
	}
}

func TestSupportStaffCanBePermitted(t *testing.T) {
	t.Parallel()
	l := warm(t, "enforce", App(), nil)
	open := func(session, ip string, ids ...int) (refused int) {
		for _, id := range ids {
			if l.Do(ip, session, "GET", "/api/v1/orders/"+strconv.Itoa(id), browser, "").Code == 403 {
				refused++
			}
			l.Clock.Advance(3 * time.Minute)
		}
		return refused
	}
	if open("staff", "203.0.113.123", 50, 61, 72, 83) == 0 {
		t.Fatal("access to other accounts' records was not stopped")
	}
	if err := l.Brain.Resolve(l.Brain.List(brain.Open, 1)[0].ID, false); err != nil {
		t.Fatal(err)
	}
	if n := open("staff", "203.0.113.123", 90, 101, 112, 123, 134, 145, 156, 167); n != 0 {
		t.Fatalf("permitted staff were refused %d times", n)
	}
	// The permission belongs to one account and does not open the route.
	if open("user9", "203.0.113.124", 50, 61, 72, 83) == 0 {
		t.Fatal("the staff permission let someone else in")
	}
	for k := range l.Brain.Track.Staff() {
		l.Brain.Track.Revoke(k)
	}
	if open("staff", "203.0.113.123", 200, 211, 222, 233) == 0 {
		t.Fatal("a withdrawn permission still works")
	}
}

func TestAccountHeaderNeverReachesTheVisitor(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"observe", "enforce"} {
		l, err := New(mode, App(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if w := l.Do("203.0.113.125", "user9", "GET", "/products", browser, ""); w.Code != 200 || w.Header().Get("X-Tameng-Account") != "" {
			t.Fatalf("%s: %d %v", mode, w.Code, w.Header())
		}
	}
}

// One attacker behind a mobile carrier's shared address must not lock out the
// carrier's other customers, whether they are regulars or new.
func TestSharedAddressSurvivesAnAttackerWhoChangesBrowser(t *testing.T) {
	t.Parallel()
	l := warm(t, "enforce", App(), nil)
	const shared = "203.0.113.130"
	regular := func(i int) map[string]string {
		return map[string]string{"User-Agent": agents[i], "Accept-Language": "id-ID", "Accept": "text/html"}
	}
	for range 25 {
		for i := range 3 {
			for _, p := range []string{"/", "/products"} {
				l.Do(shared, "", "GET", p, regular(i), "")
			}
		}
		l.Clock.Advance(time.Minute)
	}
	stopped := 0
	for i := range 60 {
		h := map[string]string{"User-Agent": "attacker " + strconv.Itoa(i/6)}
		path := "/hidden-" + strconv.Itoa(i) + "x"
		if i%6 > 2 {
			path = probe
		}
		if l.Do(shared, "", "GET", path, h, "").Code == 403 {
			stopped++
		}
	}
	if stopped < 25 {
		t.Errorf("only %d attack requests were refused", stopped)
	}
	for i := range 3 {
		if w := l.Do(shared, "", "GET", "/products", regular(i), ""); w.Code != 200 {
			t.Errorf("established user %d was refused too: %d", i, w.Code)
		}
	}
	for i := range 5 {
		if w := l.Do(shared, "", "GET", "/products", map[string]string{"User-Agent": "Mozilla/5.0 newcomer " + strconv.Itoa(i), "Accept-Language": "id-ID"}, ""); w.Code != 200 {
			t.Errorf("new visitor %d was refused too: %d", i, w.Code)
		}
	}
}

func order(l *Lab, ip, session string, id int) int {
	return l.Do(ip, session, "GET", "/api/v1/orders/"+strconv.Itoa(id), browser, "").Code
}

// Whoever reads a record first counts as its owner. An attacker who reaches a
// record before the real owner must not lock the owner out.
func TestAttackerDoesNotBecomeTheOwner(t *testing.T) {
	t.Parallel()
	l := warm(t, "enforce", App(), nil)
	for range 2 {
		order(l, "203.0.113.130", "user70", 700)
		order(l, "203.0.113.130", "user70", 701)
		l.Clock.Advance(time.Hour)
	}
	refused := 0
	for _, id := range []int{702, 703, 704, 700, 701} { // the first three were never seen before
		if order(l, "203.0.113.131", "user61", id) == 403 {
			refused++
		}
		l.Clock.Advance(time.Minute)
	}
	if refused == 0 {
		t.Fatal("the attacker was not refused")
	}
	incidents := len(l.Brain.List("", 0))
	for _, id := range []int{702, 703, 704, 700} {
		if c := order(l, "203.0.113.130", "user70", id); c != 200 {
			t.Errorf("the owner of %d got %d", id, c)
		}
		l.Clock.Advance(time.Minute)
	}
	if n := len(l.Brain.List("", 0)); n != incidents {
		t.Errorf("the owner caused %d incidents", n-incidents)
	}
	order(l, "203.0.113.132", "user62", 720) // its own record; now the account is known
	if order(l, "203.0.113.132", "user62", 702); len(l.Brain.List("", 0)) == incidents {
		t.Error("the record is not protected after its owner has been seen")
	}
}

// Somebody who collects everything while Tameng is still learning.
func TestCollectorDoesNotOwnEverything(t *testing.T) {
	t.Parallel()
	l, err := New("enforce", App(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for id := 1; id < 420; id++ {
		order(l, "203.0.113.133", "user61", id)
		l.Clock.Advance(20 * time.Second)
	}
	l.Clock.Advance(24 * time.Hour)
	l.WarmUp() // forty owners read their own records
	for u := 1; u <= 40; u++ {
		for id := u * 10; id < u*10+10; id++ {
			if c := order(l, l.ip("warm/"+strconv.Itoa(u)), "user"+strconv.Itoa(u), id); c != 200 {
				t.Fatalf("user %d got %d for the own record %d", u, c, id)
			}
		}
	}
	for _, i := range l.Brain.List("", 0) {
		if i.Method == "bola" && i.Trusted {
			t.Errorf("an owner was suspected: %+v", i.Findings)
		}
	}
	refused := 0
	for id := 50; id < 56; id++ {
		if order(l, "203.0.113.134", "user62", id) == 403 {
			refused++
		}
	}
	if refused < 4 {
		t.Errorf("records are no longer protected: %d of 6 refused", refused)
	}
}
