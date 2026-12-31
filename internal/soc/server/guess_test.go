package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- RFC 6238
	"database/sql"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// proxied starts a server behind a trusted proxy on this machine, so that a
// test can speak for many client addresses.
func proxied(t testing.TB) *site {
	return start(t, func(c *Config) { c.TrustedProxies = []string{"127.0.0.1"} })
}

type answerOf struct {
	status int
	code   string
	took   time.Duration
}

func (x *site) tryLogin(from, name, pass string, code ...string) answerOf {
	b, _ := json.Marshal(map[string]string{"name": name, "password": pass, "code": strings.Join(code, "")})
	r, _ := http.NewRequestWithContext(context.Background(), "POST", x.url+"/api/v1/login", strings.NewReader(string(b)))
	r.Header.Set("X-Tameng", "1")
	r.Header.Set("X-Forwarded-For", from)
	began := time.Now()
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		return answerOf{0, err.Error(), time.Since(began)}
	}
	defer res.Body.Close()
	var e struct{ Error struct{ Code string } }
	_ = json.NewDecoder(res.Body).Decode(&e)
	return answerOf{res.StatusCode, e.Error.Code, time.Since(began)}
}

const home, stranger = "192.0.2.10", "203.0.113.9"

func TestAStrangerCannotLockAnAccount(t *testing.T) {
	t.Parallel()
	x := proxied(t)
	x.admin()
	if a := x.tryLogin(home, "admin", password+" 2"); a.status != 200 {
		t.Fatalf("%+v", a)
	}
	for i := range 5 {
		if a := x.tryLogin(stranger, "admin", "wrong"); a.status != 401 {
			t.Fatalf("attempt %d: %+v", i, a)
		}
	}
	if a := x.tryLogin(stranger, "ADMIN", password+" 2"); a.status != 429 {
		t.Errorf("the stranger may go on: %+v", a)
	}
	if a := x.tryLogin("198.51.100.1", "admin", password+" 2"); a.status != 200 {
		t.Errorf("the owner from a new place: %+v", a)
	}
	// Now from many addresses. The name is closed for strangers, not for the owner.
	refused := 0
	for i := range 40 {
		if a := x.tryLogin(fmt.Sprintf("203.0.113.%d", 20+i), "admin", "wrong"); a.status == 429 {
			refused++
		}
	}
	if refused < 5 {
		t.Errorf("only %d of 40 addresses were turned away", refused)
	}
	if a := x.tryLogin(home, "admin", password+" 2"); a.status != 200 {
		t.Errorf("the owner from the usual place: %+v", a)
	}
}

func TestTheSecondFactorOpensACrowdedName(t *testing.T) {
	t.Parallel()
	x := proxied(t)
	admin := x.admin()
	freshCode()
	var out struct{ Secret string }
	admin.must("POST", "/me/totp", nil, &out)
	code := func(off int64) string {
		key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(out.Secret)
		h := hmac.New(sha1.New, key)
		_ = binary.Write(h, binary.BigEndian, time.Now().Unix()/30+off)
		s := h.Sum(nil)
		return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(s[s[19]&15:])&0x7fffffff)%1_000_000)
	}
	admin.must("PUT", "/me/totp", map[string]string{"secret": out.Secret, "code": code(-1), "password": password + " 2"}, nil)
	for i := range 40 {
		x.tryLogin(fmt.Sprintf("203.0.113.%d", 20+i), "admin", "wrong", "000000")
	}
	if a := x.tryLogin("198.51.100.1", "admin", password+" 2", "000000"); a.status != 429 {
		t.Errorf("a wrong code: %+v", a)
	}
	if a := x.tryLogin("198.51.100.2", "admin", "wrong", code(0)); a.status != 401 || a.code != "wrong" {
		t.Errorf("a right code with a wrong password: %+v", a)
	}
	if a := x.tryLogin("198.51.100.3", "admin", password+" 2", code(0)); a.status != 200 {
		t.Errorf("the owner on a journey: %+v", a)
	}
}

func TestAnswersDoNotTellWhichNamesExist(t *testing.T) {
	t.Parallel()
	x := proxied(t)
	x.admin()
	see := func(name, net string) (out []string) {
		for i := range 45 { // seven from one address, then one each
			a := x.tryLogin(fmt.Sprintf("%s.%d", net, max(1, i-5)), name, "wrong")
			out = append(out, fmt.Sprintf("%d %s", a.status, a.code))
		}
		return
	}
	known, unknown := see("admin", "203.0.113"), see("nobody-here", "198.51.100")
	if !slices.Equal(known, unknown) {
		t.Errorf("known   %v\nunknown %v", known, unknown)
	}
	if known[4] != "401 wrong" || known[5] != "429 locked" || known[44] != "429 locked" {
		t.Errorf("%v", known)
	}
}

// Sixty requests a second from 400 addresses, each within its limit, fill the
// places for checking passwords. Whoever has been here before gets in.
func TestAFloodOfLoginsLeavesAPlace(t *testing.T) {
	// Here the cost of a password matters, so it takes as long as in real life,
	// about 80 ms, also under the race detector: two at once make 25 a second.
	began := time.Now()
	if _, err := core.HashPasswordWith("x", []byte("salt-salt-salt-0"), 20_000); err != nil {
		t.Fatal(err)
	}
	real := int(20_000 * (80 * time.Millisecond) / time.Since(began))
	defer core.TestingRounds(real)()
	x := proxied(t)
	admin := x.admin()
	if a := x.tryLogin(home, "admin", password+" 2"); a.status != 200 {
		t.Fatalf("%+v", a)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Go(func() {
		tick := time.NewTicker(time.Second / 60)
		defer tick.Stop()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-tick.C:
				wg.Go(func() { x.tryLogin(fmt.Sprintf("2001:db8:0:%x::1", i%400), fmt.Sprint("nobody", i), "wrong") })
			}
		}
	})
	time.Sleep(3 * time.Second)
	limit := 3 * time.Second
	for range 4 {
		if a := x.tryLogin(home, "admin", password+" 2"); a.status != 200 || a.took > limit {
			t.Errorf("a person from a known place: %+v", a)
		}
	}
	close(stop)
	wg.Wait()
	var log listOf[store.Entry]
	admin.must("GET", "/audit?action=login.failed", nil, &log)
	if log.Total > 80 {
		t.Errorf("the flood wrote %d entries into the audit log", log.Total)
	}
	var chk struct{ Intact bool }
	if admin.must("GET", "/audit/check", nil, &chk); !chk.Intact {
		t.Error("the audit log is broken")
	}
}

// exec changes the database behind the back of the server, to let time pass.
func (x *site) exec(path, q string) {
	x.t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)")
	if err != nil {
		x.t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(q); err != nil {
		x.t.Fatal(err)
	}
}
