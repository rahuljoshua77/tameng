package api

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

const (
	sessionLife = 12 * time.Hour
	sessionIdle = 2 * time.Hour
	iterations  = 600_000 // what OWASP recommends for PBKDF2 with SHA-256
	minPassword = 12
)

// HashPassword prepares a password for the database.
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return hashWith(password, salt, iterations)
}

func hashWith(password string, salt []byte, n int) (string, error) {
	k, err := pbkdf2.Key(sha256.New, password, salt, n, 32)
	if err != nil {
		return "", err
	}
	e := base64.RawStdEncoding
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", n, e.EncodeToString(salt), e.EncodeToString(k)), nil
}

func checkPassword(stored, password string) bool {
	p := strings.Split(stored, "$")
	if len(p) != 4 || p[0] != "pbkdf2-sha256" {
		return false
	}
	n, err := strconv.Atoi(p[1])
	salt, err2 := base64.RawStdEncoding.DecodeString(p[2])
	if err != nil || err2 != nil || n < 1 || n > 10_000_000 {
		return false
	}
	have, err := hashWith(password, salt, n)
	return err == nil && subtle.ConstantTimeCompare([]byte(have), []byte(stored)) == 1
}

// GoodPassword says what is wrong with a new password. Length counts for more
// than the kinds of characters.
func GoodPassword(name, p string) error {
	switch {
	case len(p) < minPassword:
		return invalid("a password needs at least %d characters", minPassword)
	case len(p) > 256:
		return invalid("a password may have 256 characters at most")
	case strings.Contains(strings.ToLower(p), strings.ToLower(name)):
		return invalid("the password must not contain the user name")
	}
	kinds := map[rune]bool{}
	for _, r := range p {
		kinds[r] = true
	}
	if len(kinds) < 6 {
		return invalid("the password repeats too few characters")
	}
	return nil
}

var reName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$`)

type loginIn struct {
	Name     string `json:"name"`
	Password string `json:"password"`
	Code     string `json:"code,omitempty"`
}

// dummy makes a wrong name take as long as a wrong password.
var dummy = sync.OnceValue(func() string { h, _ := HashPassword("nobody has this password"); return h })

func (c *call) login() (any, error) {
	in, err := read[loginIn](c)
	if err != nil {
		return nil, err
	}
	if c.r.Header.Get("X-Tameng") == "" || !sameSite(c.r) {
		return nil, fail(403, "csrf", "the request did not come from the dashboard")
	}
	if !c.a.logins.allow(neighbours(c.who.IP), time.Now()) {
		c.w.Header().Set("Retry-After", "60")
		return nil, fail(429, "too_many_requests", "too many attempts from this address, wait a minute")
	}
	free, err := c.admit(in, time.Now())
	if err != nil {
		return nil, err
	}
	defer free()
	wrong := func(u *store.User, why string) (any, error) {
		c.who.Name = event.Clip(in.Name, 64)
		c.a.guesses.failed(in.Name, c.who.IP, time.Now())
		if u != nil {
			if err := c.a.Store.LoginFailed(c.ctx, u.ID); err != nil {
				return nil, err
			}
		}
		if err := c.auditFailure(why); err != nil {
			return nil, err
		}
		return nil, fail(401, "wrong", "the name, the password or the code is wrong")
	}
	u, err := c.a.Store.UserByName(c.ctx, in.Name)
	if errors.Is(err, store.ErrNotFound) {
		checkPassword(dummy(), in.Password)
		return wrong(nil, "unknown user")
	} else if err != nil {
		return nil, err
	}
	if !checkPassword(u.Password, in.Password) {
		return wrong(&u, "wrong password")
	}
	if u.Disabled {
		return wrong(nil, "disabled user")
	}
	if u.HasTOTP {
		if in.Code == "" {
			return nil, fail(401, "code", "enter the code of your authenticator app")
		}
		secret, err := c.a.Store.Unseal(u.TOTP)
		if err != nil {
			return nil, err
		}
		if !c.a.codes.check(u.ID, secret, in.Code, time.Now()) {
			return wrong(&u, "wrong code")
		}
	}
	token, now := store.Token(""), time.Now()
	if err := c.a.Store.AddSession(c.ctx, store.Session{Hash: store.Hash(token), UserID: u.ID, Created: now, Seen: now, Expires: now.Add(sessionLife), IP: c.who.IP, Agent: event.Clip(c.r.UserAgent(), 200)}); err != nil {
		return nil, err
	}
	c.who.Name = u.Name
	c.a.guesses.worked(u.Name, c.who.IP)
	detail := ""
	if u.Failed > 0 {
		detail = fmt.Sprintf("after %d wrong passwords or codes from anywhere since the last login", u.Failed)
	}
	if err := c.audit("login", "", detail); err != nil {
		return nil, err
	}
	http.SetCookie(c.w, &http.Cookie{Name: cookieName, Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: c.a.secure(c.r), MaxAge: int(sessionLife / time.Second)})
	return map[string]any{"name": u.Name, "role": u.Role, "must_change_password": u.MustChange}, nil
}

func (c *call) logout() (any, error) {
	if _, err := c.person(); err != nil { // a key works until it is revoked
		return nil, err
	}
	if c.who.hash != "" {
		if err := c.a.Store.DropSession(c.ctx, c.who.hash); err != nil {
			return nil, err
		}
	}
	http.SetCookie(c.w, &http.Cookie{Name: cookieName, Value: "", Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: c.a.secure(c.r), MaxAge: -1})
	return nil, c.audit("logout", "", "")
}

type meOut struct {
	Name       string `json:"name"`
	Role       string `json:"role"`
	MustChange bool   `json:"must_change_password"`
	TwoFactor  bool   `json:"two_factor"`
	Version    string `json:"version"`
}

func roleName(r Role) string {
	for n, v := range roleNames {
		if v == r {
			return n
		}
	}
	return ""
}

func (c *call) me() (any, error) {
	out := meOut{Name: c.who.Name, Role: roleName(c.who.Role), Version: c.a.Version}
	if u := c.who.User; u != nil {
		out.MustChange, out.TwoFactor = u.MustChange, u.HasTOTP
	}
	return out, nil
}

func (c *call) person() (*store.User, error) {
	if c.who.User == nil {
		return nil, fail(403, "forbidden", "this is for people, not for API keys")
	}
	return c.who.User, nil
}

type passwordIn struct {
	Old string `json:"old"`
	New string `json:"new"`
}

func (c *call) setPassword() (any, error) {
	in, err := read[passwordIn](c)
	if err != nil {
		return nil, err
	}
	u, err := c.person()
	if err != nil {
		return nil, err
	}
	if !c.a.logins.allow(neighbours(c.who.IP), time.Now()) {
		return nil, fail(429, "too_many_requests", "too many attempts, wait a minute")
	}
	if !checkPassword(u.Password, in.Old) {
		return nil, invalid("the old password is wrong")
	}
	if err := GoodPassword(u.Name, in.New); err != nil {
		return nil, err
	}
	if in.New == in.Old {
		return nil, invalid("this is the old password")
	}
	h, err := HashPassword(in.New)
	if err != nil {
		return nil, err
	}
	if err := c.a.Store.SetPassword(c.ctx, u.ID, h, false); err != nil {
		return nil, err
	}
	return nil, c.audit("password.changed", u.Name, "all sessions were ended")
}

// --- second factor, RFC 6238

const totpStep = 30

func totp(secret string, step int64) (string, error) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		return "", err
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(step))
	h := hmac.New(sha1.New, key)
	h.Write(b[:])
	s := h.Sum(nil)
	at := s[len(s)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(s[at:])&0x7fffffff)%1_000_000), nil
}

// usedCodes makes sure that a code works only once.
type usedCodes struct {
	mu   sync.Mutex
	last map[int64]int64
}

func (x *usedCodes) check(user int64, secret, code string, now time.Time) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	s := x.find(user, secret, code, now)
	if s == 0 {
		return false
	}
	if x.last == nil {
		x.last = map[int64]int64{}
	}
	x.last[user] = s
	return true
}

// fits tells whether a code would be accepted, without using it up.
func (x *usedCodes) fits(user int64, secret, code string, now time.Time) int64 {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.find(user, secret, code, now)
}

// find returns the step that a code belongs to, or 0.
func (x *usedCodes) find(user int64, secret, code string, now time.Time) int64 {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	step := now.Unix() / totpStep
	for s := step - 1; s <= step+1; s++ { // clocks differ a little
		want, err := totp(secret, s)
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && s > x.last[user] {
			return s
		}
	}
	return 0
}

type totpOut struct {
	Secret string `json:"secret"`
	URL    string `json:"url"`
}

// newTOTP proposes a secret. It counts only after the user has shown a code.
func (c *call) newTOTP() (any, error) {
	u, err := c.person()
	if err != nil {
		return nil, err
	}
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
	return totpOut{s, "otpauth://totp/Tameng:" + url.PathEscape(u.Name) + "?secret=" + s + "&issuer=Tameng"}, nil
}

type totpIn struct {
	Secret   string `json:"secret,omitempty"`
	Code     string `json:"code"`
	Password string `json:"password"`
}

func (c *call) setTOTP() (any, error) {
	in, err := read[totpIn](c)
	if err != nil {
		return nil, err
	}
	u, err := c.person()
	if err != nil {
		return nil, err
	}
	if !c.a.logins.allow(neighbours(c.who.IP), time.Now()) {
		return nil, fail(429, "too_many_requests", "too many attempts, wait a minute")
	}
	if !checkPassword(u.Password, in.Password) {
		return nil, invalid("the password is wrong")
	}
	if c.r.Method == http.MethodDelete {
		if err := c.a.Store.SetTOTP(c.ctx, u.ID, nil); err != nil {
			return nil, err
		}
		return nil, c.audit("second_factor.removed", u.Name, "")
	}
	if len(in.Secret) < 32 || !c.a.codes.check(u.ID, in.Secret, in.Code, time.Now()) {
		return nil, invalid("the code does not fit; check the clock of the phone")
	}
	sealed, err := c.a.Store.Seal(in.Secret)
	if err != nil {
		return nil, err
	}
	if err := c.a.Store.SetTOTP(c.ctx, u.ID, sealed); err != nil {
		return nil, err
	}
	return nil, c.audit("second_factor.added", u.Name, "")
}

// --- limits

// neighbours counts a whole /64 of IPv6 as one, because everybody has that many
// addresses.
func neighbours(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Is4() {
		return ip
	}
	p, err := a.Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}

// limiter is a token bucket for each key.
type limiter struct {
	mu          sync.Mutex
	rate, burst float64
	have        map[string]*bucket
}

type bucket struct {
	left float64
	at   time.Time
}

func (l *limiter) init(rate, burst float64) {
	l.rate, l.burst, l.have = rate, burst, map[string]*bucket{}
}

func (l *limiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.have[key]
	if b == nil {
		if len(l.have) >= maxBuckets {
			l.forget(now)
		}
		b = &bucket{l.burst, now}
		l.have[key] = b
	}
	b.left = math.Min(l.burst, b.left+now.Sub(b.at).Seconds()*l.rate)
	b.at = now
	if b.left < 1 {
		return false
	}
	b.left--
	return true
}

// back returns what a call of allow has taken, for one that did no harm.
func (l *limiter) back(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b := l.have[key]; b != nil {
		b.left = math.Min(l.burst, b.left+1)
	}
}

const maxBuckets = 20_000

// forget makes room for others: those that are full again, or else the tenth
// that has asked the longest time ago. A flood from many addresses must not shut
// out everybody who comes after it.
func (l *limiter) forget(now time.Time) {
	for k, x := range l.have {
		if x.left+now.Sub(x.at).Seconds()*l.rate >= l.burst {
			delete(l.have, k)
		}
	}
	if len(l.have) < maxBuckets {
		return
	}
	ages := make([]time.Time, 0, len(l.have))
	for _, x := range l.have {
		ages = append(ages, x.at)
	}
	slices.SortFunc(ages, time.Time.Compare)
	limit := ages[len(ages)/10]
	for k, x := range l.have {
		if !x.at.After(limit) {
			delete(l.have, k)
		}
	}
}
