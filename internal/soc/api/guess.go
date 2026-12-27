package api

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// Whoever guesses passwords is slowed down in three ways, and none of them lets
// a stranger lock out the owner of an account:
//
//   - one address gets a few attempts at one name and then waits, longer each time;
//   - all addresses together get a limited number of attempts at one name. An
//     address from which this name has logged in before is not part of that, and
//     neither is a login with a correct second factor;
//   - checking a password costs a lot of processor time on purpose, so only a few
//     are checked at once. One place is kept for addresses that are known.
//
// A name that does not exist is treated in the same way, so the answers do not
// tell which ones do.
const (
	triesPerAddress = 5
	forgetTries     = time.Hour
	maxTries        = 20_000
	knownFor        = 30 * 24 * time.Hour
)

type guesses struct {
	mu    sync.Mutex
	tried map[string]*tries // name and address
	names limiter

	known   map[string]bool // name and address of the logins of the last weeks
	checked time.Time
}

type tries struct {
	n           int
	last, until time.Time
}

func (g *guesses) init() {
	g.tried, g.known = map[string]*tries{}, map[string]bool{}
	g.names.init(1.0/30, 30)
}

func pair(name, ip string) string { return strings.ToLower(name) + "\x00" + neighbours(ip) }

// wait tells how long this address has to wait before it may try this name again.
func (g *guesses) wait(name, ip string, now time.Time) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	if x := g.tried[pair(name, ip)]; x != nil {
		return max(0, x.until.Sub(now))
	}
	return 0
}

func (g *guesses) failed(name, ip string, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	k := pair(name, ip)
	x := g.tried[k]
	if x == nil || now.Sub(x.last) > forgetTries {
		if len(g.tried) >= maxTries {
			g.forget(now)
		}
		x = &tries{}
		g.tried[k] = x
	}
	x.n, x.last = x.n+1, now
	if x.n >= triesPerAddress {
		x.until = now.Add(min(15*time.Minute, 30*time.Second<<min(x.n-triesPerAddress, 6)))
	}
}

// forget makes room. Those that have waited the longest since their last attempt go first.
func (g *guesses) forget(now time.Time) {
	oldest, at := "", now
	for k, x := range g.tried {
		if now.Sub(x.last) > forgetTries {
			delete(g.tried, k)
		} else if x.last.Before(at) {
			oldest, at = k, x.last
		}
	}
	if len(g.tried) >= maxTries {
		delete(g.tried, oldest)
	}
}

func (g *guesses) worked(name, ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	k := pair(name, ip)
	delete(g.tried, k)
	g.known[k] = true
	g.names.back(strings.ToLower(name))
}

// familiar tells whether this name has logged in from this address lately.
func (g *guesses) familiar(ctx context.Context, st *store.Store, name, ip string, now time.Time) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if now.Sub(g.checked) > 10*time.Minute {
		l, err := st.LoginsSince(ctx, now.Add(-knownFor))
		if err != nil {
			return false, err
		}
		clear(g.known)
		for _, x := range l {
			g.known[pair(x[0], x[1])] = true
		}
		g.checked = now
	}
	return g.known[pair(name, ip)], nil
}

// admit decides whether an attempt may go on, and returns the function that
// frees its place.
func (c *call) admit(in loginIn, now time.Time) (free func(), err error) {
	g := &c.a.guesses
	if d := g.wait(in.Name, c.who.IP, now); d > 0 {
		c.w.Header().Set("Retry-After", fmt.Sprint(int(d.Seconds())+1))
		return nil, fail(429, "locked", "too many wrong passwords from your address, wait %s", patience(d))
	}
	known, err := g.familiar(c.ctx, c.a.Store, in.Name, c.who.IP, now)
	if err != nil {
		return nil, err
	}
	if !known && !g.names.allow(strings.ToLower(in.Name), now) && !c.rightCode(in, now) {
		c.w.Header().Set("Retry-After", "60")
		return nil, fail(429, "locked", "too many wrong passwords for this name from many places. Try again later, or from a place where you have logged in before")
	}
	place := c.a.hashing
	if known {
		place = c.a.reserved
	}
	select {
	case place <- struct{}{}:
		return func() { <-place }, nil
	case <-c.ctx.Done():
		return nil, c.ctx.Err()
	case <-time.After(5 * time.Second):
		return nil, fail(503, "busy", "too many logins at the moment, try again")
	}
}

func patience(d time.Duration) string {
	if d <= time.Minute {
		return fmt.Sprintf("%d seconds", int(d.Seconds())+1)
	}
	return fmt.Sprintf("%d minutes", int(d.Minutes())+1)
}

// rightCode looks at the second factor before the password. It does not use the
// code up, and the answer does not tell that the code was right.
func (c *call) rightCode(in loginIn, now time.Time) bool {
	if in.Code == "" {
		return false
	}
	u, err := c.a.Store.UserByName(c.ctx, in.Name)
	if err != nil || !u.HasTOTP {
		return false
	}
	secret, err := c.a.Store.Unseal(u.TOTP)
	return err == nil && c.a.codes.fits(u.ID, secret, in.Code, now) > 0
}
