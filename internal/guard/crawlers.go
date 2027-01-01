package guard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// crawlers finds out whether a visitor who says "Googlebot" comes from Google.
// Search engines publish how: the name of the address must end in one of their
// domains, and that name must lead back to the same address.
type crawlers struct {
	lookup resolver
	mu     sync.Mutex
	known  map[netip.Addr]crawlerCheck
	busy   int
}

type resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type crawlerCheck struct {
	result int8 // 1 genuine, -1 false, 0 unknown
	until  time.Time
}

// searchEngines maps a word in the User-Agent to the domains that belong to it.
// Only those are here whose operators document this check.
var searchEngines = map[string][]string{
	"googlebot":   {"googlebot.com", "google.com"},
	"bingbot":     {"search.msn.com"},
	"applebot":    {"applebot.apple.com"},
	"yandexbot":   {"yandex.ru", "yandex.net", "yandex.com"},
	"baiduspider": {"crawl.baidu.com", "crawl.baidu.jp"},
	"petalbot":    {"petalsearch.com", "aspiegel.com"},
	"amazonbot":   {"crawl.amazonbot.amazon"},
}

const (
	crawlerMemory = 10000
	crawlerBusy   = 16
)

// UseResolver switches the check on.
func (g *Guard) UseResolver(r resolver) {
	g.crawlers = &crawlers{lookup: r, known: map[netip.Addr]crawlerCheck{}}
}

// check returns what is known about an address and starts to find out if that is
// nothing. The first requests of a new crawler are treated like everybody's.
func (c *crawlers) check(agent string, ip netip.Addr, now time.Time) int8 {
	if c == nil {
		return 0
	}
	agent = strings.ToLower(agent)
	var domains []string
	for word, d := range searchEngines {
		if strings.Contains(agent, word) {
			domains = d
			break
		}
	}
	if domains == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	k, ok := c.known[ip]
	if ok && now.Before(k.until) {
		return k.result
	}
	if c.busy >= crawlerBusy {
		return k.result
	}
	if len(c.known) >= crawlerMemory {
		c.known = map[netip.Addr]crawlerCheck{}
	}
	c.busy++
	c.known[ip] = crawlerCheck{k.result, now.Add(time.Minute)}
	go func() {
		result, keep := c.verify(ip, domains)
		c.mu.Lock()
		defer c.mu.Unlock()
		c.busy--
		c.known[ip] = crawlerCheck{result, now.Add(keep)}
	}()
	return k.result
}

// CrawlerKnown reports whether an address has been checked.
func (g *Guard) CrawlerKnown(ip netip.Addr) bool {
	c := g.crawlers
	if c == nil { // verify_crawlers is off
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.known[ip].result != 0
}

func (c *crawlers) verify(ip netip.Addr, domains []string) (result int8, keep time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	names, err := c.lookup.LookupAddr(ctx, ip.String())
	if err != nil && !isNotFound(err) {
		return 0, 5 * time.Minute // no answer is no proof of anything
	}
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		if !slices.ContainsFunc(domains, func(d string) bool { return strings.HasSuffix(name, "."+d) }) {
			continue
		}
		back, err := c.lookup.LookupNetIP(ctx, "ip", name)
		if err != nil && !isNotFound(err) {
			return 0, 5 * time.Minute
		}
		if slices.ContainsFunc(back, func(a netip.Addr) bool { return a.Unmap() == ip }) {
			return 1, 24 * time.Hour
		}
	}
	return -1, time.Hour
}

func isNotFound(err error) bool {
	var d *net.DNSError
	return errors.As(err, &d) && d.IsNotFound
}
