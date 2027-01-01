// Package intel fetches, stores and compares what others have reported about
// addresses, domains and files.
//
// A match is an opinion of its source, with the confidence that the source or
// the operator gave it. Lists are out of date, addresses change their owner and
// many people share one. Tameng therefore shows matches and lets them raise an
// alert, but never blocks anybody because of a match alone.
package intel

import (
	"cmp"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// Index answers in memory whether something is known. It does not change, a new
// one is made after each synchronisation.
type Index struct {
	exact map[string][]store.Match // type|value
	nets  map[netip.Prefix][]store.Match
	bits4 []int // lengths of the networks that occur, longest first
	bits6 []int
	size  int
}

// NewIndex makes an index out of indicators.
func NewIndex(each func(func(store.Indicator)) error) (*Index, error) {
	x := &Index{exact: map[string][]store.Match{}, nets: map[netip.Prefix][]store.Match{}}
	err := each(func(i store.Indicator) {
		m := store.Match{Feed: i.Feed, Type: i.Type, Value: i.Value, Confidence: i.Confidence, About: i.About, Link: i.Link}
		x.size++
		if i.Type != "network" {
			x.exact[i.Type+"|"+i.Value] = append(x.exact[i.Type+"|"+i.Value], m)
			return
		}
		p, err := netip.ParsePrefix(i.Value)
		if err != nil {
			return
		}
		x.nets[p] = append(x.nets[p], m)
		list := &x.bits6
		if p.Addr().Is4() {
			list = &x.bits4
		}
		if !slices.Contains(*list, p.Bits()) {
			*list = append(*list, p.Bits())
		}
	})
	for _, l := range [][]int{x.bits4, x.bits6} {
		slices.SortFunc(l, func(a, b int) int { return cmp.Compare(b, a) })
	}
	return x, err
}

// Size is the number of indicators.
func (x *Index) Size() int {
	if x == nil {
		return 0
	}
	return x.size
}

// IP finds an address, or a network that contains it.
func (x *Index) IP(v string) []store.Match {
	if x == nil || x.size == 0 {
		return nil
	}
	out := x.exact["ip|"+v]
	a, err := netip.ParseAddr(v)
	if err != nil {
		return out
	}
	bits := x.bits6
	if a.Is4() {
		bits = x.bits4
	}
	for _, b := range bits {
		if p, err := a.Prefix(b); err == nil {
			if m := x.nets[p]; len(m) > 0 {
				out = append(slices.Clone(out), m...)
			}
		}
	}
	return out
}

// Domain finds a domain, or a domain above it.
func (x *Index) Domain(v string) []store.Match {
	if x == nil || x.size == 0 {
		return nil
	}
	v = strings.TrimSuffix(strings.ToLower(v), ".")
	if i := strings.LastIndexByte(v, ':'); i > 0 {
		v = v[:i]
	}
	for strings.Contains(v, ".") {
		if m := x.exact["domain|"+v]; len(m) > 0 {
			return m
		}
		_, v, _ = strings.Cut(v, ".")
	}
	return nil
}

// URL finds an address of a page.
func (x *Index) URL(v string) []store.Match {
	if x == nil || x.size == 0 {
		return nil
	}
	return x.exact["url|"+cleanURL(v)]
}

// Hash finds the checksum of a file.
func (x *Index) Hash(v string) []store.Match {
	if x == nil || x.size == 0 {
		return nil
	}
	return x.exact["hash|"+strings.ToLower(v)]
}

// refang undoes what lists write so that nobody follows an address by mistake.
// It is made once: Classify runs for every entry of a feed.
var refang = strings.NewReplacer("[.]", ".", "hxxp", "http", "[:]", ":")

var (
	reHash   = regexp.MustCompile(`^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$`)
	reDomain = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$`)
)

func cleanURL(v string) string {
	u, err := url.Parse(strings.TrimSpace(v))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	u.Host, u.Fragment, u.User = strings.ToLower(u.Host), "", nil
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}

// Classify brings an indicator into the form that is stored, and finds out what
// it is. Addresses that nobody on the internet can have are refused, because a
// careless feed that lists 10.0.0.0/8 or 0.0.0.0/0 would accuse everybody.
func Classify(v string) (kind, value string, ok bool) {
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	v = refang.Replace(v)
	if v == "" || len(v) > 2048 {
		return "", "", false
	}
	if a, err := netip.ParseAddr(v); err == nil {
		a = a.Unmap().WithZone("")
		return "ip", a.String(), public(a)
	}
	if p, err := netip.ParsePrefix(v); err == nil {
		p = p.Masked()
		if a := p.Addr(); !public(a) || (a.Is4() && p.Bits() < 8) || (a.Is6() && p.Bits() < 19) {
			return "", "", false
		}
		if p.IsSingleIP() {
			return "ip", p.Addr().String(), true
		}
		return "network", p.String(), true
	}
	if u := cleanURL(v); u != "" {
		return "url", u, true
	}
	l := strings.TrimSuffix(strings.ToLower(v), ".")
	if reHash.MatchString(l) {
		return "hash", l, true
	}
	if ap, err := netip.ParseAddrPort(v); err == nil { // command servers are listed with their port
		return "ip", ap.Addr().Unmap().String(), public(ap.Addr().Unmap())
	}
	if len(l) <= 253 && reDomain.MatchString(l) {
		return "domain", l, true
	}
	return "", "", false
}

func public(a netip.Addr) bool {
	return a.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate() && !shared.Contains(a)
}

var shared = netip.MustParsePrefix("100.64.0.0/10")
