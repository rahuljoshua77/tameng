package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
	"github.com/rahuljoshua77/tameng/internal/edge"
	"github.com/rahuljoshua77/tameng/internal/firewall"
)

// exports writes the blocked addresses to files, for programs that can refuse a
// connection earlier than Tameng: a firewall, or the web server in front.
type exports struct {
	mu      sync.Mutex
	files   []config.Export
	written map[string]string // file -> content
	trouble map[string]string
	count   int
	edge    *edge.Hub // services that get the addresses as well
	kernel  *firewall.Firewall
}

func (x *exports) use(files []config.Export) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if !slices.Equal(x.files, files) || x.written == nil {
		x.files, x.written, x.trouble = slices.Clone(files), map[string]string{}, map[string]string{}
	}
}

func (x *exports) wanted() bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	return len(x.files) > 0 || x.edge != nil || x.kernel != nil
}

// Sealed encrypts an address so that it can be exported later. It returns ""
// when nobody wants a list, because then no address needs to be kept.
func (g *Guard) Sealed(ip netip.Addr) string {
	if !g.exports.wanted() {
		return ""
	}
	return g.priv.Seal(subscriber(ip).String())
}

// sealed does the same for a block, except when other people use the address: a
// firewall cannot tell them apart.
func (g *Guard) sealed(who decide.Who, address string) string {
	ip, err := netip.ParseAddr(address)
	if who.Address == "" || err != nil || ip.IsLoopback() || ip.IsPrivate() {
		return ""
	}
	return g.Sealed(ip)
}

// Banned is an address that a firewall may refuse.
type Banned struct {
	Network netip.Prefix `json:"network"`
	Until   time.Time    `json:"until"`
	Method  string       `json:"method,omitempty"`
}

// Customer is the network that one customer of a provider usually gets.
func Customer(ip netip.Addr) netip.Prefix {
	size := ip.BitLen()
	if ip.Is6() {
		size = 64
	}
	p, _ := ip.Prefix(size)
	return p
}

// Banned lists the addresses that are blocked and used by nobody else.
func (g *Guard) Banned() []Banned {
	found := map[netip.Prefix]Banned{}
	for _, b := range g.brain.Enforce.List() {
		if b.Sealed == "" || b.Observed {
			continue
		}
		plain, err := g.priv.Open(b.Sealed)
		if err != nil {
			continue
		}
		ip, err := netip.ParseAddr(plain)
		if err != nil || g.brain.Track.Shared(AddressKey(g.priv, ip)) && !b.Manual {
			continue
		}
		p := Customer(ip)
		if old, ok := found[p]; !ok || old.Until.Before(b.Until) {
			found[p] = Banned{p, b.Until, b.Method}
		}
	}
	out := make([]Banned, 0, len(found))
	for _, b := range found {
		out = append(out, b)
	}
	slices.SortFunc(out, func(a, b Banned) int { return a.Network.Addr().Compare(b.Network.Addr()) })
	return out
}

// UseFirewall hands the blocked addresses to the kernel of this machine. Call it
// before anybody is judged.
func (g *Guard) UseFirewall(f *firewall.Firewall) {
	g.exports.mu.Lock()
	defer g.exports.mu.Unlock()
	g.exports.kernel = f
}

// Drop keeps the firewall up to date until ctx ends.
func (g *Guard) Drop(ctx context.Context) {
	g.exports.kernel.Run(ctx, func() []firewall.Entry {
		s := g.set.Load()
		var out []firewall.Entry
		for _, b := range g.Banned() {
			// Whoever is on the list of friends stays there, whatever happens.
			if a := b.Network.Addr(); !inAny(a, s.allow) && !inAny(a, s.trusted) {
				out = append(out, firewall.Entry{Network: b.Network, Until: b.Until})
			}
		}
		return out
	})
}

// Changed says that a block was set or lifted, so that the firewall follows at
// once.
func (g *Guard) Changed() { g.exports.kernel.Kick() }

// Render writes a list in one of config.ExportFormats.
func Render(list []Banned, format string) string {
	name := func(b Banned) string {
		if b.Network.IsSingleIP() {
			return b.Network.Addr().String()
		}
		return b.Network.String()
	}
	var b strings.Builder
	switch format {
	case "json":
		raw, _ := json.MarshalIndent(list, "", "  ")
		return string(raw) + "\n"
	case "nginx":
		b.WriteString("# Written by Tameng. Do not edit.\n")
		for _, x := range list {
			fmt.Fprintf(&b, "deny %s;\n", name(x))
		}
	case "apache": // Include it inside a <RequireAll> block
		b.WriteString("# Written by Tameng. Do not edit.\nRequire all granted\n")
		for _, x := range list {
			fmt.Fprintf(&b, "Require not ip %s\n", name(x))
		}
	case "haproxy": // http-request deny if { src -f FILE }
		b.WriteString("# Written by Tameng. Do not edit.\n")
		for _, x := range list {
			b.WriteString(name(x) + "\n")
		}
	case "ipset": // ipset restore < FILE
		for _, f := range [][2]string{{"tameng4", "inet"}, {"tameng6", "inet6"}} {
			fmt.Fprintf(&b, "create %s hash:net family %s maxelem 1000000 -exist\nflush %s\n", f[0], f[1], f[0])
			for _, x := range list {
				if x.Network.Addr().Is4() == (f[1] == "inet") {
					fmt.Fprintf(&b, "add %s %s\n", f[0], name(x))
				}
			}
		}
	case "nftables":
		var v4, v6 []string
		for _, x := range list {
			if x.Network.Addr().Is4() {
				v4 = append(v4, name(x))
			} else {
				v6 = append(v6, name(x))
			}
		}
		set := func(n, kind string, all []string) {
			fmt.Fprintf(&b, "  set %s {\n    type %s\n    flags interval\n", n, kind)
			if len(all) > 0 {
				fmt.Fprintf(&b, "    elements = { %s }\n", strings.Join(all, ", "))
			}
			b.WriteString("  }\n")
		}
		// "nft -f" carries out a file as a whole or not at all, so there is no
		// moment without protection. The rules stand before the way of a packet
		// parts, because ports of containers do not go through "input".
		b.WriteString("# Written by Tameng. Do not edit. Load it with: nft -f FILE\ntable inet tameng\ndelete table inet tameng\ntable inet tameng {\n")
		set("blocked4", "ipv4_addr", v4)
		set("blocked6", "ipv6_addr", v6)
		b.WriteString("  chain prerouting {\n    type filter hook prerouting priority -300; policy accept;\n    ip saddr @blocked4 drop\n    ip6 saddr @blocked6 drop\n  }\n}\n")
	default:
		for _, x := range list {
			b.WriteString(name(x) + "\n")
		}
	}
	return b.String()
}

// WriteExports replaces the files whose content has changed.
func (g *Guard) WriteExports() {
	x := &g.exports
	if !x.wanted() {
		return
	}
	list := g.Banned()
	x.mu.Lock()
	defer x.mu.Unlock()
	x.count = len(list)
	for _, f := range x.files {
		text := Render(list, f.Format)
		if old, ok := x.written[f.File]; ok && old == text {
			continue
		}
		if err := core.WriteFile(f.File, []byte(text)); err != nil {
			if x.trouble[f.File] != err.Error() {
				slog.Error("the block list cannot be written", "file", f.File, "error", err)
			}
			x.trouble[f.File] = err.Error()
			continue
		}
		delete(x.trouble, f.File)
		x.written[f.File] = text
	}
}
