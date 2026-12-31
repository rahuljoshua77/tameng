// Package firewall lets the kernel of this machine drop everything that blocked
// addresses send, before a program or a container sees it. It needs Linux and
// the program nft, and nothing else.
//
// Every address in the kernel has an end of its own. Should Tameng be killed,
// nobody stays locked out.
package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// Table is the table of Tameng in nftables. No other table is ever touched.
const Table = "inet tameng_firewall"

const (
	pause   = 5 * time.Second // between two looks at the list
	hurry   = time.Second     // the same after a new block
	recheck = time.Minute     // between two looks whether the table is still there
	most    = 60_000          // addresses in the kernel; its sets hold 65,535
)

// An Entry is an address, or the network of one IPv6 customer (/64).
type Entry struct {
	Network netip.Prefix
	Until   time.Time
}

// Firewall keeps the table. A nil one does nothing.
type Firewall struct {
	run  func(ctx context.Context, script string, args ...string) error
	now  func() time.Time
	wake chan struct{}
	own  func() []netip.Addr // addresses that must stay reachable

	have    map[netip.Prefix]time.Time // what the kernel has; nil when that is not known
	checked time.Time

	mu      sync.Mutex
	count   int
	when    time.Time
	trouble string
}

// New returns a firewall. operator is the address of whoever set it up, if it is
// known, and is never dropped.
func New(operator netip.Addr) *Firewall {
	return &Firewall{run: nft, now: time.Now, wake: make(chan struct{}, 1), own: func() []netip.Addr { return Own(operator) }}
}

// Ready says why this machine cannot drop anything, in words that help.
func Ready(ctx context.Context) error {
	if runtime.GOOS != "linux" {
		return errors.New("the firewall of Tameng needs Linux with nftables; elsewhere, hand the addresses over in a file with -list")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		return errors.New("the program nft is missing; install it with: apt install nftables, dnf install nftables or apk add nftables")
	}
	if err := nft(ctx, "", "list", "tables"); err != nil {
		if os.Geteuid() != 0 {
			return errors.New("changing the firewall needs root: run it with sudo")
		}
		return fmt.Errorf("the kernel refuses nftables (in a container, add the capability NET_ADMIN): %w", err)
	}
	return nil
}

func nft(ctx context.Context, script string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "nft", args...)
	c.Stdin = strings.NewReader(script)
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %w: %s", err, bytes.TrimSpace(out[:min(len(out), 300)]))
	}
	return nil
}

// Kick says that somebody was blocked, so that it does not take until the next
// look at the list.
func (f *Firewall) Kick() {
	if f == nil {
		return
	}
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// Run keeps the kernel up to date until ctx ends, and then removes the table.
func (f *Firewall) Run(ctx context.Context, list func() []Entry) {
	if f == nil {
		return
	}
	for {
		f.note(f.Update(ctx, list()))
		select {
		case <-ctx.Done():
		case <-time.After(hurry):
			select {
			case <-ctx.Done():
			case <-f.wake:
			case <-time.After(pause - hurry):
			}
		}
		if ctx.Err() != nil {
			last, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := f.run(last, remove, "-f", "-"); err != nil {
				slog.Error("the table of the firewall could not be removed", "table", Table, "error", err)
			}
			return
		}
	}
}

func (f *Firewall) note(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		f.count, f.when, f.trouble = len(f.have), f.now(), ""
		return
	}
	if f.trouble != err.Error() {
		slog.Error("the firewall could not be changed", "error", err)
	}
	f.trouble = err.Error()
}

// State tells how many addresses the kernel drops, since when it is known, and
// what is wrong.
func (f *Firewall) State() (count int, when time.Time, trouble string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.count, f.when, f.trouble
}

// Update brings the kernel up to date. New addresses are added one by one, and
// what is over ends by itself. The table is only written anew, in one step, when
// a block was lifted or something else has removed the table.
func (f *Firewall) Update(ctx context.Context, list []Entry) error {
	now := f.now()
	want := make(map[netip.Prefix]time.Time, len(list))
	own := f.own()
	if len(list) > most { // whoever is blocked longest was the worst
		list = slices.Clone(list)
		slices.SortStableFunc(list, func(a, b Entry) int { return b.Until.Compare(a.Until) })
		list = list[:most]
	}
	for _, e := range list {
		p := e.Network.Masked()
		if a := p.Addr(); !p.IsValid() || !e.Until.After(now.Add(time.Second)) || p.Bits() != size(a) || !a.IsGlobalUnicast() ||
			slices.ContainsFunc(own, p.Contains) {
			continue
		}
		want[p] = e.Until
	}
	for p, until := range f.have {
		if !until.After(now) {
			delete(f.have, p) // the kernel has forgotten it as well
		}
	}
	fresh := map[netip.Prefix]time.Time{}
	whole := f.have == nil
	for p, until := range want {
		if old, ok := f.have[p]; !ok {
			fresh[p] = until
		} else if d := until.Sub(old); d > time.Second || d < -time.Second {
			whole = true // the end of an address in the kernel cannot be moved
		}
	}
	for p, until := range f.have {
		if _, ok := want[p]; !ok && until.After(now.Add(time.Second)) {
			whole = true
		}
	}
	if !whole && now.Sub(f.checked) >= recheck {
		// Loading another set of rules often begins with removing all tables.
		whole = f.run(ctx, "", "list", "chain", "inet", "tameng_firewall", "prerouting") != nil
		f.checked = now
	}
	if !whole && len(fresh) > 0 {
		if f.run(ctx, add(fresh, now), "-f", "-") == nil {
			for p, until := range fresh {
				f.have[p] = until
			}
			return nil
		}
		whole = true
	}
	if !whole {
		return nil
	}
	if err := f.run(ctx, table(want, now), "-f", "-"); err != nil {
		f.have = nil
		return err
	}
	f.have, f.checked = want, now
	return nil
}

// size is the only length of a network that the kernel is asked for: a set of
// single values is found at once, however many there are.
func size(a netip.Addr) int {
	if a.Is4() {
		return 32
	}
	return 64
}

const remove = "table " + Table + "\ndelete table " + Table + "\n"

// table writes everything. The first two lines remove the old table in the same
// step, whether there was one or not. The rules stand before the tracking of
// connections: what is dropped costs next to nothing, connections that are open
// already break off, and ports of containers are covered too.
func table(list map[netip.Prefix]time.Time, now time.Time) string {
	four, six := elements(list, now)
	var b strings.Builder
	b.WriteString("# Written by Tameng\n" + remove + "table " + Table + " {\n")
	for _, s := range []struct{ name, kind, all string }{{"blocked4", "ipv4_addr", four}, {"blocked6", "ipv6_addr", six}} {
		fmt.Fprintf(&b, "  set %s {\n    type %s\n    size 65535\n    flags timeout\n", s.name, s.kind)
		if s.all != "" {
			fmt.Fprintf(&b, "    elements = { %s }\n", s.all)
		}
		b.WriteString("  }\n")
	}
	b.WriteString(`  chain prerouting {
    type filter hook prerouting priority -300; policy accept;
    ip saddr @blocked4 counter drop
    ip6 saddr & ffff:ffff:ffff:ffff:: @blocked6 counter drop
  }
}
`)
	return b.String()
}

func add(list map[netip.Prefix]time.Time, now time.Time) string {
	four, six := elements(list, now)
	s := ""
	if four != "" {
		s += "add element " + Table + " blocked4 { " + four + " }\n"
	}
	if six != "" {
		s += "add element " + Table + " blocked6 { " + six + " }\n"
	}
	return s
}

func elements(list map[netip.Prefix]time.Time, now time.Time) (four, six string) {
	var l4, l6 []string
	for p, until := range list {
		s := fmt.Sprintf("%s timeout %ds", p.Addr(), max(1, int(until.Sub(now)/time.Second)))
		if p.Addr().Is4() {
			l4 = append(l4, s)
		} else {
			l6 = append(l6, s)
		}
	}
	slices.Sort(l4)
	slices.Sort(l6)
	return strings.Join(l4, ", "), strings.Join(l6, ", ")
}

// Own lists the addresses that a machine must never drop: its own ones, those
// that answer its questions for names, and that of the operator.
func Own(operator netip.Addr) (out []netip.Addr) {
	if operator.IsValid() {
		out = append(out, operator)
	}
	l, _ := net.InterfaceAddrs()
	for _, a := range l {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	raw, _ := os.ReadFile("/etc/resolv.conf")
	for line := range strings.Lines(string(raw)) {
		if w := strings.Fields(line); len(w) > 1 && w[0] == "nameserver" {
			if a, err := netip.ParseAddr(w[1]); err == nil {
				out = append(out, a.Unmap().WithZone(""))
			}
		}
	}
	return out
}

// Operator finds the address from which somebody is logged in over SSH and has
// started this program. sudo removes the variable that tells it, so the programs
// that started this one are asked too. It says nothing about others who are
// logged in, or who only try to be.
func Operator() netip.Addr {
	if a := peer(os.Getenv("SSH_CONNECTION")); a.IsValid() {
		return a
	}
	pid := os.Getppid()
	for range 20 {
		if pid <= 1 {
			break
		}
		env, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
		if err != nil {
			break
		}
		for v := range strings.SplitSeq(string(env), "\x00") {
			if c, ok := strings.CutPrefix(v, "SSH_CONNECTION="); ok {
				if a := peer(c); a.IsValid() {
					return a
				}
			}
		}
		if pid, err = parent(pid); err != nil {
			break
		}
	}
	return netip.Addr{}
}

func parent(pid int) (up int, err error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	// The name of a program stands in brackets and may contain anything.
	rest := string(raw[bytes.LastIndexByte(raw, ')')+1:])
	_, err = fmt.Sscanf(rest, " %1s %d", new(string), &up)
	return up, err
}

// peer reads "address port address port".
func peer(s string) netip.Addr {
	w := strings.Fields(s)
	if len(w) != 4 {
		return netip.Addr{}
	}
	a, _ := netip.ParseAddr(w[0])
	return a.Unmap().WithZone("")
}
