package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/wire"
)

// actor carries out measures. The server has checked them; the agent checks
// again what it knows better: whether its own configuration allows it, and
// whether the machine would lose the connection to the server.
type actor struct {
	a   *Agent
	can []string
	run func(ctx context.Context, stdin, name string, args ...string) error

	reach time.Duration // how long the server may take to answer an isolated machine

	mu       sync.Mutex
	blocks   map[string]wire.Decision
	seq      int64
	Isolated bool
	applied  string
	at       time.Time // when applied was written
}

func newActor(a *Agent) *actor {
	x := &actor{a: a, can: []string{}, run: command, reach: 15 * time.Second, blocks: map[string]wire.Decision{}}
	b, err := os.ReadFile(x.file())
	if err == nil {
		err = json.Unmarshal(b, &x.Isolated)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Error("the state of the isolation is not known", "error", err)
	}
	for _, m := range a.conf.Allow {
		if why := x.cannot(m); why != "" {
			slog.Error("a measure is allowed, but not possible here", "measure", m, "reason", why)
			a.problems[m] = problem{text: why}
			continue
		}
		x.can = append(x.can, m)
	}
	return x
}

func (x *actor) file() string { return filepath.Join(x.a.conf.DataDir, "isolated.json") }

func (x *actor) cannot(m string) string {
	if runtime.GOOS != "linux" && len(x.a.tools) == 0 {
		return "measures are only possible on Linux"
	}
	need := map[string]string{"block_ip": "nft", "isolate_host": "nft", "lock_user": "usermod"}[m]
	if need == "" {
		return ""
	}
	if _, err := exec.LookPath(x.a.tool(need)); err != nil {
		return need + " is not installed"
	}
	return ""
}

func (x *actor) state() (blocked int, isolated bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	return len(x.blocks), x.Isolated
}

func command(ctx context.Context, stdin, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.Stdin = strings.NewReader(stdin)
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, bytes.TrimSpace(out[:min(len(out), 300)]))
	}
	return nil
}

func (x *actor) do(ctx context.Context, o wire.Order) wire.Result {
	undo := o.Status == "undoing"
	if !slices.Contains(x.can, o.Kind) {
		return wire.Result{Result: "the configuration of this machine does not allow it"}
	}
	var err error
	done := ""
	switch o.Kind {
	case "kill_process":
		done, err = x.kill(o.Target)
	case "lock_user":
		done, err = x.lock(ctx, o.Target, undo)
	case "isolate_host":
		done, err = x.isolate(ctx, !undo)
	case "quarantine_file":
		done, err = x.quarantine(o.Target, undo)
	default:
		err = errors.New("this version of the agent does not know it")
	}
	if err != nil {
		return wire.Result{Result: err.Error()}
	}
	return wire.Result{OK: true, Result: done}
}

// kill ends a process. The target names number, start and program, because
// numbers are used again.
func (x *actor) kill(target string) (string, error) {
	f := strings.SplitN(target, " ", 3)
	if len(f) != 3 {
		return "", errors.New("the target has to be: number start program")
	}
	pid, err := strconv.Atoi(f[0])
	if err != nil || pid < 2 || pid == os.Getpid() {
		return "", errors.New("this process cannot be ended")
	}
	// The handle comes first: it stays with this process, even when the number is
	// given to another one between the check and the end.
	h, err := os.FindProcess(pid)
	if err != nil {
		return "the process has ended already", nil
	}
	defer func() { _ = h.Release() }()
	fs := &procfs{root: x.a.proc}
	p, ok := fs.stat(pid)
	if !ok {
		return "the process has ended already", nil
	}
	if fs.fill(&p); p.exe == "" {
		p.exe = p.name
	}
	// The server knows the program as it was reported, with secrets masked.
	if strconv.FormatUint(p.start, 10) != f[1] || p.exe != f[2] && told(p.exe) != f[2] || p.kernelThread {
		return "", errors.New("the number belongs to another process by now")
	}
	if err := h.Kill(); err != nil {
		return "", err
	}
	return fmt.Sprintf("process %d (%s) was ended", pid, p.exe), nil
}

var userName = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}\$?$`)

func (x *actor) lock(ctx context.Context, name string, undo bool) (string, error) {
	if !userName.MatchString(name) {
		return "", errors.New("this is not the name of a user")
	}
	u, err := user.Lookup(name)
	if err != nil {
		return "", errors.New("there is no such user on this machine")
	}
	if u.Uid == "0" {
		return "", errors.New("the agent does not lock users with the rights of root")
	}
	if me, err := user.Current(); err == nil && me.Uid == u.Uid {
		return "", errors.New("the agent runs as this user")
	}
	if undo {
		// The expiry first, and on its own: usermod refuses to "unlock" an account
		// that never had a password, and then would not change anything at all.
		if err := x.run(ctx, "", x.a.tool("usermod"), "--expiredate", "", "--", name); err != nil {
			return "", err
		}
		if err := x.run(ctx, "", x.a.tool("usermod"), "--unlock", "--", name); err != nil {
			return "the user can log in again, but the password stays locked: " + err.Error(), nil
		}
		return "the user can log in again", nil
	}
	// The expiry also stops logins with a key, which a locked password does not.
	if err := x.run(ctx, "", x.a.tool("usermod"), "--lock", "--expiredate", "1", "--", name); err != nil {
		return "", err
	}
	if _, err := exec.LookPath(x.a.tool("loginctl")); err == nil {
		if err := x.run(ctx, "", x.a.tool("loginctl"), "terminate-user", name); err != nil {
			return "the user is locked; sessions may still be open: " + err.Error(), nil
		}
		return "the user is locked and the sessions have ended", nil
	}
	return "the user is locked; sessions that are open go on", nil
}

// isolate cuts the machine off, or ends that. Afterwards the server has to be
// reachable over a new connection. If it is not, the isolation is taken back at
// once: nobody could end it any more, or would hear that it has worked.
func (x *actor) isolate(ctx context.Context, on bool) (string, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	was := x.Isolated
	back := func(err error) (string, error) {
		x.Isolated = was
		// Also while the agent is being stopped: an isolation that nobody can end
		// must not stay in the kernel.
		if e := x.apply(context.WithoutCancel(ctx), true); e != nil {
			err = fmt.Errorf("%w; and it could not be taken back: %w", err, e)
		}
		return "", errors.Join(err, writeFile(x.file(), []byte(strconv.FormatBool(was))))
	}
	x.Isolated = on
	if err := x.apply(ctx, true); err != nil {
		x.Isolated = was
		return "", err
	}
	if err := writeFile(x.file(), []byte(strconv.FormatBool(on))); err != nil {
		return back(err)
	}
	if !on {
		return "the isolation has ended", nil
	}
	var err error
	for range 3 {
		try, cancel := context.WithTimeout(ctx, x.reach)
		err = x.a.link.again(try, x.seq)
		cancel()
		if err == nil {
			break
		}
	}
	if err != nil {
		return back(fmt.Errorf("the server could not be reached through the isolation, so it was taken back: %w", err))
	}
	if x.a.link.proxied() {
		return "only the proxy that leads to the Tameng server can be reached now, and through it whatever the proxy allows", nil
	}
	return "only the Tameng server can be reached now", nil
}

// keep restores the isolation after a start of the machine, which empties the
// tables of the kernel. The server is asked first, because its address may have
// changed. If contact failed, the last address that worked is used.
func (x *actor) keep(ctx context.Context, contact error) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	way := filepath.Join(x.a.conf.DataDir, "server.json")
	if contact == nil {
		if err := x.a.link.remember(way); err != nil {
			slog.Warn("the address of the server could not be saved", "error", err)
		}
	}
	if !x.Isolated || x.applied != "" && (contact != nil || time.Since(x.at) < rewriteAfter) || !slices.Contains(x.can, "isolate_host") {
		return nil
	}
	var no *refused // an answer, so the address is right
	if contact != nil && !errors.As(contact, &no) {
		if err := x.a.link.recall(way); err != nil {
			return err
		}
	}
	return x.apply(ctx, true)
}

// follow keeps the blocked addresses the same as on the server.
func (x *actor) follow(ctx context.Context) error {
	return every(ctx, 5*x.a.fast, func() error {
		x.mu.Lock()
		since := x.seq
		x.mu.Unlock()
		var out wire.Decisions
		if err := x.a.link.json(ctx, "GET", fmt.Sprintf("/enforce/decisions?since=%d", since), nil, &out); err != nil {
			x.a.outcome(err)
			out.Last = since // what is known stays, and what has ended still ends
		}
		x.mu.Lock()
		defer x.mu.Unlock()
		if out.Full {
			clear(x.blocks)
		}
		for _, d := range out.Items {
			if d.Kind != "ip" && d.Kind != "network" {
				continue
			}
			if delete(x.blocks, d.Value); d.Active {
				x.blocks[d.Value] = d
			}
		}
		x.seq = out.Last
		for k, d := range x.blocks {
			if !d.Until.IsZero() && time.Now().After(d.Until) {
				delete(x.blocks, k)
			}
		}
		return x.apply(ctx, false)
	})
}

// rewriteAfter is when the table is written again although nothing has changed:
// "nft flush ruleset", as a reload of nftables does, removes it without a word.
const rewriteAfter = time.Minute

// apply replaces the own table of nftables as a whole. Tables of others are not
// touched, and without a change nothing happens for a while.
func (x *actor) apply(ctx context.Context, must bool) error {
	servers := x.a.link.server()
	if x.Isolated && len(servers) == 0 {
		if must {
			return errors.New("the address of the server is not known, so the machine would be lost")
		}
		return nil // after a start: the first contact comes first
	}
	script := ruleset(x.blocks, servers, x.Isolated)
	stale := time.Since(x.at) >= rewriteAfter && (len(x.blocks) > 0 || x.Isolated)
	if script == x.applied && !stale || x.applied == "" && len(x.blocks) == 0 && !x.Isolated && !must {
		return nil
	}
	if err := x.run(ctx, script, x.a.tool("nft"), "-f", "-"); err != nil {
		return err
	}
	x.applied, x.at = script, time.Now()
	return nil
}

const table = "inet tameng_agent"

// ruleset writes the table. The first two lines make sure that the old one is
// removed in the same step, whether there was one or not.
func ruleset(blocks map[string]wire.Decision, servers []netip.AddrPort, isolated bool) string {
	var four, six []string
	for v := range blocks {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			a, err := netip.ParseAddr(v)
			if err != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().IsLoopback() || p.Bits() < 8 || slices.ContainsFunc(servers, func(s netip.AddrPort) bool { return p.Contains(s.Addr()) }) {
			continue // whatever the server says, the machine must stay reachable
		}
		s := p.Masked().String()
		if p.IsSingleIP() {
			s = p.Addr().String()
		}
		if p.Addr().Is4() {
			four = append(four, s)
		} else {
			six = append(six, s)
		}
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("table %s", table)
	w("delete table %s", table)
	w("table %s {", table)
	for _, s := range []struct {
		name, kind string
		l          []string
	}{{"blocked4", "ipv4_addr", four}, {"blocked6", "ipv6_addr", six}} {
		slices.Sort(s.l)
		w("  set %s {\n    type %s\n    flags interval\n    auto-merge", s.name, s.kind)
		if len(s.l) > 0 {
			w("    elements = { %s }", strings.Join(s.l, ", "))
		}
		w("  }")
	}
	for _, chain := range []string{"input", "forward"} { // containers get their traffic through forward
		w("  chain %s {\n    type filter hook %s priority -150; policy accept;", chain, chain)
		w("    ip saddr @blocked4 drop\n    ip6 saddr @blocked6 drop")
		if isolated {
			if chain == "input" {
				w("    iif lo accept")
				for _, s := range servers {
					w("    %s saddr %s tcp sport %d ct state established accept", family(s.Addr()), s.Addr(), s.Port())
				}
				w("    udp sport 67 udp dport 68 accept") // or the machine loses its address
				w("    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept")
			}
			w("    drop")
		}
		w("  }")
	}
	if isolated {
		w("  chain output {\n    type filter hook output priority -150; policy accept;\n    oif lo accept")
		for _, s := range servers {
			w("    %s daddr %s tcp dport %d accept", family(s.Addr()), s.Addr(), s.Port())
		}
		w("    udp sport 68 udp dport 67 accept")
		w("    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept\n    drop\n  }")
	}
	w("}")
	return b.String()
}

func family(a netip.Addr) string {
	if a.Is4() {
		return "ip"
	}
	return "ip6"
}
