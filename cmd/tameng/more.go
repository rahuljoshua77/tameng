package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/journal"
	"github.com/rahuljoshua77/tameng/internal/soc/agent"
)

// hashPassword reads a password from the input, so that it stands neither in the
// history of the shell nor in the list of processes.
func hashPassword() error {
	fmt.Fprint(os.Stderr, "Password, then Enter (it is visible): ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if p := strings.TrimRight(line, "\r\n"); len(p) >= 12 && len(p) <= 256 {
		var h string
		if h, err = core.HashPassword(p); err == nil {
			fmt.Println(h)
		}
		return err
	}
	return errors.New("a password needs 12 to 256 characters")
}

// channelKey makes the pair of keys for a channel of rules.
func channelKey(file string) error {
	if file == "" {
		return errors.New("name the file for the private key, for example channel.key")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.WriteString(base64.StdEncoding.EncodeToString(priv.Seed()) + "\n"); err != nil {
		return errors.Join(err, f.Close())
	}
	fmt.Fprintf(os.Stderr, "The private key is in %s. Whoever has it decides what gateways refuse.\nThe public key, for rule_channels:\n", file)
	fmt.Println(base64.StdEncoding.EncodeToString(pub))
	return f.Close()
}

// signRules wraps a rule file up for publishing. The version is the time, so it
// grows by itself.
func signRules(file string) error {
	seed := os.Getenv("TAMENG_CHANNEL_KEY")
	if file == "" || seed == "" {
		return errors.New("name a rule file, and give the private key in TAMENG_CHANNEL_KEY")
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(seed))
	if err != nil || len(b) != ed25519.SeedSize {
		return errors.New("TAMENG_CHANNEL_KEY is not what tameng channel-key has written")
	}
	rules, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	now := time.Now()
	out, err := inspect.SignChannel(ed25519.NewKeyFromSeed(b), now.Unix(), now, rules)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(append(out, '\n'))
	return err
}

// readiness reads what was written down in observe mode and says what enforce mode
// would have done, and which refusals look like mistakes. A rule that would refuse
// many visitors on one page, each of them once or twice, has met the site and not
// an attacker: attackers are few and try many things.
func readiness(path string, days int) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	priv, err := privacy(cfg)
	if err != nil {
		return err
	}
	files, _ := filepath.Glob(filepath.Join(cfg.DataDir, "journal", "*.jsonl"))
	sort.Strings(files)
	since := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	type place struct {
		rule, route string
		n           int
		clients     map[string]int
	}
	places, seen, attackers := map[string]*place{}, map[string]bool{}, map[string]map[string]bool{}
	var first time.Time
	total, enforced := 0, 0
	for _, f := range files {
		if st, err := os.Stat(f); err != nil || st.ModTime().Before(since) {
			continue
		}
		err := journal.Read(f, priv, func(e journal.Entry, _ string) {
			if e.Time.Before(since) || e.Action == "" {
				return
			}
			if first.IsZero() || e.Time.Before(first) {
				first = e.Time
			}
			seen[e.Time.Format(time.DateOnly)] = true
			if e.Action != "deny" && e.Action != "block" {
				return
			}
			total++
			if e.Enforced {
				enforced++
			}
			if len(e.Rules) == 0 {
				return
			}
			k := e.Rules[0] + " " + e.Route
			p := places[k]
			if p == nil {
				p = &place{rule: e.Rules[0], route: e.Route, clients: map[string]int{}}
				places[k] = p
			}
			p.n++
			p.clients[e.Client]++
			if attackers[e.Client] == nil {
				attackers[e.Client] = map[string]bool{}
			}
			attackers[e.Client][e.Rules[0]] = true
		})
		if err != nil {
			return err
		}
	}
	if len(seen) == 0 {
		fmt.Printf("Nothing was recorded in the last %d days in %s.\n", days, filepath.Join(cfg.DataDir, "journal"))
		return nil
	}
	list := make([]*place, 0, len(places))
	var doubtful []*place
	for _, p := range places {
		list = append(list, p)
		single := 0
		for c, n := range p.clients {
			if n <= 2 && len(attackers[c]) == 1 {
				single++
			}
		}
		if len(p.clients) >= 5 && single*10 >= len(p.clients)*7 {
			doubtful = append(doubtful, p)
		}
	}
	by := func(a, b *place) int { return b.n - a.n }
	slices.SortFunc(list, by)
	slices.SortFunc(doubtful, by)
	fmt.Printf("Recorded on %d of the last %d days, the first on %s. Mode now: %s.\n\n", len(seen), days, first.Format("2 January 2006"), cfg.Mode)
	fmt.Printf("Requests that enforce mode refuses: %d, from %d visitors (%d were really refused).\n", total, len(attackers), enforced)
	for i, p := range list {
		if i == 10 {
			fmt.Printf("  ... and %d more\n", len(list)-i)
			break
		}
		fmt.Printf("  %6d  %-28s %-40s %d visitors\n", p.n, p.rule, p.route, len(p.clients))
	}
	fmt.Println()
	if len(doubtful) > 0 {
		fmt.Println("Look at these before you switch to enforce. Many visitors, each only once or twice, is what a mistake looks like:")
		for _, p := range doubtful {
			fmt.Printf("  %-28s %-40s %d visitors\n", p.rule, p.route, len(p.clients))
		}
		fmt.Println("If the requests are harmless, mark the incident as a mistake on the dashboard, or add an exception (docs/configuration.md#exceptions).")
	} else {
		fmt.Println("No rule looks like a mistake.")
	}
	if len(seen) < 7 {
		fmt.Printf("%d days are few. Wait until the site has seen a whole week, with whatever happens once a week or at the end of a month.\n", len(seen))
	} else if len(doubtful) == 0 {
		fmt.Println("Nothing in these records speaks against enforce mode.")
	}
	return nil
}

// audit prints how this machine is set up. It needs no server.
func audit(root, service string) error {
	list := agent.Audit(root)
	failed := 0
	for _, c := range list {
		if c.Result != "failed" {
			continue
		}
		failed++
		fmt.Printf("%-9s %s\n          found: %s\n          fix:   %s\n", c.Severity, c.Title, c.Detail, c.Fix)
	}
	fmt.Printf("%d of %d checks passed.\n", len(list)-failed, len(list))
	if service == "" {
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	packages, ecosystem, err := agent.Installed(ctx, root)
	if err != nil {
		return err
	}
	weak, err := agent.Vulnerable(ctx, service, ecosystem, packages)
	if err != nil {
		return err
	}
	fmt.Printf("\n%d packages of %s, %d with holes that an update closes:\n", len(packages), ecosystem, len(weak))
	for _, w := range weak {
		fmt.Printf("%-9s %4.1f  %s %s -> %s  (%d, such as %s)\n", w.Severity(), w.Score, w.Package.Source, w.Package.SrcVer, w.Fixed, len(w.IDs), w.IDs[len(w.IDs)-1])
	}
	return nil
}

// scan looks for malware in files and directories, without a server.
func scan(paths []string, rules string) error {
	if len(paths) == 0 {
		return errors.New("name the files or directories that should be looked at")
	}
	s, err := agent.NewScanner(strings.FieldsFunc(rules, func(r rune) bool { return r == ',' }), 64)
	if err != nil {
		return err
	}
	n, bad := s.Rules()
	for _, p := range bad {
		fmt.Fprintln(os.Stderr, "not used:", p)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	for i, p := range paths {
		if paths[i], err = filepath.Abs(p); err != nil {
			return err
		}
		if _, err := os.Stat(paths[i]); err != nil {
			return err
		}
	}
	found := 0
	files, err := s.Walk(ctx, "", paths, nil, nil, func(f *agent.Finding) {
		found++
		fmt.Printf("%-9s %-32s %s\n          %s\n          sha256 %s\n", f.Severity, f.Rule, f.Path, f.About, f.SHA256)
	})
	if err != nil {
		return err
	}
	fmt.Printf("%d files, %d rules, %d files with a finding.\n", files, n, found)
	return nil
}
