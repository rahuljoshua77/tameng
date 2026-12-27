package main

import (
	"errors"
	"flag"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
	"github.com/rahuljoshua77/tameng/internal/guard"
	"github.com/rahuljoshua77/tameng/internal/heal"
	"github.com/rahuljoshua77/tameng/internal/logs"
)

// readLogs judges old logs and prints who would have been blocked. Nothing is
// sent anywhere and nothing is changed.
func readLogs(args []string) error {
	fs := flag.NewFlagSet("logs", flag.ExitOnError)
	list := fs.String("list", "", "print only the addresses, as "+strings.Join(config.ExportFormats, ", "))
	most := fs.Int("n", 25, "number of visitors to show")
	_ = fs.Parse(args)
	if fs.NArg() == 0 {
		return errors.New("name one or more log files, or - for standard input")
	}
	if *list != "" && !slices.Contains(config.ExportFormats, *list) {
		return fmt.Errorf("-list must be one of %s", strings.Join(config.ExportFormats, ", "))
	}
	now := time.Time{}
	clock := func() time.Time { return now }
	priv, err := core.NewPrivacy([]byte(core.NewRef() + core.NewRef() + core.NewRef() + core.NewRef()))
	if err != nil {
		return err
	}
	track, err := behaviour.New(behaviour.Config{}, clock)
	if err != nil {
		return err
	}
	b := brain.New(brain.Config{}, clock, track, nil, nil, heal.Benign())
	cfg := config.Default()
	cfg.Mode, cfg.Challenge = "enforce", "off"
	g, err := guard.New(cfg, priv, b, nil, clock)
	if err != nil {
		return err
	}
	names := map[string]netip.Addr{}
	var first time.Time
	kinds := map[logs.Kind]int{}
	blocked := map[netip.Addr]guard.Banned{}
	g.OnBlock = func(ip netip.Addr, b decide.BlockEntry) {
		blocked[ip] = guard.Banned{Network: guard.Customer(ip), Until: b.Until, Method: b.Method}
	}
	lines, events := 0, 0
	for _, name := range fs.Args() {
		in := os.Stdin
		if name != "-" {
			if in, err = os.Open(name); err != nil {
				return err
			}
		}
		n, e, err := logs.Scan(in, func(e logs.Event) {
			if e.Time.IsZero() {
				e.Time = now.Add(time.Second)
			}
			if first.IsZero() {
				if e.Time.Year() < 1970 {
					e.Time = time.Now()
				}
				first = e.Time
			}
			if e.Time.After(now) {
				now = e.Time
			}
			kinds[e.Kind]++
			names[guard.AddressKey(priv, e.IP)] = e.IP
			g.Witness(e)
		})
		if name != "-" {
			in.Close()
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		lines, events = lines+n, events+e
	}
	incidents := b.List("", 0)
	if *list != "" {
		out := slices.Collect(maps.Values(blocked))
		slices.SortFunc(out, func(a, b guard.Banned) int { return a.Network.Addr().Compare(b.Network.Addr()) })
		fmt.Print(guard.Render(slices.CompactFunc(out, func(a, b guard.Banned) bool { return a.Network == b.Network }), *list))
		return nil
	}
	fmt.Printf("%d lines, %d of them say something about a visitor: %d requests, %d logins, %d refused connections\n", lines, events, kinds[logs.Request], kinds[logs.Login], kinds[logs.Knock])
	if events == 0 {
		return errors.New("no line has a format that Tameng knows, see docs/logs.md")
	}
	fmt.Printf("From %s to %s, %d addresses, %d of them would have been blocked\n\n", first.Format("2006-01-02 15:04"), now.Format("2006-01-02 15:04"), len(names), len(blocked))
	if len(incidents) == 0 {
		fmt.Println("Nothing suspicious.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ADDRESS\tVERDICT\tWHAT\tREQUESTS\tLAST SEEN\tSTRONGEST SIGN")
	for i, in := range incidents {
		if i == *most {
			break
		}
		m, _ := core.MethodByID(in.Method)
		verdict := "watch"
		if _, ok := blocked[names[in.Address]]; ok {
			verdict = "block"
		}
		sign := ""
		top := 0.0
		for _, f := range in.Findings {
			if f.Confidence > top {
				top, sign = f.Confidence, f.Rule+": "+f.Evidence
			}
		}
		if len(sign) > 70 {
			sign = strings.ToValidUTF8(sign[:70], "") + "…"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\n", names[in.Address], verdict, m.Name, in.Requests, in.Last.Format("01-02 15:04"), sign)
	}
	_ = w.Flush()
	if n := len(incidents) - *most; n > 0 {
		fmt.Printf("and %d more, use -n to see them\n", n)
	}
	return nil
}
