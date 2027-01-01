package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
	"github.com/rahuljoshua77/tameng/internal/firewall"
	"github.com/rahuljoshua77/tameng/internal/guard"
	"github.com/rahuljoshua77/tameng/internal/logs"
	"github.com/rahuljoshua77/tameng/internal/system"
)

// What a single machine needs: to see who is blocked, to change it, and to have
// Tameng run from every start on.

const addressFile = "admin.addr"

func terminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// announce prints every new block to whoever watches the terminal.
func announce(cfg config.Config) func(netip.Addr, decide.BlockEntry) {
	handed := cfg.Firewall || len(cfg.Blocklists) > 0 || len(cfg.Connectors) > 0
	return func(ip netip.Addr, b decide.BlockEntry) {
		what := "blocked"
		if b.Observed || cfg.Listen == config.Off && (!handed || b.Sealed == "") {
			what = "would block"
		}
		m, _ := core.MethodByID(b.Method)
		fmt.Printf("%s  %s %s for %s: %s\n", time.Now().Format(time.TimeOnly), what, ip, short(time.Until(b.Until)), m.Name)
	}
}

func short(d time.Duration) string {
	if d = d.Round(time.Minute); d < time.Minute {
		return "a moment"
	}
	if d >= 48*time.Hour {
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
	return strings.TrimSuffix(strings.TrimSuffix(d.String(), "0s"), "h0m") + map[bool]string{true: "h"}[d >= time.Hour && d%time.Hour == 0]
}

// running is a Tameng that runs on this machine.
type running struct {
	dir, url, token string
	priv            *core.Privacy
}

// find looks for a running Tameng, by its data directory.
func find(dir string) (*running, error) {
	dirs := []string{dir}
	if dir == "" {
		dirs = []string{"tameng-data", "data", watchData}
	}
	for _, d := range dirs {
		raw, err := os.ReadFile(filepath.Join(d, addressFile))
		if errors.Is(err, os.ErrPermission) {
			return nil, fmt.Errorf("%s belongs to somebody else: run it with sudo", d)
		} else if err != nil {
			continue
		}
		host, port, err := net.SplitHostPort(strings.TrimSpace(string(raw)))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Join(d, addressFile), err)
		}
		if ip, err := netip.ParseAddr(host); err == nil && ip.IsUnspecified() {
			host = "127.0.0.1"
		}
		// A running Tameng has written these files, unless its keys come from the
		// environment. Making new ones here would leave files of the wrong user
		// and then fail with a message that does not say why.
		for _, k := range [][2]string{{"TAMENG_ADMIN_TOKEN", "admin.token"}, {"TAMENG_SECRET", "secret.key"}} {
			if _, err := os.Stat(filepath.Join(d, k[1])); os.Getenv(k[0]) == "" && errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("the Tameng of %s takes %s from its environment; set it here too", d, k[0])
			}
		}
		token, err := config.Secret("TAMENG_ADMIN_TOKEN", d, "admin.token", 24)
		if err != nil {
			return nil, err
		}
		priv, err := privacy(config.Config{DataDir: d})
		if err != nil {
			return nil, err
		}
		return &running{d, "http://" + net.JoinHostPort(host, port), string(token), priv}, nil
	}
	return nil, errors.New("no running Tameng was found; name its data directory with -data, or start one: sudo tameng watch -firewall")
}

func (r *running) ask(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	q, err := http.NewRequest(method, r.url+path, body)
	if err != nil {
		return err
	}
	q.Header.Set("Authorization", "Bearer "+r.token)
	q.Header.Set("X-Tameng", "1")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(q)
	if err != nil {
		return fmt.Errorf("the Tameng of %s does not answer: %w", r.dir, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// address returns whom a block concerns, or an invalid one when the block names
// a browser, a session or an account only.
func (r *running) address(b decide.BlockEntry) netip.Addr {
	if b.Sealed == "" {
		return netip.Addr{}
	}
	plain, err := r.priv.Open(b.Sealed)
	if err != nil {
		return netip.Addr{}
	}
	ip, _ := netip.ParseAddr(plain)
	return ip
}

// parse reads flags before and after what they belong to: people write
// "block 192.0.2.1 -for 2h".
func parse(fs *flag.FlagSet, args []string) (rest []string) {
	for {
		_ = fs.Parse(args)
		if fs.NArg() == 0 {
			return rest
		}
		rest, args = append(rest, fs.Arg(0)), fs.Args()[1:]
	}
}

func oneAddress(rest []string, example string) (netip.Addr, error) {
	if len(rest) != 1 {
		return netip.Addr{}, fmt.Errorf("name one address, for example: %s", example)
	}
	ip, err := netip.ParseAddr(rest[0])
	if err != nil {
		return ip, fmt.Errorf("%q is not an IP address", rest[0])
	}
	return ip.Unmap(), nil
}

func showBlocks(args []string) error {
	fs := flag.NewFlagSet("blocks", flag.ExitOnError)
	data := fs.String("data", "", "data directory of the running Tameng")
	_ = parse(fs, args)
	r, err := find(*data)
	if err != nil {
		return err
	}
	var list []decide.BlockEntry
	if err := r.ask("GET", "/api/blocks", nil, &list); err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Println("Nobody is blocked.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "WHO\tENDS IN\tWHAT\tWHY")
	for _, b := range list {
		who := b.Scope + " " + b.Key
		if ip := r.address(b); ip.IsValid() {
			who = guard.Customer(ip).String()
			if ip.Is4() {
				who = ip.String()
			}
		}
		m, _ := core.MethodByID(b.Method)
		what := m.Name
		if b.Manual {
			what = "by hand"
		}
		if b.Observed {
			what += " (only observed)"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", who, short(time.Until(b.Until)), what, b.Reason)
	}
	return w.Flush()
}

func blockOne(args []string) error {
	fs := flag.NewFlagSet("block", flag.ExitOnError)
	data := fs.String("data", "", "data directory of the running Tameng")
	long := fs.Duration("for", 24*time.Hour, "how long, at most 720h")
	why := fs.String("why", "blocked on the command line", "reason, for the record")
	ip, err := oneAddress(parse(fs, args), "tameng block 192.0.2.1 -for 2h")
	if err != nil {
		return err
	}
	if *long < time.Minute {
		return errors.New("-for is at least 1m, for example: tameng block 192.0.2.1 -for 2h")
	}
	r, err := find(*data)
	if err != nil {
		return err
	}
	var b decide.BlockEntry
	if err := r.ask("POST", "/api/blocks", map[string]any{"address": ip.String(), "minutes": int(long.Minutes()), "reason": *why}, &b); err != nil {
		return err
	}
	fmt.Printf("%s is blocked until %s. To take it back: tameng unblock %s\n", ip, b.Until.Local().Format("2006-01-02 15:04"), ip)
	return nil
}

func unblock(args []string) error {
	fs := flag.NewFlagSet("unblock", flag.ExitOnError)
	data := fs.String("data", "", "data directory of the running Tameng")
	ip, err := oneAddress(parse(fs, args), "tameng unblock 192.0.2.1")
	if err != nil {
		return err
	}
	r, err := find(*data)
	if err != nil {
		return err
	}
	var list []decide.BlockEntry
	if err := r.ask("GET", "/api/blocks", nil, &list); err != nil {
		return err
	}
	key, n := guard.AddressKey(r.priv, ip), 0
	for _, b := range list {
		if a := r.address(b); b.Key != key && (!a.IsValid() || guard.Customer(a) != guard.Customer(ip)) {
			continue
		}
		if err := r.ask("DELETE", "/api/blocks/"+url.PathEscape(b.Key), nil, nil); err != nil {
			return err
		}
		n++
	}
	if n == 0 {
		return fmt.Errorf("%s is not blocked", ip)
	}
	fmt.Printf("%s can come in again.\n", ip)
	return nil
}

// doctor looks at this machine and says what to do next.
func doctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	data := fs.String("data", "", "data directory of a running Tameng")
	_ = fs.Parse(args)
	line := func(ok bool, what, text string) {
		fmt.Printf("  %s  %-9s %s\n", map[bool]string{true: "ok", false: "--"}[ok], what, text)
	}
	found, locked := logs.Discover()
	for _, f := range found {
		line(true, "log", f)
	}
	for _, f := range locked {
		line(false, "log", f+" may not be read by this user, sudo helps")
	}
	if len(found)+len(locked) == 0 {
		line(false, "log", "no known log was found; name yours: tameng watch FILE")
	}
	wall := firewall.Ready(context.Background())
	if wall == nil {
		line(true, "firewall", "nftables works")
	} else {
		line(false, "firewall", wall.Error())
	}
	if free, total, ok := system.Disk("/"); ok {
		line(free > 1<<30, "disk", fmt.Sprintf("%.1f of %.1f GB free", float64(free)/(1<<30), float64(total)/(1<<30)))
	}
	r, err := find(*data)
	if err == nil {
		var list []decide.BlockEntry
		if err = r.ask("GET", "/api/blocks", nil, &list); err == nil {
			line(true, "running", fmt.Sprintf("dashboard %s, %d blocked", r.url, len(list)))
		}
	}
	if err != nil {
		line(false, "running", err.Error())
	}
	fmt.Println()
	switch {
	case err == nil:
		fmt.Println("Tameng runs. Who is blocked: tameng blocks")
	case runtime.GOOS != "linux":
		fmt.Println("Next: tameng protect http://127.0.0.1:3000 in front of a website, or tameng server run -demo")
	case wall != nil || len(found) == 0:
		fmt.Println("Next: see to the lines with --, then: sudo tameng watch -firewall")
	default:
		fmt.Println("Next: tameng watch only shows attackers, sudo tameng watch -firewall blocks them,\nand sudo tameng watch -install does so from every start of the machine on")
	}
	return nil
}

const (
	watchConfig = "/etc/tameng/watch.json"
	watchData   = "/var/lib/tameng-watch"
	watchUnit   = "/etc/systemd/system/tameng-watch.service"
	watchName   = "tameng-watch"
)

// The service is root, but may do only two of the things that root may: change
// the network filter and read logs. It can write to its own directories only.
const unitText = `# Written by "tameng watch -install". To take it back: tameng watch -remove
[Unit]
Description=Tameng follows the logs of this machine and blocks attackers
Documentation=https://github.com/rahuljoshua77/tameng
Wants=network-online.target
After=network-online.target nftables.service

[Service]
Environment=GOMEMLIMIT=200MiB
ExecStart=%s serve -config ` + watchConfig + `
Restart=always
RestartSec=2
TimeoutStopSec=30
MemoryMax=400M
StateDirectory=tameng-watch
StateDirectoryMode=0700
ReadWritePaths=/etc/tameng
CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_READ_SEARCH
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=yes
LockPersonality=yes
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
`

func installWatch(cfg config.Config) error {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("this machine does not run systemd; let its own service manager start: tameng watch -firewall")
	}
	if os.Geteuid() != 0 {
		return errors.New("installing a service needs root: run it with sudo")
	}
	for _, e := range cfg.Blocklists {
		for _, hidden := range []string{"/home/", "/root/", "/tmp/"} {
			if strings.HasPrefix(e.File, hidden) {
				return fmt.Errorf("the service cannot write below %s; name a list elsewhere, such as %s/blocked.txt", hidden, watchData)
			}
		}
	}
	exe, err := program()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(watchConfig), 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(watchConfig); err == nil {
		fmt.Printf("Kept       %s, which was there already\n", watchConfig)
	} else {
		friends := append([]config.Allow{}, cfg.AllowNetworks...)
		if ip := firewall.Operator(); ip.IsValid() {
			friends = append(friends, config.Allow{CIDR: ip.String(), Reason: "from here Tameng was installed on " + time.Now().Format(time.DateOnly)})
			fmt.Printf("Allows     %s, from where you are logged in. Change allow_networks if others use it too\n", ip)
		}
		settings := map[string]any{"listen": config.Off, "mode": "enforce", "firewall": true, "data_dir": watchData,
			"logs": map[string]any{"files": cfg.Logs.Files, "syslog": cfg.Logs.Syslog}, "allow_networks": friends}
		if len(cfg.Blocklists) > 0 {
			settings["blocklists"] = cfg.Blocklists
		}
		raw, err := json.MarshalIndent(settings, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(watchConfig, append(raw, '\n'), 0o600); err != nil {
			return err
		}
		fmt.Printf("Wrote      %s\n", watchConfig)
	}
	installed, err := config.Load(watchConfig)
	if err != nil {
		return err
	}
	unit := fmt.Sprintf(unitText, exe)
	for _, e := range installed.Blocklists { // the service may write only where it is told
		unit = strings.Replace(unit, "ReadWritePaths=", fmt.Sprintf("ReadWritePaths=%q ", "-"+filepath.Dir(e.File)), 1)
	}
	if err := os.WriteFile(watchUnit, []byte(unit), 0o644); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", watchName}, {"restart", watchName}} {
		if err := systemctl(args...); err != nil {
			return err
		}
	}
	for range 50 { // until it answers, or 10 seconds
		if r, err := find(watchData); err == nil && r.ask("GET", "/api/blocks", nil, nil) == nil {
			fmt.Printf("Runs       %s, now and after every start\n\nWho is blocked  sudo tameng blocks\nLet somebody in sudo tameng unblock IP\nWhat it says    journalctl -u %s\nTake it back    sudo tameng watch -remove\n", watchName, watchName)
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("the service was installed but does not answer; see: journalctl -u %s", watchName)
}

func removeWatch() error {
	if os.Geteuid() != 0 {
		return errors.New("removing a service needs root: run it with sudo")
	}
	if _, err := os.Stat(watchUnit); err != nil {
		return errors.New("the service is not installed")
	}
	if err := systemctl("disable", "--now", watchName); err != nil {
		return err
	}
	if err := os.Remove(watchUnit); err != nil {
		return err
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	fmt.Printf("The service is gone, and nobody is blocked any more.\nLeft in place: %s and %s\n", watchConfig, watchData)
	return nil
}

func systemctl(args ...string) error {
	if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return nil
}

// program returns where this program is. A service cannot start one from the
// home of a user, so it gets a copy then.
func program() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return "", err
	}
	if strings.HasPrefix(exe, "/usr/") || strings.HasPrefix(exe, "/opt/") {
		return exe, nil
	}
	const to = "/usr/local/bin/tameng"
	raw, err := os.ReadFile(exe)
	if err != nil {
		return "", err
	}
	if err := core.WriteFile(to, raw); err != nil {
		return "", err
	}
	fmt.Printf("Copied     the program to %s\n", to)
	return to, os.Chmod(to, 0o755)
}
