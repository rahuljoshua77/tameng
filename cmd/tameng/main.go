// Command tameng detects threats and responds to them: a gateway for web
// applications, a server that collects and correlates events of all machines,
// and an agent for these machines.
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/ai"
	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
	"github.com/rahuljoshua77/tameng/internal/firewall"
	"github.com/rahuljoshua77/tameng/internal/guard"
	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/journal"
	"github.com/rahuljoshua77/tameng/internal/lab"
	"github.com/rahuljoshua77/tameng/internal/logs"
	"github.com/rahuljoshua77/tameng/internal/notify"
)

const usage = `Tameng: threat detection and response for web applications and servers.

Everything in one place
  tameng server                  collect events, detect attacks, handle incidents;
                                 -demo shows it with the logs of an invented company
  tameng agent                   watch a machine and report to the server
  tameng rules                   test detection rules, or try them on a log file

In front of a web application
  tameng protect URL             protect the application at URL now, without a
                                 configuration file; -enforce refuses attacks
  tameng init                    write tameng.json
  tameng serve [-config FILE]    run the gateway and its dashboard
  tameng demo [-play]            try the gateway locally with a sample site
  tameng check-config            validate the configuration and point out gaps
  tameng check-rules FILE        validate your own rules before the gateway reads them
  tameng check-webhook           send a test message to the webhook
  tameng check-ai                test the OpenRouter key and models
  tameng pseudonym IP            find the pseudonym of an IP address
  tameng decoy PLACE             make a credential that only a thief will use, to hide
                                 in an app or a script of your site
  tameng journal FILE            read a daily log and decrypt its evidence
  tameng readiness [-days 14]    say what enforce mode would have refused so far, and
                                 which of it looks like a mistake
  tameng hash-password           prepare a password for sign_in
  tameng channel-key FILE        make the keys for a channel of signed rules
  tameng sign-rules FILE         sign a rule file for such a channel
  tameng health                  ask a running gateway whether it is ready

On one machine, without a server
  tameng doctor                  say what Tameng finds here, what is missing, and
                                 what to do next. Changes nothing
  tameng watch [FILE...]         follow the logs of this machine and show who attacks;
                                 -firewall blocks them (Linux, with sudo),
                                 -install does so from every start of the machine on,
                                 -remove takes that back, -list FILE feeds others
  tameng blocks                  who is blocked, why and for how long
  tameng block IP                block somebody yourself; -for 2h, -why TEXT
  tameng unblock IP              let somebody in again, at once
  tameng logs FILE...            find attackers in access logs and system logs;
                                 -list plain prints their addresses for a firewall

Measuring
  tameng eval FILE...            measure false positives with scenario files
  tameng scenarios               run the example attacks and print the outcome
  tameng drill                   work through the checklist of an AI pentest agent;
                                 -agents plays attackers that adapt to each answer
  tameng coverage                print the attack map as Markdown

  tameng version
  tameng licenses                licences of the libraries in this program
`

// The licences ask for their text to come along with the program. When a library
// changes, TestLicences says so.
//
//go:embed licenses.txt
var licenses string

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	if own := map[string]func([]string) error{"protect": protect, "watch": watchLogs, "logs": readLogs, "server": runServer, "agent": runAgent, "rules": runRules, "doctor": doctor, "blocks": showBlocks, "block": blockOne, "unblock": unblock}[os.Args[1]]; own != nil {
		if err := own(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		return
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	path := fs.String("config", "tameng.json", "configuration file")
	play := fs.Bool("play", false, "demo only: play visitors and attacks")
	days := fs.Int("days", 14, "readiness only: how far to look back")
	adapt := fs.Bool("agents", false, "drill only: play attackers that adapt, without and with protection")
	_ = fs.Parse(os.Args[2:])
	if os.Getenv("TAMENG_LOG") == "json" {
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = initConfig(*path)
	case "serve":
		var cfg config.Config
		if cfg, err = config.Load(*path); err == nil {
			err = serve(cfg, *path)
		}
	case "demo":
		err = demo(*play)
	case "check-config":
		err = checkConfig(*path)
	case "check-rules":
		err = checkRules(fs.Arg(0))
	case "check-webhook":
		err = checkWebhook(*path)
	case "health":
		err = health(*path)
	case "version":
		fmt.Println("tameng", versionString())
	case "licenses":
		fmt.Print(licenses)
	case "check-ai":
		err = checkAI(*path)
	case "eval":
		err = eval(fs.Args())
	case "scenarios":
		var list []lab.Outcome
		if list, err = lab.PlayAll(); err == nil {
			fmt.Print(lab.Markdown(list))
		}
	case "drill":
		err = drill(*adapt)
	case "coverage":
		coverage()
	case "pseudonym":
		err = pseudonym(*path, fs.Arg(0))
	case "decoy":
		err = decoy(*path, fs.Arg(0))
	case "hash-password":
		err = hashPassword()
	case "channel-key":
		err = channelKey(fs.Arg(0))
	case "sign-rules":
		err = signRules(fs.Arg(0))
	case "readiness":
		err = readiness(*path, *days)
	case "journal":
		err = readJournal(*path, fs.Arg(0))
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func initConfig(path string) error {
	raw, err := json.MarshalIndent(config.Default(), "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists and was not overwritten", path)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(raw, '\n'))
	fmt.Printf("Created %s. Set upstream and app.own_hosts, then run: tameng serve\n", path)
	return err
}

func privacy(cfg config.Config) (*core.Privacy, error) {
	secret, err := config.Secret("TAMENG_SECRET", cfg.DataDir, "secret.key", 32)
	if err != nil {
		return nil, err
	}
	return core.NewPrivacy(secret)
}

func demo(play bool) error {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	go func() { _ = http.Serve(l, lab.App()) }()
	dir, err := os.MkdirTemp("", "tameng-demo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	cfg := config.Default()
	cfg.Upstream, cfg.Mode, cfg.DataDir = "http://"+l.Addr().String(), "enforce", dir
	cfg.Listen, cfg.Admin = freePort(cfg.Listen), freePort(cfg.Admin)
	cfg.App.OwnHosts = []string{"localhost", "127.0.0.1"}
	cfg.TrustedProxies = []string{"127.0.0.1"} // lets X-Forwarded-For play different visitors
	cfg.AI.APIKey = os.Getenv("OPENROUTER_API_KEY")
	token, err := config.Secret("TAMENG_ADMIN_TOKEN", dir, "admin.token", 24)
	if err != nil {
		return err
	}
	fmt.Printf("Demo with a sample site. Its data is deleted when you stop it.\nDashboard token: %s\n\n", token)
	if play {
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			base := "http://" + cfg.Listen
			for range 50 { // serve below starts at the same moment
				if c, err := net.Dial("tcp", cfg.Listen); err == nil {
					c.Close()
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			lab.Live(base, stop, func(s string) { fmt.Println(s) })
		}()
	}
	return serve(cfg, "")
}

// freePort returns addr, or another local port when something already uses it.
func freePort(addr string) string {
	for _, a := range []string{addr, "127.0.0.1:0"} {
		if l, err := net.Listen("tcp", a); err == nil {
			defer l.Close()
			return l.Addr().String()
		}
	}
	return addr
}

func checkAI(path string) error {
	cfg, err := config.Load(path)
	if errors.Is(err, os.ErrNotExist) {
		cfg, err = config.Default(), nil
		cfg.AI.APIKey = os.Getenv("OPENROUTER_API_KEY")
	}
	if err != nil {
		return err
	}
	if cfg.AI.APIKey == "" {
		return errors.New("OPENROUTER_API_KEY is not set")
	}
	c := ai.NewClient(cfg.AI, time.Now)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	vs, err := c.Ping(ctx)
	for i, v := range vs {
		fmt.Printf("%-10s %-40s %s (%.2f)\n", []string{"Analyst", "Skeptic"}[i], v.Model, v.Verdict, v.Confidence)
	}
	fmt.Printf("Cost of this test: $%.6f\n", c.Usage().Spent)
	return err
}

func eval(files []string) error {
	if len(files) == 0 {
		return errors.New("name at least one scenario file")
	}
	var list []lab.Scenario
	for _, f := range files {
		s, err := lab.ReadScenarios(f)
		if err != nil {
			return err
		}
		list = append(list, s...)
	}
	rep, err := lab.Evaluate(list)
	if err != nil {
		return err
	}
	if rep.Benign > 0 {
		fmt.Printf("Normal traffic: %d of %d scenarios disturbed, %d of %d requests refused\n", rep.BenignStopped, rep.Benign, rep.RefusedRequests, rep.Requests)
		for _, r := range rep.Wrong {
			fmt.Printf("  disturbed    %-26s %-12s %d/%d  %s\n", r.Scenario.ID, r.Scenario.Class, r.Refused, r.Requests, r.Scenario.Why)
			for _, w := range r.Why {
				fmt.Println("                 " + w)
			}
		}
	}
	if rep.Attack > 0 {
		fmt.Printf("Attacks: %d of %d scenarios stopped\n", rep.AttackStopped, rep.Attack)
		for _, r := range rep.Missed {
			fmt.Printf("  missed       %-26s %-12s %s\n", r.Scenario.ID, r.Scenario.Class, r.Scenario.Why)
		}
	} else {
		fmt.Println("Attacks: not measured, these files have no scenario labelled attack")
	}
	return nil
}

func coverage() {
	status := map[string]string{"covered": "Detected", "partial": "Partly", "outside": "Out of reach"}
	fmt.Println("| Method | What the attacker does | What Tameng does | Permanent fix | Status | References |\n|---|---|---|---|---|---|")
	for _, m := range core.Catalog() {
		refs := strings.Join(append(append(append([]string{}, m.CWE...), m.WSTG...), m.Attack...), ", ")
		cell := func(s string) string { return strings.ReplaceAll(s, "|", `\|`) }
		fmt.Printf("| %s<br>`%s` | %s | %s | %s | %s | %s |\n", cell(m.Name), m.ID, cell(m.Attacker), cell(m.Defence), cell(m.Fix), status[m.Status], refs)
	}
}

func drill(adapt bool) error {
	if !adapt {
		list, err := lab.Drill()
		if err == nil {
			fmt.Print(lab.DrillMarkdown(list))
		}
		return err
	}
	slog.SetDefault(slog.New(slog.DiscardHandler)) // a hundred sites that start would fill the screen
	without, err := lab.Hunts("observe")
	if err != nil {
		return err
	}
	with, err := lab.Hunts("enforce")
	if err == nil {
		fmt.Print(lab.HuntsMarkdown(without, with))
	}
	return err
}

// decoy prints a credential for something that others can take apart. The key of
// the gateway makes it, so the gateway knows it without a list.
func decoy(path, place string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	priv, err := privacy(cfg)
	if err != nil {
		return err
	}
	key, err := guard.Planted(priv, place)
	if err != nil {
		return err
	}
	fmt.Println(key)
	fmt.Fprintln(os.Stderr, "Hide it where a real key would be, and never use it. Whoever sends it to your site has taken it from there.")
	return nil
}

func pseudonym(path, ip string) error {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return fmt.Errorf("not an IP address: %q", ip)
	}
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	priv, err := privacy(cfg)
	if err != nil {
		return err
	}
	fmt.Println(guard.AddressKey(priv, a))
	return nil
}

func readJournal(path, file string) error {
	if file == "" {
		return errors.New("name a log file, for example data/journal/events-20260101.jsonl")
	}
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	priv, err := privacy(cfg)
	if err != nil {
		return err
	}
	return journal.Read(file, priv, func(e journal.Entry, evidence string) {
		fmt.Printf("%s %-8s %s %-7s %.2f %s %s %s\n", e.Time.Format(time.DateTime), e.Event, e.Ref, e.Action, e.Score, e.Method, e.Route, e.Note)
		if evidence != "" {
			fmt.Println("    " + strings.ReplaceAll(evidence, "\n", "\n    "))
		}
	})
}

func checkConfig(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	through := cfg.Listen != config.Off
	if through {
		fmt.Printf("The configuration is valid. Mode %s, %s to %s.\n", cfg.Mode, cfg.Listen, cfg.Upstream)
	} else {
		fmt.Printf("The configuration is valid. Mode %s, no traffic goes through Tameng.\n", cfg.Mode)
	}
	note := func(yes bool, text string) {
		if yes {
			fmt.Println("  note:", text)
		}
	}
	note(cfg.Mode == "observe", "nothing is refused in observe mode.")
	note(cfg.Capture.Enabled && cfg.Capture.Plaintext, "capture.plaintext is on: addresses, device ids and requests stand readable in the log files. Limit who can read data_dir and its backups.")
	note(cfg.Capture.Enabled, "capture is on: addresses, device ids and requests of suspicious visitors are kept for "+fmt.Sprint(cfg.RetentionDays)+" days (0 is for ever). Have legal or compliance agree.")
	note(through && len(cfg.TrustedProxies) == 0, "trusted_proxies is empty. Behind a load balancer or CDN, all visitors would seem to share one address.")
	note(len(cfg.App.OwnHosts) == 0, "app.own_hosts is empty. Redirects to other hosts cannot be judged.")
	note(cfg.AI.Enabled && cfg.AI.APIKey == "", "OPENROUTER_API_KEY is not set, so the AI panel is off.")
	if cfg.RulesFile != "" {
		if _, err := guard.ReadRules(cfg.RulesFile); err != nil {
			return err
		}
	}
	for _, l := range cfg.SuspectLists {
		_, err := os.Stat(l)
		note(err != nil && !config.Remote(l), "the list of suspicious addresses "+l+" is missing. Tameng starts without it and reads it as soon as it exists.")
	}
	if cfg.Firewall {
		err := firewall.Ready(context.Background())
		note(err != nil, fmt.Sprintf("firewall is on, but does not work from here: %v", err))
	}
	note(cfg.Peers.Listen != "" && os.Getenv("TAMENG_SECRET") == "", "TAMENG_SECRET is not set. Instances that share blocks need the same one.")
	note(cfg.Notify.URL == "", "TAMENG_WEBHOOK_URL is not set, so nobody is told about incidents.")
	for _, f := range cfg.Logs.Files {
		if f != logs.Journald {
			in, err := os.Open(f)
			if err == nil {
				in.Close()
			}
			note(err != nil, fmt.Sprintf("the log %s cannot be read: %v", f, err))
		}
	}
	if !through {
		return nil
	}
	client := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if resp, err := client.Head(cfg.Upstream); err != nil {
		note(true, "the application does not answer from here: "+err.Error())
	} else {
		resp.Body.Close()
	}
	return nil
}

func checkRules(path string) error {
	if path == "" {
		return errors.New("name a rule file, see docs/rules.md")
	}
	own, err := guard.ReadRules(path)
	if err != nil {
		return err
	}
	builtIn := map[string]bool{}
	for _, k := range inspect.BuiltIn() {
		builtIn[k.ID] = true
	}
	fmt.Printf("%d rules are valid.\n", len(own))
	for _, k := range own {
		what := "records"
		if k.Confidence >= decide.BlockAt {
			what = "refuses, blocks the visitor"
		} else if k.Confidence >= decide.DenyAt {
			what = "refuses"
		}
		if k.Off {
			what = "switches off the built-in rule"
		} else if builtIn[k.ID] {
			what += ", replaces the built-in rule"
		}
		fmt.Printf("  %-32s %s  %s\n", k.ID, what, k.Title)
	}
	return nil
}

func checkWebhook(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	n := notify.New(cfg.Notify)
	if n == nil {
		return errors.New("TAMENG_WEBHOOK_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := n.Send(ctx, notify.Event{Event: "test", Text: "Tameng can reach this channel."}); err != nil {
		return err
	}
	fmt.Println("The webhook accepted a test message.")
	return nil
}

// health is for container health checks, where no other program is available.
func health(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(cfg.Admin)
	if err != nil {
		return err
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Get("http://" + net.JoinHostPort(host, port) + "/readyz")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("not ready: HTTP %d", resp.StatusCode)
	}
	return nil
}

// version is set by the release build.
var version string

func versionString() string {
	if version != "" {
		return version
	}
	rev := "development build"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				rev = "development build, commit " + s.Value[:min(12, len(s.Value))]
			}
		}
	}
	return rev
}
