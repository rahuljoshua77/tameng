package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/soc/agent"
	"github.com/rahuljoshua77/tameng/internal/soc/server"
)

const serverUsage = `tameng server: collects events, detects attacks and coordinates the response.

  tameng server run [-config FILE] [-demo]   run it; -demo uses an own directory
                                             with the logs of an invented company
  tameng server check [-config FILE]         validate the configuration
  tameng server restore [-config FILE] [-replace] [-skip-damaged] DIR
                                             put a backup in place; the server has
                                             to be stopped, and -replace moves the
                                             present database aside; with
                                             -skip-damaged, days whose events are
                                             damaged are left out
  tameng server password [-config FILE] NAME give somebody a new first password;
                                             the server has to be stopped
  tameng server fingerprint [-config FILE]   print what agents need to recognise it
  tameng server health [-config FILE]        say whether the server on this machine
                                             is ready, for containers

Without a file the server listens on 127.0.0.1:8443. All settings can be given
in the environment too, see docs/platform/configuration.md.
`

const agentUsage = `tameng agent: watches this machine and reports to the server.

  tameng agent join -server URL [-fingerprint F] [-config FILE] TOKEN
                                             join a server with a token from the
                                             dashboard (Endpoints, Add a machine)
  tameng agent run [-config FILE] [-server URL] [-fingerprint F]
                                             run it; the server is named here or
                                             in the file, as it was for join
  tameng agent check [-config FILE]          validate the configuration
  tameng agent audit [-vulnerabilities URL]  look once at how this machine is set up,
                                             without a server; with https://api.osv.dev
                                             also at holes in installed packages
  tameng agent scan [-rules FILES] PATH...   look once for malware, without a server
`

const rulesUsage = `tameng rules: work with detection rules in the Sigma format.

  tameng rules test FILE...                  check rules and run their tests
  tameng rules try [-format F] [-rules FILE] LOG...
                                             run a log through all rules, without a
                                             server and without storing anything
`

// subcommand takes the first word off, if there is one.
func subcommand(args []string, otherwise string) (string, []string) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") && args[0] != "-h" && args[0] != "--help" {
		return otherwise, args
	}
	return args[0], args[1:]
}

func platformLog() {
	if os.Getenv("TAMENG_LOG") == "json" {
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	}
}

func runServer(args []string) error {
	platformLog()
	cmd, args := subcommand(args, "run")
	fs := flag.NewFlagSet("server "+cmd, flag.ExitOnError)
	path := fs.String("config", os.Getenv("TAMENG_SERVER_CONFIG"), "configuration file")
	demo := fs.Bool("demo", false, "play the logs of an invented company")
	replace := fs.Bool("replace", false, "move the present database aside")
	skip := fs.Bool("skip-damaged", false, "leave out days whose events are damaged")
	_ = fs.Parse(args)
	switch cmd {
	case "run", "check", "restore", "password", "fingerprint", "health":
	case "help", "-h", "--help":
		fmt.Print(serverUsage)
		return nil
	default:
		fmt.Fprint(os.Stderr, serverUsage)
		return fmt.Errorf("there is no command %q", cmd)
	}
	conf, err := server.LoadConfig(*path)
	if err != nil {
		return err
	}
	switch cmd {
	case "check":
		fmt.Println("The configuration is valid.")
		return nil
	case "restore":
		if fs.NArg() != 1 {
			return errors.New("name the directory of the backup")
		}
		aside, left, err := server.Restore(conf, fs.Arg(0), *replace, *skip)
		if err != nil {
			return err
		}
		if aside != "" {
			fmt.Println("The database that was there is now in", aside)
		}
		if len(left) > 0 {
			fmt.Println("The events of these days are damaged and were put aside:", strings.Join(left, ", "))
		}
		fmt.Println("The backup is in place. Start the server.")
		return nil
	case "password":
		if fs.NArg() != 1 {
			return errors.New("name the user")
		}
		p, err := server.ResetPassword(conf, fs.Arg(0))
		if err != nil {
			return err
		}
		fmt.Printf("The new first password of %s is: %s\nIt has to be changed at the next login. A second factor was removed, and all sessions have ended.\n", fs.Arg(0), p)
		return nil
	case "health":
		return server.Healthy(conf)
	case "fingerprint":
		f, err := server.CertificateFingerprint(conf)
		if err == nil {
			fmt.Println(f)
		}
		return err
	}
	if *demo {
		if conf.DataDir, err = os.MkdirTemp("", "tameng-demo-"); err != nil {
			return err
		}
		defer os.RemoveAll(conf.DataDir)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s, err := server.Open(ctx, conf, versionString())
	if err != nil {
		return err
	}
	scheme := "https"
	if conf.TLS.Off {
		scheme = "http"
	}
	fmt.Printf("\n  Dashboard    %s://%s\n", scheme, s.Address)
	if s.FirstPassword != "" {
		fmt.Printf("  First login  admin / %s   (shown only now, and to be changed at the login)\n", s.FirstPassword)
	}
	if f := s.Fingerprint(); f != "" {
		fmt.Printf("  Fingerprint  %s\n", f)
	}
	fmt.Println()
	if *demo {
		fmt.Println("  This is a demonstration with invented logs. Everything is deleted at the end.")
		fmt.Println()
		go s.Play(ctx)
	}
	go inspect.Warm()
	return s.Run(ctx)
}

func runAgent(args []string) error {
	platformLog()
	cmd, args := subcommand(args, "run")
	fs := flag.NewFlagSet("agent "+cmd, flag.ExitOnError)
	path := fs.String("config", os.Getenv("TAMENG_AGENT_CONFIG"), "configuration file")
	url := fs.String("server", "", "address of the server")
	print := fs.String("fingerprint", "", "fingerprint of its certificate")
	root := fs.String("root", "/", "audit only: where the files of the machine are")
	osv := fs.String("vulnerabilities", "", "audit only: also ask this service about the installed packages, for example https://api.osv.dev")
	rules := fs.String("rules", "", "scan only: also use these rules of YARA, files or directories separated by commas")
	_ = fs.Parse(args)
	switch cmd {
	case "run", "join", "check":
	case "scan":
		return scan(fs.Args(), *rules)
	case agent.GatekeeperCommand: // the agent starts it for malware.prevent
		return agent.Gatekeeper(os.Stdin, os.Stdout)
	case "audit":
		return audit(*root, *osv)
	case "help", "-h", "--help":
		fmt.Print(agentUsage)
		return nil
	default:
		fmt.Fprint(os.Stderr, agentUsage)
		return fmt.Errorf("there is no command %q", cmd)
	}
	for name, v := range map[string]string{"SERVER": *url, "FINGERPRINT": *print} {
		if v != "" {
			if err := os.Setenv("TAMENG_AGENT_"+name, v); err != nil {
				return err
			}
		}
	}
	conf, err := agent.ReadConfig(*path)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	join := func(token string) error {
		if err := agent.Join(ctx, conf, token, versionString()); err != nil {
			return err
		}
		fmt.Printf("%s has joined %s.\n", conf.Name, conf.Server)
		return nil
	}
	switch cmd {
	case "check":
		fmt.Println("The configuration is valid.")
		return nil
	case "join":
		token := fs.Arg(0)
		if token == "" {
			token = os.Getenv("TAMENG_AGENT_TOKEN")
		}
		if token == "" {
			return errors.New("the token from the dashboard is missing")
		}
		return join(token)
	}
	if t := os.Getenv("TAMENG_AGENT_TOKEN"); t != "" && !agent.Joined(conf) { // for containers
		if err := join(t); err != nil {
			return err
		}
	}
	a, err := agent.New(conf, versionString())
	if err != nil {
		return err
	}
	return a.Run(ctx)
}

func runRules(args []string) error {
	cmd, args := subcommand(args, "help")
	fs := flag.NewFlagSet("rules "+cmd, flag.ExitOnError)
	format := fs.String("format", "", "how to read the log; found out without it")
	own := fs.String("rules", "", "file with rules that are tried together with the built-in ones")
	_ = fs.Parse(args)
	switch cmd {
	case "test":
		if fs.NArg() == 0 {
			return errors.New("name a file with rules")
		}
		var src strings.Builder
		for _, f := range fs.Args() {
			b, err := os.ReadFile(f)
			if err != nil {
				return err
			}
			src.WriteString("\n---\n" + strings.TrimSpace(string(b)) + "\n")
		}
		r, err := server.TestRules(context.Background(), strings.TrimPrefix(src.String(), "\n---\n"))
		if err != nil {
			return err
		}
		for _, t := range r.Tests {
			mark, note := "ok    ", t.Error
			if !t.OK() {
				mark = "FAILED"
				if note == "" {
					note = fmt.Sprintf("a finding was expected: %t, it came: %t", t.Want, t.Got)
				}
			}
			fmt.Printf("%s  %s: %s %s\n", mark, t.Rule, t.Test, note)
		}
		for _, a := range r.Advice {
			fmt.Println("note   ", a)
		}
		fmt.Printf("%d rules, %d tests, %d failed\n", len(r.IDs), len(r.Tests), r.Failed)
		if r.Failed > 0 {
			return errors.New("some tests have failed")
		}
		return nil
	case "try":
		return tryLogs(*own, *format, fs.Args())
	case "help", "-h", "--help":
		fmt.Print(rulesUsage)
		return nil
	}
	fmt.Fprint(os.Stderr, rulesUsage)
	return fmt.Errorf("there is no command %q", cmd)
}

func tryLogs(own, format string, files []string) error {
	src := ""
	if own != "" {
		b, err := os.ReadFile(own)
		if err != nil {
			return err
		}
		src = string(b)
	}
	if len(files) == 0 {
		return errors.New("name a log, or - for the standard input")
	}
	t, err := server.NewTrial(context.Background(), src)
	if err != nil {
		return err
	}
	for _, f := range files {
		in := io.ReadCloser(os.Stdin)
		if f != "-" {
			if in, err = os.Open(f); err != nil {
				return err
			}
		}
		s := bufio.NewScanner(in)
		s.Buffer(make([]byte, 1<<20), 4<<20)
		for s.Scan() {
			t.Line(s.Text(), format)
		}
		if err := errors.Join(s.Err(), in.Close()); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
	}
	r := t.End()
	fmt.Printf("%d lines, %d not understood, %d alerts, %s\n", r.Lines, r.Unknown, len(r.Alerts), r.Took.Round(time.Millisecond))
	var kinds []string
	for k, n := range r.Datasets {
		kinds = append(kinds, fmt.Sprintf("%s %d", k, n))
	}
	sort.Strings(kinds)
	fmt.Println("read as:", strings.Join(kinds, ", "))
	for _, a := range r.Alerts {
		fmt.Printf("\n%-8s  %s  (%s, confidence %.2f)\n          %s to %s, %d events\n          %s\n", a.Rule.Level, a.Rule.Title, a.Rule.ID, a.Confidence, a.First.Format("2006-01-02 15:04:05"), a.Last.Format("2006-01-02 15:04:05"), a.Count, a.Reason)
	}
	return nil
}
