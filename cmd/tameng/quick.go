package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/firewall"
	"github.com/rahuljoshua77/tameng/internal/logs"
)

// protect starts the gateway in front of an application without a
// configuration file.
func protect(args []string) error {
	fs := flag.NewFlagSet("protect", flag.ExitOnError)
	enforce := fs.Bool("enforce", false, "refuse attacks from the start instead of only reporting them")
	listen := fs.String("listen", "", "address for visitors (default 127.0.0.1:8080, or a free port)")
	data := fs.String("data", "tameng-data", "folder for keys, logs and what was learned")
	rest := parse(fs, args) // flags may stand after the address: tameng protect URL -enforce
	if len(rest) != 1 || rest[0] == "" {
		return errors.New("name the address of your application, for example: tameng protect http://127.0.0.1:3000")
	}
	target := rest[0]
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	cfg := config.Default()
	cfg.Upstream, cfg.DataDir = target, *data
	if *enforce {
		cfg.Mode = "enforce"
	}
	cfg.Listen, cfg.Admin = freePort(cfg.Listen), freePort(cfg.Admin)
	if *listen != "" {
		cfg.Listen = *listen
	}
	cfg.AI.APIKey = os.Getenv("OPENROUTER_API_KEY")
	if err := cfg.Validate(); err != nil {
		return err
	}
	return serve(cfg, "")
}

// watchLogs starts without any traffic going through Tameng: it follows the logs
// of this machine, or those that are named.
func watchLogs(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	data := fs.String("data", "tameng-data", "folder for keys, logs and what was learned")
	syslog := fs.String("syslog", "", "also take system log messages at this UDP address, for example 127.0.0.1:5514")
	list := fs.String("list", "", "keep the blocked addresses in this file, for a firewall or web server")
	format := fs.String("format", "plain", "format of that file: "+strings.Join(config.ExportFormats, ", "))
	drop := fs.Bool("firewall", false, "let the kernel of this machine drop what blocked addresses send (Linux)")
	install := fs.Bool("install", false, "do this from every start of the machine on, with -firewall")
	remove := fs.Bool("remove", false, "take back what -install did")
	var friends allowed
	fs.Var(&friends, "allow", "never block this address or network; can be repeated")
	_ = fs.Parse(args)
	if *remove {
		return removeWatch()
	}
	cfg := config.Default()
	cfg.Listen, cfg.Mode, cfg.DataDir = config.Off, "enforce", *data
	cfg.Logs = logs.Config{Files: fs.Args(), Syslog: *syslog}
	cfg.Firewall, cfg.AllowNetworks = *drop || *install, friends
	if cfg.Firewall {
		if err := firewall.Ready(context.Background()); err != nil {
			return err
		}
	}
	if len(cfg.Logs.Files) == 0 && *syslog == "" {
		found, locked := logs.Discover()
		for _, f := range locked {
			fmt.Printf("Not read   %s: no permission\n", f)
		}
		if len(found) == 0 {
			return errors.New("no known log was found, name the files: tameng watch /var/log/nginx/access.log")
		}
		cfg.Logs.Files = found
	}
	if *list != "" {
		path, err := filepath.Abs(*list)
		if err != nil {
			return err
		}
		cfg.Blocklists = []config.Export{{File: path, Format: *format}}
	}
	if *install {
		return installWatch(cfg)
	}
	cfg.Admin = freePort(cfg.Admin)
	cfg.AI.APIKey = os.Getenv("OPENROUTER_API_KEY")
	if err := cfg.Validate(); err != nil {
		return err
	}
	return serve(cfg, "")
}

// allowed collects the values of -allow.
type allowed []config.Allow

func (a *allowed) String() string { return "" }

func (a *allowed) Set(v string) error {
	if _, err := config.ParsePrefix(v); err != nil {
		return err
	}
	*a = append(*a, config.Allow{CIDR: v, Reason: "named with -allow"})
	return nil
}
