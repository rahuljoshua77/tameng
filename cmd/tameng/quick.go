package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/logs"
)

// protect starts the gateway in front of an application without a
// configuration file.
func protect(args []string) error {
	fs := flag.NewFlagSet("protect", flag.ExitOnError)
	enforce := fs.Bool("enforce", false, "refuse attacks from the start instead of only reporting them")
	listen := fs.String("listen", "", "address for visitors (default 127.0.0.1:8080, or a free port)")
	data := fs.String("data", "tameng-data", "folder for keys, logs and what was learned")
	_ = fs.Parse(args)
	target := fs.Arg(0)
	if target == "" || fs.NArg() > 1 {
		return errors.New("name the address of your application, for example: tameng protect http://127.0.0.1:3000")
	}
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
	_ = fs.Parse(args)
	cfg := config.Default()
	cfg.Listen, cfg.Mode, cfg.DataDir = config.Off, "enforce", *data
	cfg.Logs = logs.Config{Files: fs.Args(), Syslog: *syslog}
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
	cfg.Admin = freePort(cfg.Admin)
	cfg.AI.APIKey = os.Getenv("OPENROUTER_API_KEY")
	if err := cfg.Validate(); err != nil {
		return err
	}
	return serve(cfg, "")
}
