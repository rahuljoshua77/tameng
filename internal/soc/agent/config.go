// Package agent watches one machine and reports to the server.
//
// It reads logs, looks at important files, processes and connections, and
// carries out measures if its own configuration allows them. What it sees is
// kept on the disk until the server has confirmed it.
package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/soc/parse"
	"github.com/rahuljoshua77/tameng/internal/soc/tail"
	"github.com/rahuljoshua77/tameng/internal/soc/wire"
)

// Config is the configuration of an agent.
type Config struct {
	Server      string       `json:"server"`                // https://soc.example.com:8443
	Fingerprint string       `json:"fingerprint,omitempty"` // of the certificate of the server, if it is not signed by a known authority
	Name        string       `json:"name,omitempty"`        // otherwise the name of the machine
	DataDir     string       `json:"data_dir"`
	Logs        []tail.Watch `json:"logs"`
	Journal     string       `json:"journal"` // auto, on or off
	Channels    []string     `json:"windows_channels"`
	Integrity   Integrity    `json:"integrity"`
	Processes   bool         `json:"processes"`
	Kernel      bool         `json:"kernel"` // Linux: have the kernel report programs and connections
	Setup       bool         `json:"setup"`  // check how the machine is set up, every few hours
	Packages    Packages     `json:"packages"`
	Malware     Malware      `json:"malware"`
	Connections bool         `json:"connections"`
	Docker      string       `json:"docker_socket"` // empty = not watched
	Allow       []string     `json:"allow"`         // measures that the server may ask for
	SpoolMB     int          `json:"spool_mb"`
}

// Integrity says which files are watched for changes.
type Integrity struct {
	Paths   []string `json:"paths"` // files and directories, may contain * and ?
	Ignore  []string `json:"ignore"`
	Seconds int      `json:"every_seconds"`
	Root    string   `json:"root"` // in a container: where the files of the machine are mounted, such as /host
}

// Measures an agent knows. Each of them has to be allowed on the machine.
var measures = []string{"block_ip", "kill_process", "lock_user", "isolate_host", "quarantine_file"}

// DefaultConfig fits the operating system. Files that do not exist are no
// problem; they are read as soon as they appear.
func DefaultConfig() Config {
	c := Config{DataDir: "/var/lib/tameng-agent", Journal: "auto", Processes: true, Connections: true, Kernel: true, Setup: true, Packages: Packages{Watch: true}, Malware: Malware{On: true, Hours: 24, MaxMB: 32, Paths: []string{}, Ignore: []string{}, Rules: []string{}}, Allow: []string{}, SpoolMB: 512, Channels: []string{}, Logs: []tail.Watch{}, Integrity: Integrity{Seconds: 60, Paths: []string{}, Ignore: []string{}}}
	switch runtime.GOOS {
	case "linux":
		c.Docker = "/var/run/docker.sock"
		for _, l := range [][2]string{{"/var/log/auth.log", "syslog"}, {"/var/log/secure", "syslog"}, {"/var/log/syslog", "syslog"}, {"/var/log/messages", "syslog"}, {"/var/log/audit/audit.log", "auditd"},
			{"/var/log/nginx/*access*.log", "web-access"}, {"/var/log/nginx/*error*.log", "nginx-error"}, {"/var/log/apache2/*access*.log", "web-access"}, {"/var/log/apache2/*error*.log", "apache-error"},
			{"/var/log/httpd/*access_log", "web-access"}, {"/var/log/httpd/*error_log", "apache-error"}, {"/var/log/postgresql/*.log", "postgresql"}, {"/var/log/mysql/error.log", "mysql"}, {"/var/log/suricata/eve.json", "suricata"},
			{"/opt/keycloak/data/log/keycloak.log", "keycloak"}, {"/var/log/keycloak/keycloak.log", "keycloak"}, {"/opt/keycloak/data/log/keycloak-http-access.log", "web-access"}} {
			c.Logs = append(c.Logs, tail.Watch{Path: l[0], Format: l[1]})
		}
		c.Integrity.Paths = []string{"/etc", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/root/.ssh", "/root/.bashrc", "/root/.profile", "/home/*/.ssh", "/home/*/.bashrc", "/home/*/.profile", "/var/spool/cron", "/var/www"}
		c.Integrity.Ignore = []string{"/etc/mtab", "/etc/adjtime", "/etc/resolv.conf", "/etc/ld.so.cache", "/etc/*.lock", "/etc/lvm/cache/*", "/etc/cups/*", "/var/www/*/cache/*", "/var/www/*/storage/*"}
		c.Malware.Paths = []string{"/tmp", "/var/tmp", "/dev/shm", "/var/www", "/srv", "/usr/share/nginx/html", "/home/*/public_html", "/root", "/etc/cron*", "/var/spool/cron", "/etc/systemd/system", "/etc/init.d", "/etc/profile.d"}
		c.Malware.Ignore = []string{"/var/www/*/cache/*", "/root/.cache/*", "/root/go/*"}
	case "windows":
		c.DataDir = filepath.Join(os.Getenv("ProgramData"), "Tameng Agent")
		c.Channels = []string{"Security", "System", "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-Windows Defender/Operational"}
		c.Integrity.Paths = []string{`C:\Windows\System32\drivers\etc`, `C:\Windows\System32\Tasks`, `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup`}
		c.Processes, c.Connections = false, false // Sysmon and the security log are better
		c.Malware.Paths = []string{`C:\inetpub\wwwroot`, `C:\Users\*\Downloads`, `C:\Users\Public`, `C:\Windows\Temp`}
	case "darwin":
		c.DataDir = "/usr/local/var/tameng-agent"
		c.Logs = []tail.Watch{{Path: "/var/log/system.log", Format: "syslog"}}
		c.Integrity.Paths = []string{"/etc", "/Library/LaunchDaemons", "/Library/LaunchAgents", "/Users/*/Library/LaunchAgents", "/Users/*/.ssh"}
		c.Malware.Paths = []string{"/tmp", "/Users/Shared", "/Library/WebServer/Documents", "/Library/LaunchDaemons", "/Library/LaunchAgents", "/Users/*/Library/LaunchAgents"}
		c.Processes, c.Connections = false, false
	}
	return c
}

// ReadConfig reads a file over the defaults, and the environment over the file.
func ReadConfig(path string) (Config, error) {
	c := DefaultConfig()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return c, err
		}
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(&c); err != nil {
			return c, fmt.Errorf("%s: %w", path, err)
		}
		if _, err := d.Token(); err != io.EOF {
			return c, fmt.Errorf("%s: something follows after the closing brace, and would have been ignored", path)
		}
	}
	for name, to := range map[string]*string{"SERVER": &c.Server, "FINGERPRINT": &c.Fingerprint, "NAME": &c.Name, "DATA_DIR": &c.DataDir} {
		if v := os.Getenv("TAMENG_AGENT_" + name); v != "" {
			*to = v
		}
	}
	if v, ok := os.LookupEnv("TAMENG_AGENT_ALLOW"); ok {
		c.Allow = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
	}
	return c, c.check()
}

func (c *Config) check() error {
	u, err := url.Parse(c.Server)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return errors.New(`"server" has to be the address of the Tameng server, such as https://soc.example.com:8443`)
	}
	if u.Scheme == "http" && u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost" && u.Hostname() != "::1" {
		return errors.New("the server has to be reached over https")
	}
	c.Server = u.Scheme + "://" + u.Host
	if c.Fingerprint != "" {
		if c.Fingerprint, err = wire.CleanFingerprint(c.Fingerprint); err != nil {
			return err
		}
	}
	if c.Name == "" {
		if c.Name, err = os.Hostname(); err != nil || c.Name == "" {
			return errors.New(`the machine has no name; set "name"`)
		}
	}
	if c.DataDir == "" {
		return errors.New(`"data_dir" is missing`)
	}
	if !slices.Contains([]string{"auto", "on", "off"}, c.Journal) {
		return errors.New(`"journal" is auto, on or off`)
	}
	if c.SpoolMB < 16 || c.SpoolMB > 100_000 {
		return errors.New(`"spool_mb" lies between 16 and 100000`)
	}
	if err := c.Packages.check(); err != nil {
		return err
	}
	if err := c.Malware.check(); err != nil {
		return err
	}
	if c.Integrity.Seconds < 5 {
		return errors.New(`"every_seconds" is at least 5`)
	}
	for _, m := range c.Allow {
		if !slices.Contains(measures, m) {
			return fmt.Errorf(`"allow" contains %q; possible are %s`, m, strings.Join(measures, ", "))
		}
	}
	for _, p := range append(slices.Clone(c.Integrity.Paths), c.Integrity.Ignore...) {
		if _, err := filepath.Match(p, "x"); err != nil {
			return fmt.Errorf("%q is not a path", p)
		}
	}
	for _, l := range c.Logs {
		if _, err := filepath.Match(l.Path, "x"); err != nil || l.Path == "" {
			return fmt.Errorf("%q is not a path", l.Path)
		}
		if !parse.Known(l.Format) && !strings.HasPrefix(l.Format, parse.Own) {
			return fmt.Errorf("there is no format %q for %s; a decoder of your own is written as %sNAME", l.Format, l.Path, parse.Own)
		}
	}
	return nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, fs.ErrNotExist)
}
