// Package server puts the platform together: inputs, detection, response,
// interface, and the watch over itself.
package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/intel"
	"github.com/rahuljoshua77/tameng/internal/soc/tail"
)

// Config is the configuration file of the server. Everything that people may
// change while it runs is not here but on the dashboard.
type Config struct {
	Listen         string       `json:"listen"`
	PublicURL      string       `json:"public_url"` // for links in messages, and the host name that browsers may use
	DataDir        string       `json:"data_dir"`
	TLS            TLS          `json:"tls"`
	TrustedProxies []string     `json:"trusted_proxies"`
	Syslog         Syslog       `json:"syslog"`
	Files          []tail.Watch `json:"files"`
	QueueMB        int64        `json:"queue_mb"`
	Protected      []string     `json:"protected_networks"` // never blocked, whatever happens
	GeoCSV         string       `json:"geo_csv"`
	Intel          Intel        `json:"intel"`
	Vulns          Vulns        `json:"vulnerabilities"`
	BackupDir      string       `json:"backup_dir"`
	BackupHours    int          `json:"backup_every_hours"` // 0 = only by hand
	BackupKeep     int          `json:"backup_keep"`
	CheckpointSec  int          `json:"checkpoint_seconds"`

	proxies, protected, syslogFrom, private []netip.Prefix
}

// TLS says how the interface is protected.
type TLS struct {
	Cert string `json:"cert"` // without files a certificate is made at the first start
	Key  string `json:"key"`
	Off  bool   `json:"off"` // only on the own machine or behind a proxy
}

// Syslog receives messages of devices and other machines.
type Syslog struct {
	UDP  string   `json:"udp"`
	TCP  string   `json:"tcp"`
	TLS  bool     `json:"tls"`  // for TCP, with the certificate of the server
	From []string `json:"from"` // networks that may send
}

// Vulns says where the lists come from that rank the holes which agents find.
// Both are whole files, so nothing about this installation leaves the network.
// Without an address nothing is fetched; files in data_dir/vuln are used.
type Vulns struct {
	KEVURL  string `json:"kev_url"`  // the catalogue of exploited holes of CISA
	EPSSURL string `json:"epss_url"` // the scores of FIRST, CSV, gzip or not
}

// Intel holds what feeds and reputation services need. Keys come from the
// environment.
type Intel struct {
	PrivateNetworks []string `json:"private_networks"` // where an own MISP or TAXII server may live
	CrowdSecURL     string   `json:"crowdsec_url"`
	AbuseIPDBURL    string   `json:"abuseipdb_url"`
	VirusTotalURL   string   `json:"virustotal_url"`
}

// DefaultConfig works on one machine without changes.
func DefaultConfig() Config {
	return Config{Listen: "127.0.0.1:8443", DataDir: "tameng-data", QueueMB: 2048, BackupKeep: 7, CheckpointSec: 10}
}

// LoadConfig reads a file, or the defaults when path is empty, and then the
// environment.
func LoadConfig(path string) (Config, error) {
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
	for name, to := range map[string]*string{"LISTEN": &c.Listen, "PUBLIC_URL": &c.PublicURL, "DATA_DIR": &c.DataDir, "TLS_CERT": &c.TLS.Cert, "TLS_KEY": &c.TLS.Key, "SYSLOG_UDP": &c.Syslog.UDP, "SYSLOG_TCP": &c.Syslog.TCP, "BACKUP_DIR": &c.BackupDir, "GEO_CSV": &c.GeoCSV, "KEV_URL": &c.Vulns.KEVURL, "EPSS_URL": &c.Vulns.EPSSURL} {
		if v := os.Getenv("TAMENG_SERVER_" + name); v != "" {
			*to = v
		}
	}
	for name, to := range map[string]*[]string{"TRUSTED_PROXIES": &c.TrustedProxies, "SYSLOG_FROM": &c.Syslog.From, "PROTECTED_NETWORKS": &c.Protected, "INTEL_PRIVATE_NETWORKS": &c.Intel.PrivateNetworks} {
		if v := os.Getenv("TAMENG_SERVER_" + name); v != "" {
			*to = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
		}
	}
	if v := os.Getenv("TAMENG_SERVER_TLS_OFF"); v != "" {
		off, err := strconv.ParseBool(v)
		if err != nil {
			return c, errors.New("TAMENG_SERVER_TLS_OFF is true or false")
		}
		c.TLS.Off = off
	}
	return c, c.check()
}

func (c *Config) check() error {
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("listen: %q is not an address with a port", c.Listen)
	}
	for _, x := range []struct {
		name string
		from []string
		to   *[]netip.Prefix
	}{{"trusted_proxies", c.TrustedProxies, &c.proxies}, {"protected_networks", c.Protected, &c.protected}, {"syslog.from", c.Syslog.From, &c.syslogFrom}, {"intel.private_networks", c.Intel.PrivateNetworks, &c.private}} {
		*x.to = nil
		for _, s := range x.from {
			p, err := netip.ParsePrefix(s)
			if a, e := netip.ParseAddr(s); e == nil {
				p, err = netip.PrefixFrom(a, a.BitLen()), nil
			}
			if err != nil {
				return fmt.Errorf("%s: %q is not a network", x.name, s)
			}
			*x.to = append(*x.to, p.Masked())
		}
	}
	if c.PublicURL != "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
			return errors.New("public_url: write the whole address, for example https://soc.example.com")
		}
	}
	ip, _ := netip.ParseAddr(host)
	if c.TLS.Off && host != "localhost" && !ip.IsLoopback() && len(c.proxies) == 0 {
		return errors.New("tls.off: without TLS the server listens on this machine only, or needs trusted_proxies")
	}
	if (c.TLS.Cert == "") != (c.TLS.Key == "") {
		return errors.New("tls: cert and key belong together")
	}
	if (c.Syslog.UDP != "" || c.Syslog.TCP != "") && len(c.syslogFrom) == 0 {
		return errors.New("syslog.from: name the networks that may send messages, otherwise anybody could write into the log")
	}
	if c.Syslog.TLS && c.TLS.Off {
		return errors.New("syslog.tls needs the certificate of the server")
	}
	if c.DataDir == "" {
		return errors.New("data_dir is missing")
	}
	if c.QueueMB < 64 || c.QueueMB > 1<<20 {
		return errors.New("queue_mb is a number from 64 to 1048576")
	}
	if c.CheckpointSec < 1 || c.CheckpointSec > 300 {
		return errors.New("checkpoint_seconds is a number from 1 to 300")
	}
	if c.BackupHours < 0 || c.BackupKeep < 1 || c.BackupHours > 0 && c.BackupDir == "" {
		return errors.New("backups need backup_dir, and backup_keep is at least 1")
	}
	for _, u := range []string{c.Intel.CrowdSecURL, c.Intel.AbuseIPDBURL, c.Intel.VirusTotalURL} {
		if u != "" {
			if err := intel.CheckURL(u); err != nil {
				return fmt.Errorf("intel: %w", err)
			}
		}
	}
	for _, u := range []string{c.Vulns.KEVURL, c.Vulns.EPSSURL} {
		if u != "" {
			if err := intel.CheckURL(u); err != nil {
				return fmt.Errorf("vulnerabilities: %w", err)
			}
		}
	}
	return nil
}

// providerKeys are the names of the environment variables with keys of
// reputation services.
var providerKeys = map[string]string{"crowdsec": "TAMENG_CROWDSEC_KEY", "abuseipdb": "TAMENG_ABUSEIPDB_KEY", "virustotal": "TAMENG_VIRUSTOTAL_KEY"}

func (c *Config) provider(id string) (key, base string) {
	return os.Getenv(providerKeys[id]), map[string]string{"crowdsec": c.Intel.CrowdSecURL, "abuseipdb": c.Intel.AbuseIPDBURL, "virustotal": c.Intel.VirusTotalURL}[id]
}

// masterKey protects secrets in the database. It comes from the environment, or
// from a file next to the data that is made at the first start.
func masterKey(dir string) ([]byte, error) {
	if v := os.Getenv("TAMENG_SERVER_KEY"); v != "" {
		if len(v) < 32 {
			return nil, errors.New("TAMENG_SERVER_KEY needs at least 32 characters, for example from: openssl rand -base64 32")
		}
		return []byte(v), nil
	}
	path := filepath.Join(dir, "master.key")
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		b = []byte(randomText(43))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		return b, os.WriteFile(path, b, 0o600)
	} else if err != nil {
		return nil, err
	}
	if st, err := os.Stat(path); err == nil && st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s can be read by others; run: chmod 600 %s", path, path)
	}
	if b = bytes.TrimSpace(b); len(b) < 32 {
		return nil, fmt.Errorf("%s is damaged", path)
	}
	return b, nil
}

func (c *Config) hosts() []string {
	if u, err := url.Parse(c.PublicURL); err == nil && u.Hostname() != "" {
		return []string{u.Hostname()}
	}
	return nil
}

func (c *Config) every() time.Duration { return time.Duration(c.CheckpointSec) * time.Second }
