// Package config loads and validates the configuration file.
package config

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/rahuljoshua77/tameng/internal/ai"
	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/logs"
	"github.com/rahuljoshua77/tameng/internal/maze"
	"github.com/rahuljoshua77/tameng/internal/notify"
	"github.com/rahuljoshua77/tameng/internal/peers"
	"github.com/rahuljoshua77/tameng/internal/platform"
	"github.com/rahuljoshua77/tameng/internal/protect"
)

// Allow exempts a network from behaviour checks, e.g. the office where support
// staff open many customers' records. Payload checks always stay on.
type Allow struct {
	CIDR   string `json:"cidr"`
	Reason string `json:"reason"`
}

// Capture keeps what is needed to follow up a suspicious request: the address,
// the device and the request itself. It is off by default, because an address is
// personal data. What it stores is encrypted, and only for requests that were
// judged suspicious.
type Capture struct {
	Enabled       bool     `json:"enabled"`
	DeviceHeaders []string `json:"device_headers"` // headers in which the application sends a device id
	BodyBytes     int      `json:"body_bytes"`     // how much of the body is kept
	Plaintext     bool     `json:"plaintext"`      // keep it readable in the log instead of encrypted
}

// MaxCaptureBody is the most of a body that capture can keep.
const MaxCaptureBody = 64 << 10

// Maze answers an automated attacker with an endless site of invented pages
// instead of a refusal. It is on by default, and like every refusal it waits for
// the mode "enforce". Whoever is wrongly taken for an attacker sees invented
// data, so read docs/maze.md before that.
type Maze struct {
	Enabled     bool     `json:"enabled"`
	HoldMinutes int      `json:"hold_minutes"`      // a visitor that stays quiet this long is let out
	DelayMS     int      `json:"delay_ms"`          // pause before every answer, 0 for none
	MaxDelaySec int      `json:"max_delay_seconds"` // the longest that a "time-based hole" keeps a request
	SpareAgents []string `json:"spare_agents"`      // User-Agent prefixes of assessments that you ordered

	Sensitivity      string         `json:"sensitivity"`         // low, balanced or high: from which threat score a visitor qualifies
	Threshold        int            `json:"score_threshold"`     // a score of your own, 0 for the one of the sensitivity
	Adaptive         bool           `json:"adaptive"`            // lean toward what a visitor is after
	Profile          string         `json:"profile"`             // what the invented company looks like
	Profiles         []maze.Profile `json:"profiles"`            // profiles of your own
	Depth            int            `json:"depth"`               // systems that one leads to the next
	DisabledServices []string       `json:"disabled_services"`   // parts of the environment that are left out
	PerSecond        int            `json:"requests_per_second"` // of one visitor in the maze
	Rules            []maze.Rule    `json:"rules"`               // who enters; null for the built-in rules
}

// EffectiveRules are the rules that apply: those of the file, or the built-in ones.
func (m Maze) EffectiveRules() []maze.Rule {
	if m.Rules == nil {
		return maze.DefaultRules()
	}
	return m.Rules
}

// Validate checks the settings of the maze.
func (m Maze) Validate() error {
	var errs []error
	bad := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	if m.HoldMinutes < 1 || m.HoldMinutes > 1440 || m.DelayMS < 0 || m.DelayMS > 5000 || m.MaxDelaySec < 0 || m.MaxDelaySec > 30 {
		bad("maze: hold_minutes is 1 to 1440, delay_ms 0 to 5000, max_delay_seconds 0 to 30")
	}
	for _, a := range m.SpareAgents {
		if len(a) < 4 {
			bad("maze.spare_agents %q: use at least four characters, or every visitor would be spared", a)
		}
	}
	if m.Sensitivity != "low" && m.Sensitivity != "balanced" && m.Sensitivity != "high" {
		bad("maze.sensitivity is low, balanced or high, not %q", m.Sensitivity)
	}
	if m.Threshold != 0 && (m.Threshold < 10 || m.Threshold > 100) {
		bad("maze.score_threshold is 10 to 100, or 0 for the one of the sensitivity")
	}
	if m.Depth < 1 || m.Depth > maze.MaxDepth {
		bad("maze.depth is 1 to %d", maze.MaxDepth)
	}
	if m.PerSecond < 1 || m.PerSecond > 1000 {
		bad("maze.requests_per_second is 1 to 1000")
	}
	for _, d := range m.DisabledServices {
		if !slices.ContainsFunc(maze.Services(), func(s maze.Service) bool { return s.ID == d }) {
			bad("maze.disabled_services: there is no service %q", d)
		}
	}
	if err := maze.ValidateProfiles(m.Profiles); err != nil {
		errs = append(errs, err)
	}
	names := maze.Names(m.Profiles)
	if !slices.Contains(names, m.Profile) {
		bad("maze.profile: there is no profile %q", m.Profile)
	}
	if err := maze.Validate(m.EffectiveRules(), names); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Config is the whole file. Secrets come from the environment, never from here.
type Config struct {
	Listen          string           `json:"listen"`
	Admin           string           `json:"admin"`
	Upstream        string           `json:"upstream"`
	Mode            string           `json:"mode"` // observe | enforce
	DataDir         string           `json:"data_dir"`
	RetentionDays   int              `json:"retention_days"`
	TrustedProxies  []string         `json:"trusted_proxies"`
	ClientIPHeader  string           `json:"client_ip_header"` // header in which a trusted proxy writes the address of the visitor, such as CF-Connecting-IP
	AllowNetworks   []Allow          `json:"allow_networks"`
	SessionCookies  []string         `json:"session_cookies"`
	InspectBytes    int              `json:"inspect_bytes"`
	MaxBodyBytes    int64            `json:"max_body_bytes"`
	UpstreamTimeout int              `json:"upstream_timeout_seconds"` // until the application starts to answer
	PIILimit        int              `json:"pii_limit"`                // distinct personal data items per response before it is flagged
	Decoys          bool             `json:"decoys"`
	DecoyPaths      []string         `json:"decoy_paths"` // addresses that exist only to be found, hidden in an app or a script
	App             inspect.Options  `json:"app"`
	RulesFile       string           `json:"rules_file"`    // own rules, see docs/rules.md; read again when it changes
	SuspectLists    []string         `json:"suspect_lists"` // files, or https addresses, with addresses that deserve suspicion
	RuleChannels    []RuleChannel    `json:"rule_channels"` // signed rules that others publish between two versions
	CrowdSec        CrowdSec         `json:"crowdsec"`
	Firewall        bool             `json:"firewall"`    // let the kernel of this machine drop the blocked addresses
	Connectors      []Connector      `json:"connectors"`  // services in front that refuse the blocked addresses
	Logs            logs.Config      `json:"logs"`        // what other programs have seen
	AuthListen      string           `json:"auth_listen"` // answers nginx, Traefik or Caddy whether a request may pass; "" for off
	Blocklists      []Export         `json:"blocklists"`  // files with blocked addresses, for a firewall or a web server
	Challenge       string           `json:"challenge"`   // off | suspicious | always
	VerifyCrawlers  bool             `json:"verify_crawlers"`
	Peers           peers.Config     `json:"peers"`    // other Tamengs that share blocks with this one
	Platform        platform.Config  `json:"platform"` // the Tameng server that collects the events of all machines
	Behaviour       behaviour.Config `json:"behaviour"`
	AI              ai.Config        `json:"ai"`
	Notify          notify.Config    `json:"notify"`
	TLSCert         string           `json:"tls_cert"` // PEM files; both or neither
	TLSKey          string           `json:"tls_key"`
	ShutdownDelay   int              `json:"shutdown_delay_seconds"` // keep serving this long after a stop signal
	Brain           brain.Config     `json:"brain"`
	Capture         Capture          `json:"capture"`
	Maze            Maze             `json:"maze"`
	Exclude         Exclude          `json:"exclude"` // hosts and paths that are forwarded unprotected
	Protection      protect.Settings `json:"protection"`
	WaitingRoom     WaitingRoom      `json:"waiting_room"`
	SignIn          SignIn           `json:"sign_in"`
}

// Default is a safe start: it only observes.
func Default() Config {
	c := Config{Listen: "127.0.0.1:8080", Admin: "127.0.0.1:9797", Upstream: "http://127.0.0.1:3000", Mode: "observe", DataDir: "data",
		RetentionDays: 30, Decoys: true, DecoyPaths: []string{}, Exclude: Exclude{Hosts: []string{}, Paths: []string{}}, InspectBytes: 256 << 10, MaxBodyBytes: 20 << 20, UpstreamTimeout: 60, PIILimit: 50,
		TrustedProxies: []string{}, AllowNetworks: []Allow{},
		SessionCookies: []string{"session", "sessionid", "sid", "connect.sid", "PHPSESSID", "laravel_session", "auth_token", "access_token"},
		App:            inspect.Options{OwnHosts: []string{}, JWTAlgorithms: []string{}, WebhookHosts: []string{}, ProxyHeaders: []string{}, AnonymousPaths: []string{}, StrictPaths: []string{}, Exceptions: []inspect.Exception{}},
		AI:             ai.Config{Enabled: true, AuditMinutes: 15, DailyBudgetUSD: 2},
		Notify:         notify.Config{MinLevel: "P2", Format: "json"},
		Brain:          brain.Config{Assets: []brain.Asset{}},
		SuspectLists:   []string{}, RuleChannels: []RuleChannel{}, Connectors: []Connector{}, Peers: peers.Config{URLs: []string{}}, Platform: platform.Config{Send: "findings", Block: true},
		Logs: logs.Config{Files: []string{}}, Blocklists: []Export{}, Challenge: "suspicious", VerifyCrawlers: true,
		Capture: Capture{DeviceHeaders: []string{"X-Device-Id"}, BodyBytes: 2048},
		Maze: Maze{Enabled: true, HoldMinutes: 60, DelayMS: 200, MaxDelaySec: 5, SpareAgents: []string{"ARTEX-Assessment/"}, Sensitivity: "balanced", Adaptive: true,
			Profile: "generic", Profiles: []maze.Profile{}, Depth: maze.DefaultDepth, DisabledServices: []string{}, PerSecond: 30},
		Protection:  protect.Settings{DisabledModules: []string{}, DisabledRules: []string{}},
		WaitingRoom: WaitingRoom{Minutes: 10, Paths: []string{"/"}}, SignIn: SignIn{Paths: []string{}, Users: []SignInUser{}, Hours: 12}}
	c.AI.Defaults()
	return c
}

// Load reads path over the defaults and the environment over both. Without a
// file, TAMENG_UPSTREAM alone is enough to start.
func Load(path string) (Config, error) {
	c, err := readFile(path)
	if path == "" || errors.Is(err, os.ErrNotExist) && os.Getenv("TAMENG_UPSTREAM") != "" {
		err = nil
	}
	if err != nil {
		return c, err
	}
	c.environment()
	return c, c.Validate()
}

// environment lays the variables over what the file says.
func (c *Config) environment() {
	for _, e := range overrides(c) {
		if v := strings.TrimSpace(os.Getenv(e.env)); v != "" {
			e.set(v)
		}
	}
	c.Secrets()
}

// Secrets fills in what no file holds: the keys from the environment, and the
// file in which the state is kept. Whoever starts without Load needs it too.
func (c *Config) Secrets() {
	c.AI.APIKey = os.Getenv("OPENROUTER_API_KEY")
	c.Notify.URL, c.Notify.Secret = os.Getenv("TAMENG_WEBHOOK_URL"), os.Getenv("TAMENG_WEBHOOK_SECRET")
	c.Peers.Key = os.Getenv("TAMENG_PEER_KEY")
	c.Platform.Key = os.Getenv("TAMENG_PLATFORM_KEY")
	c.CrowdSec.Key = os.Getenv("TAMENG_CROWDSEC_BOUNCER_KEY")
	c.Brain.StatePath = filepath.Join(c.DataDir, "state.json")
}

// readFile reads path over the defaults. Unknown keys are errors: a misspelled
// setting in a security product must not be silently ignored.
func readFile(path string) (Config, error) {
	c := Default()
	raw, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := strict(raw, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	c.AI.Defaults()
	return c, nil
}

func strict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("something follows after the closing brace, and would have been ignored")
	}
	return nil
}

type override struct {
	env, key string
	set      func(string)
}

// overrides are the settings that differ between environments of the same
// application, so that a container needs no file.
func overrides(c *Config) []override {
	text := func(p *string) func(string) { return func(v string) { *p = v } }
	list := func(p *[]string) func(string) {
		return func(v string) {
			*p = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
		}
	}
	return []override{
		{"TAMENG_LISTEN", "listen", text(&c.Listen)},
		{"TAMENG_ADMIN", "admin", text(&c.Admin)},
		{"TAMENG_UPSTREAM", "upstream", text(&c.Upstream)},
		{"TAMENG_MODE", "mode", text(&c.Mode)},
		{"TAMENG_DATA_DIR", "data_dir", text(&c.DataDir)},
		{"TAMENG_TRUSTED_PROXIES", "trusted_proxies", list(&c.TrustedProxies)},
		{"TAMENG_OWN_HOSTS", "app", list(&c.App.OwnHosts)},
		{"TAMENG_RULES_FILE", "rules_file", text(&c.RulesFile)},
		{"TAMENG_SUSPECT_LISTS", "suspect_lists", list(&c.SuspectLists)},
		{"TAMENG_LOGS", "logs", list(&c.Logs.Files)},
		{"TAMENG_SYSLOG", "logs", text(&c.Logs.Syslog)},
		{"TAMENG_AUTH_LISTEN", "auth_listen", text(&c.AuthListen)},
		{"TAMENG_CHALLENGE", "challenge", text(&c.Challenge)},
		{"TAMENG_PEER_LISTEN", "peers", text(&c.Peers.Listen)},
		{"TAMENG_PEERS", "peers", list(&c.Peers.URLs)},
		{"TAMENG_PLATFORM_URL", "platform", text(&c.Platform.URL)},
		{"TAMENG_PLATFORM_FINGERPRINT", "platform", text(&c.Platform.Fingerprint)},
	}
}

// Live names the settings that can change while Tameng runs.
var Live = []string{"mode", "trusted_proxies", "allow_networks", "session_cookies", "inspect_bytes", "max_body_bytes", "pii_limit", "decoys", "decoy_paths", "app", "challenge", "maze", "protection", "exclude"}

// ErrReadOnly means that a change cannot be stored in the configuration file.
var ErrReadOnly = errors.New("the configuration file cannot be written, change it where it is managed")

// LiveSettings returns the current value of every live setting.
func (c Config) LiveSettings() map[string]any {
	raw, _ := json.Marshal(c)
	var all map[string]any
	_ = json.Unmarshal(raw, &all)
	out := map[string]any{}
	for _, k := range Live {
		out[k] = all[k]
	}
	return out
}

// updating makes changes that arrive at the same time wait for each other.
var updating sync.Mutex

// Update changes live settings in the file and returns the configuration that
// results. The file is replaced in one step and only when the result is valid.
func Update(path string, patch []byte) (Config, error) {
	updating.Lock()
	defer updating.Unlock()
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(patch, &keys); err != nil || len(keys) == 0 {
		return Config{}, errors.New("send a JSON object with the settings to change")
	}
	var none Config
	for k := range keys {
		if !slices.Contains(Live, k) {
			return none, fmt.Errorf("%q cannot be changed while running; these can: %s", k, strings.Join(Live, ", "))
		}
		for _, e := range overrides(&none) {
			if e.key == k && os.Getenv(e.env) != "" {
				return none, fmt.Errorf("%w: %s sets %q", ErrReadOnly, e.env, k)
			}
		}
	}
	if path == "" {
		return none, ErrReadOnly
	}
	c, err := readFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return none, ErrReadOnly
	}
	if err != nil {
		return none, err
	}
	// encoding/json fills the elements of a list that is already there, so what
	// the new entry leaves out would keep the value of the old one.
	networks, exceptions := c.AllowNetworks, c.App.Exceptions
	c.AllowNetworks, c.App.Exceptions = nil, nil
	rules, profiles := c.Maze.Rules, c.Maze.Profiles
	c.Maze.Rules, c.Maze.Profiles = nil, nil
	if err := strict(patch, &c); err != nil {
		return none, err
	}
	var app struct{ Exceptions json.RawMessage }
	_ = json.Unmarshal(keys["app"], &app)
	var lists struct{ Rules, Profiles json.RawMessage }
	_ = json.Unmarshal(keys["maze"], &lists)
	if lists.Rules == nil {
		c.Maze.Rules = rules
	}
	if lists.Profiles == nil {
		c.Maze.Profiles = profiles
	}
	if keys["allow_networks"] == nil {
		c.AllowNetworks = networks
	}
	if app.Exceptions == nil {
		c.App.Exceptions = exceptions
	}
	// What is checked is what would run: without the keys of the environment a
	// file with peers, a platform or CrowdSec would be refused as incomplete.
	running := c
	running.environment()
	if err := running.Validate(); err != nil {
		return none, err
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return none, err
	}
	if err := core.WriteFile(path, append(raw, '\n')); err != nil {
		return none, fmt.Errorf("%w (%v)", ErrReadOnly, err)
	}
	return Load(path)
}

// Off as the value of Listen means that no traffic goes through Tameng: it only
// reads logs or answers a web server.
const Off = "off"

// Validate checks everything that could otherwise fail later or silently.
func (c *Config) Validate() error {
	var errs []error
	bad := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	if c.Mode != "observe" && c.Mode != "enforce" {
		bad("mode must be observe or enforce, not %q", c.Mode)
	}
	if c.Challenge != "off" && c.Challenge != "suspicious" && c.Challenge != "always" {
		bad("challenge must be off, suspicious or always, not %q", c.Challenge)
	}
	if err := c.Platform.Validate(); err != nil {
		errs = append(errs, err)
	}
	c.checkSources(bad)
	c.checkDoors(bad)
	c.checkExclude(bad)
	if err := c.Logs.Validate(); err != nil {
		errs = append(errs, err)
	}
	for _, e := range c.Blocklists {
		if err := e.validate(); err != nil {
			errs = append(errs, err)
		}
	}
	if c.AuthListen != "" {
		if a, err := netip.ParseAddrPort(c.AuthListen); err != nil {
			bad("auth_listen %q: use an address and a port, for example 127.0.0.1:9799", c.AuthListen)
		} else if !a.Addr().IsLoopback() && !a.Addr().IsPrivate() && os.Getenv("TAMENG_ADMIN_EXPOSE") != "yes" {
			bad("auth_listen %q must be a loopback or private address, because it believes what it is told about the visitor", c.AuthListen)
		}
	}
	if c.Listen == Off {
		if len(c.Logs.Files) == 0 && c.Logs.Syslog == "" && c.AuthListen == "" {
			bad("listen is off, so name something else to protect with: logs or auth_listen")
		}
	} else if u, err := url.Parse(c.Upstream); err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		bad("upstream is not a valid http(s) URL: %q", c.Upstream)
	}
	for _, a := range []string{c.Listen, c.Admin} {
		if a == Off && a == c.Listen {
			continue
		}
		if _, _, err := net.SplitHostPort(a); err != nil {
			bad("address %q: %v", a, err)
		}
	}
	if h, _, _ := net.SplitHostPort(c.Admin); h != "localhost" {
		if ip, err := netip.ParseAddr(h); err != nil || !ip.IsLoopback() && os.Getenv("TAMENG_ADMIN_EXPOSE") != "yes" {
			bad("admin must be a loopback address (inside a container, set TAMENG_ADMIN_EXPOSE=yes): %q", c.Admin)
		}
	}
	for _, p := range c.DecoyPaths {
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?#*") || len(strings.Trim(p, "/")) < 4 {
			bad("decoy_paths %q: write a whole path that your application does not have, such as /internal/export-v2", p)
		}
	}
	for _, p := range c.TrustedProxies {
		if x, err := ParsePrefix(p); err != nil {
			bad("trusted_proxies %q: %v", p, err)
		} else if x.Bits() == 0 {
			bad("trusted_proxies %q lets every visitor choose an address", p)
		}
	}
	if c.Capture.BodyBytes < 0 || c.Capture.BodyBytes > MaxCaptureBody {
		bad("capture.body_bytes %d: use 0 to %d", c.Capture.BodyBytes, MaxCaptureBody)
	}
	if err := c.Maze.Validate(); err != nil {
		errs = append(errs, err)
	}
	if err := c.Protection.Validate(); err != nil {
		errs = append(errs, err)
	}
	if h := c.ClientIPHeader; h != "" && (len(c.TrustedProxies) == 0 || strings.ContainsFunc(h, func(r rune) bool { return r <= ' ' || r >= 0x7f || strings.ContainsRune(`()<>@,;:\"/[]?={}`, r) })) {
		bad("client_ip_header %q: name a header, and name the proxies that set it in trusted_proxies", h)
	}
	for _, h := range c.Capture.DeviceHeaders {
		if h == "" || strings.ContainsFunc(h, func(r rune) bool { return r <= ' ' || r >= 0x7f || strings.ContainsRune(`()<>@,;:\"/[]?={}`, r) }) {
			bad("capture.device_headers %q is not a header name", h)
		}
	}
	for _, a := range c.AllowNetworks {
		if p, err := ParsePrefix(a.CIDR); err != nil {
			bad("allow_networks %q: %v", a.CIDR, err)
		} else if p.Bits() == 0 {
			bad("allow_networks %q exempts the whole internet", a.CIDR)
		}
		if strings.TrimSpace(a.Reason) == "" {
			bad("allow_networks %q needs a reason", a.CIDR)
		}
	}
	for _, x := range c.App.Exceptions {
		if !strings.HasPrefix(x.Path, "/") {
			bad("app.exceptions: path %q must start with /", x.Path)
		}
		if strings.Trim(x.Path, "/") == "" && x.Field == "" {
			bad("app.exceptions: %q without a field would switch protection off everywhere", x.Path)
		}
		if len(x.Methods) == 0 {
			bad("app.exceptions %s: name the methods to keep quiet, for example xss", x.Path)
		}
		for _, m := range x.Methods {
			if _, ok := core.MethodByID(m); !ok {
				bad("app.exceptions %s: unknown method %q, see docs/attack-map.md", x.Path, m)
			}
		}
		if strings.TrimSpace(x.Reason) == "" {
			bad("app.exceptions %s needs a reason", x.Path)
		}
	}
	if c.RetentionDays < 0 {
		bad("retention_days must not be negative; 0 keeps everything")
	}
	if c.PIILimit < 0 {
		bad("pii_limit must not be negative")
	}
	if err := c.Behaviour.Validate(); err != nil {
		errs = append(errs, err)
	}
	if c.InspectBytes < 4096 || c.InspectBytes > 8<<20 {
		bad("inspect_bytes must be between 4096 and 8388608")
	}
	if c.MaxBodyBytes < int64(c.InspectBytes) {
		bad("max_body_bytes must not be smaller than inspect_bytes")
	}
	if c.UpstreamTimeout < 1 || c.UpstreamTimeout > 3600 {
		bad("upstream_timeout_seconds must be between 1 and 3600")
	}
	for _, a := range c.Brain.Assets {
		if !strings.HasPrefix(a.Prefix, "/") || a.Weight < .5 || a.Weight > 1.5 {
			bad("brain.assets %q: prefix must start with / and weight must be between 0.5 and 1.5", a.Prefix)
		}
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		bad("tls_cert and tls_key must be set together")
	}
	if c.ShutdownDelay < 0 || c.ShutdownDelay > 300 {
		bad("shutdown_delay_seconds must be between 0 and 300")
	}
	if err := c.Peers.Validate(); err != nil {
		errs = append(errs, err)
	}
	if err := c.Notify.Validate(); err != nil {
		errs = append(errs, err)
	}
	if err := c.AI.Validate(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// ParsePrefix accepts a network or a single address.
func ParsePrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Secret returns a secret from the environment, or creates and stores one with
// owner-only permissions.
func Secret(env, dir, file string, size int) ([]byte, error) {
	if v := os.Getenv(env); v != "" {
		if len(v) < size {
			return nil, fmt.Errorf("%s needs at least %d characters", env, size)
		}
		return []byte(v), nil
	}
	path := filepath.Join(dir, file)
	if raw, err := os.ReadFile(path); err == nil {
		// A crash or a full disk can leave an empty file behind, and an empty
		// token would let everybody in.
		if raw = bytes.TrimSpace(raw); len(raw) < size {
			return nil, fmt.Errorf("%s holds fewer than %d characters; delete it to get a new one, or restore it", path, size)
		}
		return raw, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	s := []byte(hex.EncodeToString(b))
	return s, core.WriteFile(path, append(bytes.Clone(s), '\n'))
}
