package guard

// What the operator has switched off is kept like the settings of the maze: in
// the configuration, and where that file cannot be written, beside it in the data
// directory, until the configuration says something new.

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/protect"
)

const protectionFile = "protection.json"

// protectionOverlay is what the dashboard has saved beside the configuration.
type protectionOverlay struct {
	Base       protect.Settings `json:"base"` // what the configuration said at that time
	Protection protect.Settings `json:"protection"`
}

// protectionConfig is guarded by the lock of the maze settings, which orders all
// changes of the settings.
type protectionConfig struct {
	file       string
	configured protect.Settings
	overlay    *protectionOverlay
}

func sameProtection(a, b protect.Settings) bool {
	return slices.Equal(a.DisabledModules, b.DisabledModules) && slices.Equal(a.DisabledRules, b.DisabledRules)
}

func readProtectionOverlay(path string) *protectionOverlay {
	raw, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			slog.Warn("the protection switches of the dashboard cannot be read", "file", path, "error", err)
		}
		return nil
	}
	o := &protectionOverlay{}
	if err = json.Unmarshal(raw, o); err == nil {
		err = o.Protection.Validate()
	}
	if err != nil {
		slog.Warn("the protection switches of the dashboard are not usable, the configuration applies", "file", path, "error", err)
		return nil
	}
	return o
}

// protectionConfigured takes the switches of a configuration, and returns those
// that are in force. The caller holds the lock.
func (g *Guard) protectionConfigured(cfg config.Config) protect.Settings {
	c := &g.parts
	c.configured = cfg.Protection
	path := ""
	if cfg.DataDir != "" {
		path = filepath.Join(cfg.DataDir, protectionFile)
	}
	if path != c.file {
		c.file, c.overlay = path, nil
		if path != "" {
			c.overlay = readProtectionOverlay(path)
		}
	}
	if c.overlay != nil && !sameProtection(c.overlay.Base, cfg.Protection) {
		slog.Info("the protection switches of the configuration have changed and apply again")
		g.dropProtectionOverlay()
	}
	s := c.inForce()
	if len(s.DisabledModules)+len(s.DisabledRules) > 0 {
		slog.Warn("parts of the protection are switched off", "modules", s.DisabledModules, "rules", s.DisabledRules)
	}
	return s
}

func (c *protectionConfig) inForce() protect.Settings {
	if c.overlay != nil {
		return c.overlay.Protection
	}
	return c.configured
}

func (g *Guard) dropProtectionOverlay() {
	if g.parts.overlay != nil && g.parts.file != "" {
		if err := os.Remove(g.parts.file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			slog.Warn("old protection switches cannot be removed", "file", g.parts.file, "error", err)
		}
	}
	g.parts.overlay = nil
}

// switchProtection puts what is in force to work. The caller holds the lock.
func (g *Guard) switchProtection() {
	s := *g.set.Load()
	s.on = g.parts.inForce().Compile()
	g.set.Store(&s)
}

// Protection returns what is switched off, and whether the dashboard has saved
// that beside the configuration.
func (g *Guard) Protection() (s protect.Settings, beside bool) {
	g.conf.mu.Lock()
	defer g.conf.mu.Unlock()
	return g.parts.inForce(), g.parts.overlay != nil
}

// SetProtection puts switches into force that the configuration cannot take.
// saved tells whether they are still there after a restart.
func (g *Guard) SetProtection(p protect.Settings) (saved bool, err error) {
	if err := p.Validate(); err != nil {
		return false, err
	}
	g.conf.mu.Lock()
	defer g.conf.mu.Unlock()
	g.parts.overlay = &protectionOverlay{Base: g.parts.configured, Protection: p}
	g.switchProtection()
	if g.parts.file == "" {
		return false, nil
	}
	raw, err := json.MarshalIndent(g.parts.overlay, "", "  ")
	if err != nil {
		return false, err
	}
	if err := core.WriteFile(g.parts.file, append(raw, '\n')); err != nil {
		slog.Warn("the protection switches apply, but cannot be saved", "file", g.parts.file, "error", err)
		return false, nil
	}
	return true, nil
}

// ForgetProtection goes back to the switches of the configuration.
func (g *Guard) ForgetProtection() {
	g.conf.mu.Lock()
	defer g.conf.mu.Unlock()
	g.dropProtectionOverlay()
	g.switchProtection()
}

// trap tells whether an address exists only to be found, and counts as such.
func (s *settings) trap(path string) bool {
	return s.traps[path] && s.on.On("decoy.path", "canary-use")
}
