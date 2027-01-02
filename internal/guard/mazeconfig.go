package guard

// The settings of the maze come from the configuration. Where that file cannot
// be written, as in a container that has none, what is set on the dashboard is
// kept in the data directory instead. It stands until the maze settings of the
// configuration change, which then win again: the same rule as for the mode.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/maze"
)

const mazeSettingsFile = "maze.json"

// mazePlan is the part of the settings that is worked out once.
type mazePlan struct {
	rules     *maze.Set
	threshold float64
}

func planMaze(m config.Maze) (*mazePlan, error) {
	rules, err := maze.Compile(m.EffectiveRules(), maze.Names(m.Profiles))
	if err != nil {
		return nil, err
	}
	return &mazePlan{rules, maze.Threshold(m.Sensitivity, m.Threshold)}, nil
}

// mazeOverlay is what the dashboard has saved beside the configuration.
type mazeOverlay struct {
	Base config.Maze `json:"base"` // what the configuration said at that time
	Maze config.Maze `json:"maze"`
}

type mazeConfig struct {
	mu         sync.Mutex // also orders the changes of the other settings
	file       string
	configured config.Maze
	overlay    *mazeOverlay
}

func sameMaze(a, b config.Maze) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

func readMazeOverlay(path string) *mazeOverlay {
	raw, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			slog.Warn("the maze settings of the dashboard cannot be read", "file", path, "error", err)
		}
		return nil
	}
	// A setting that a later version adds has its default in what an earlier one saved.
	o := &mazeOverlay{Base: config.Default().Maze, Maze: config.Default().Maze}
	if err = json.Unmarshal(raw, o); err == nil {
		err = o.Maze.Validate()
	}
	if err != nil {
		slog.Warn("the maze settings of the dashboard are not usable, the configuration applies", "file", path, "error", err)
		return nil
	}
	return o
}

// mazeConfigured takes the settings of a configuration, and returns those that
// are in force. The caller holds the lock.
func (g *Guard) mazeConfigured(cfg config.Config) (config.Maze, *mazePlan) {
	c := &g.conf
	c.configured = cfg.Maze
	path := ""
	if cfg.DataDir != "" {
		path = filepath.Join(cfg.DataDir, mazeSettingsFile)
	}
	if path != c.file {
		c.file, c.overlay = path, nil
		if path != "" {
			c.overlay = readMazeOverlay(path)
		}
	}
	if o := c.overlay; o != nil {
		if plan, err := planMaze(o.Maze); err == nil && sameMaze(o.Base, cfg.Maze) {
			return o.Maze, plan
		}
		slog.Info("the maze settings of the configuration have changed and apply again")
		g.dropMazeOverlay()
	}
	plan, err := planMaze(cfg.Maze)
	if err != nil { // Apply has checked this
		slog.Error("the rules of the maze cannot be used", "error", err)
	}
	return cfg.Maze, plan
}

func (g *Guard) dropMazeOverlay() {
	if g.conf.overlay != nil && g.conf.file != "" {
		if err := os.Remove(g.conf.file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			slog.Warn("old maze settings cannot be removed", "file", g.conf.file, "error", err)
		}
	}
	g.conf.overlay = nil
}

// MazeSettings returns the settings of the maze that are in force, and whether
// they were saved by the dashboard beside the configuration.
func (g *Guard) MazeSettings() (m config.Maze, beside bool) {
	g.conf.mu.Lock()
	defer g.conf.mu.Unlock()
	return g.set.Load().maze, g.conf.overlay != nil
}

// SetMaze puts settings into force that the configuration cannot take. saved
// tells whether they are still there after a restart.
func (g *Guard) SetMaze(m config.Maze) (saved bool, err error) {
	if err := m.Validate(); err != nil {
		return false, err
	}
	plan, err := planMaze(m)
	if err != nil {
		return false, err
	}
	g.conf.mu.Lock()
	defer g.conf.mu.Unlock()
	g.conf.overlay = &mazeOverlay{Base: g.conf.configured, Maze: m}
	s := *g.set.Load()
	s.maze, s.plan = m, plan
	g.set.Store(&s)
	if g.conf.file == "" {
		return false, nil
	}
	raw, err := json.MarshalIndent(g.conf.overlay, "", "  ")
	if err != nil {
		return false, err
	}
	if err := core.WriteFile(g.conf.file, append(raw, '\n')); err != nil {
		slog.Warn("the maze settings apply, but cannot be saved", "file", g.conf.file, "error", err)
		return false, nil
	}
	return true, nil
}

// ForgetMaze goes back to the settings of the configuration.
func (g *Guard) ForgetMaze() {
	g.conf.mu.Lock()
	defer g.conf.mu.Unlock()
	g.dropMazeOverlay()
	s := *g.set.Load()
	s.maze = g.conf.configured
	if plan, err := planMaze(s.maze); err == nil {
		s.plan = plan
	}
	g.set.Store(&s)
}

// TryMaze asks the rules about a request that never happened. rules is nil to
// ask those in force. Nothing is caught, counted or remembered.
func (g *Guard) TryMaze(rules []maze.Rule, f maze.Facts) (hit *maze.Hit, watched []maze.Hit, err error) {
	s := g.set.Load()
	plan := s.plan
	if rules != nil {
		set, err := maze.Compile(rules, maze.Names(s.maze.Profiles))
		if err != nil {
			return nil, nil, err
		}
		plan = &mazePlan{set, maze.Threshold(s.maze.Sensitivity, s.maze.Threshold)}
	}
	if plan == nil {
		return nil, nil, errors.New("there are no rules in force")
	}
	f.Threshold = plan.threshold
	hit, watched = plan.rules.Ask(f)
	return hit, watched, nil
}
