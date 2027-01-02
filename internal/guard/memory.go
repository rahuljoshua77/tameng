package guard

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/rahuljoshua77/tameng/internal/core"
)

const memoryUse = "learned behaviour"

// Remember writes down what was learned about the site and its visitors, so that
// neither is new after a restart. Names of visitors are pseudonyms already, but
// the numbers of records are not, so the file is encrypted.
func (g *Guard) Remember(path string) error {
	var b bytes.Buffer
	if err := g.brain.Track.Save(&b); err != nil {
		return err
	}
	if err := core.WriteFile(path, g.priv.Encrypt(memoryUse, b.Bytes())); err != nil {
		return err
	}
	return g.rememberMaze(filepath.Join(filepath.Dir(path), mazeMemoryFile))
}

// Recall reads it at the start. A file that cannot be read is set aside: Tameng
// then learns again, as it did on its first day.
func (g *Guard) Recall(path string) error {
	return errors.Join(g.recallMaze(filepath.Join(filepath.Dir(path), mazeMemoryFile)), g.recallLearned(path))
}

func (g *Guard) recallLearned(path string) error {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err == nil {
		if raw, err = g.priv.Decrypt(memoryUse, raw); err == nil {
			err = g.brain.Track.Load(bytes.NewReader(raw))
		}
	}
	if err != nil {
		_ = os.Rename(path, path+".unreadable")
		return fmt.Errorf("what was learned before cannot be read, so Tameng learns again (%s.unreadable): %w", path, err)
	}
	visitors, functions, known := g.brain.Track.Stats()
	slog.Info("remembers the site", "visitors", visitors, "functions", functions, "well_known", known)
	return nil
}
