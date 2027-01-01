package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	hashUpTo     = 100 << 20
	maxWatched   = 200_000
	reportAtOnce = 500
)

// known is what the agent remembers of a file.
type known struct {
	Size  int64  `json:"s"`
	Mtime int64  `json:"m"`
	Ctime int64  `json:"c,omitempty"` // cannot be set back like the other one
	Mode  uint32 `json:"p"`
	Owner string `json:"o,omitempty"`
	Hash  string `json:"h,omitempty"`
	In    bool   `json:"i,omitempty"` // a link whose content is watched as well
}

// integrity notices changes of files by comparing them with the last look.
// Content is only read when size, times, rights or owner have changed.
type integrity struct {
	root          string // comes before each path and is not reported
	paths, ignore []string
	state         string
	have          map[string]known // nil = nothing remembered yet
	watched       int
}

func (w *integrity) load() error {
	b, err := os.ReadFile(w.state)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return json.Unmarshal(b, &w.have)
}

func (w *integrity) save() error {
	b, err := json.Marshal(w.have)
	if err != nil {
		return err
	}
	return writeFile(w.state, b)
}

func (w *integrity) ignored(path string) bool {
	for _, p := range w.ignore {
		if ok, _ := filepath.Match(p, path); ok {
			return true
		}
		// A pattern that ends in /* means everything below.
		if dir, all := strings.CutSuffix(p, "/*"); all {
			for d := filepath.Dir(path); len(d) >= len(dir) && d != filepath.Dir(d); d = filepath.Dir(d) {
				if ok, _ := filepath.Match(dir, d); ok {
					return true
				}
			}
		}
	}
	for _, s := range []string{".swp", ".swx", "~", ".dpkg-new", ".dpkg-tmp"} {
		if strings.HasSuffix(path, s) {
			return true
		}
	}
	return false
}

// look walks through all paths. Places that cannot be read are left out of the
// comparison, so that a missing right does not look like deleted files.
func (w *integrity) look(ctx context.Context) (now map[string]known, blind []string, err error) {
	now = make(map[string]known, len(w.have))
	listed := make([]string, len(w.paths))
	for i, p := range w.paths {
		listed[i] = w.root + p
	}
	for _, pattern := range w.paths {
		roots, err := filepath.Glob(w.root + pattern)
		if err != nil {
			return nil, nil, err
		}
		for _, root := range roots {
			dir := entered(root, w.root, listed)
			if path := strings.TrimPrefix(root, w.root); dir != root && !w.ignored(path) {
				// The link itself stays watched, as it can be turned elsewhere.
				if st, err := os.Lstat(root); err == nil {
					k := known{Size: st.Size(), Mtime: st.ModTime().UnixNano(), Mode: uint32(st.Mode()), In: true}
					k.Owner, k.Ctime = owner(st)
					k.Hash, _ = content(root, st)
					now[path] = k
				}
			}
			err := filepath.WalkDir(dir, func(real string, d fs.DirEntry, err error) error {
				path := strings.TrimPrefix(filepath.Clean(real), w.root)
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err != nil {
					if !errors.Is(err, fs.ErrNotExist) {
						blind = append(blind, path)
					}
					if d != nil && d.IsDir() {
						return fs.SkipDir
					}
					return nil
				}
				if w.ignored(path) {
					if d.IsDir() {
						return fs.SkipDir
					}
					return nil
				}
				if len(now) >= maxWatched {
					return errTooMany
				}
				if t := d.Type(); !t.IsRegular() && t&fs.ModeSymlink == 0 {
					return nil
				}
				if _, seen := now[path]; seen {
					return nil
				}
				st, err := d.Info()
				if err != nil {
					return nil // gone since then
				}
				k := known{Size: st.Size(), Mtime: st.ModTime().UnixNano(), Mode: uint32(st.Mode())}
				k.Owner, k.Ctime = owner(st)
				old, had := w.have[path]
				if k.Hash = old.Hash; !had || old.Size != k.Size || old.Mtime != k.Mtime || old.Ctime != k.Ctime || old.Mode != k.Mode {
					if k.Hash, err = content(real, st); err != nil {
						k.Hash = ""
					}
				}
				now[path] = k
				return nil
			})
			if err != nil {
				return nil, nil, err
			}
		}
	}
	return now, blind, nil
}

var errTooMany = fmt.Errorf("more than %d files are watched; choose fewer directories", maxWatched)

// entered returns a directory in a form that a walk goes into also when it is a
// link to one, as /etc and /tmp are on macOS. Only a link that root has made
// counts, so that no user can send the agent elsewhere, and only one that leads
// to a place which is not listed anyway.
func entered(path, root string, listed []string) string {
	l, err := os.Lstat(path)
	if err != nil || l.Mode()&fs.ModeSymlink == 0 {
		return path
	}
	if who, _ := owner(l); !strings.HasPrefix(who, "0:") {
		return path
	}
	to, err := filepath.EvalSymlinks(path)
	if err != nil || below(to, listed) || root != "" && !below(to, []string{root}) {
		return path
	}
	if st, err := os.Stat(to); err != nil || !st.IsDir() {
		return path
	}
	return path + string(filepath.Separator)
}

// content returns the checksum of a file, or where a link leads.
func content(path string, st fs.FileInfo) (string, error) {
	if st.Mode()&fs.ModeSymlink != 0 {
		to, err := os.Readlink(path)
		return "-> " + to, err
	}
	if st.Size() > hashUpTo {
		return "", nil
	}
	f, err := openPlain(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if now, err := f.Stat(); err != nil || !now.Mode().IsRegular() {
		return "", errors.New("not a file any more")
	}
	return checksum(f)
}

func checksum(f io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, hashUpTo)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func below(path string, dirs []string) bool {
	for _, d := range dirs {
		if path == d || strings.HasPrefix(path, d+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// round compares and returns what has changed. The first look only remembers.
func (w *integrity) round(ctx context.Context) ([]observation, error) {
	now, blind, err := w.look(ctx)
	if err != nil {
		return nil, err
	}
	old := w.have
	w.have, w.watched = now, len(now)
	if old == nil {
		return nil, nil
	}
	var fresh []string // links whose content is looked at for the first time
	for path, k := range now {
		if was, had := old[path]; k.In && had && !was.In {
			fresh = append(fresh, path)
		}
	}
	var out []observation
	total := 0
	add := func(action, path string, k, was known) {
		if total++; total > reportAtOnce {
			return
		}
		f := map[string]string{"file.path": path, "file.name": filepath.Base(path), "file.size": strconv.FormatInt(k.Size, 10), "file.mode": fs.FileMode(k.Mode).String(), "file.owner": k.Owner, "file.mtime": time.Unix(0, k.Mtime).UTC().Format(time.RFC3339)}
		if to, link := strings.CutPrefix(k.Hash, "-> "); link {
			f["file.target_path"] = to
		} else if k.Hash != "" {
			f["file.hash.sha256"] = k.Hash
		}
		if was.Hash != "" && was.Hash != k.Hash && !strings.HasPrefix(was.Hash, "-> ") {
			f["file.hash.previous"] = was.Hash
		}
		if action == "attributes-changed" {
			f["file.previous"] = fs.FileMode(was.Mode).String() + " " + was.Owner
		}
		out = append(out, observation{dataset: "host.files", category: "file", action: action, log: [3]string{"file_event", "", "integrity"}, fields: f})
	}
	for path, k := range now {
		was, had := old[path]
		switch {
		case !had:
			if !below(path, blind) && !below(path, fresh) {
				add("created", path, k, was)
			}
		case was.Hash != k.Hash || was.Hash == "" && (was.Size != k.Size || was.Mtime != k.Mtime):
			add("changed", path, k, was)
		case was.Mode != k.Mode || was.Owner != k.Owner:
			add("attributes-changed", path, k, was)
		}
	}
	for path, k := range old {
		if _, still := now[path]; still {
			continue
		}
		if below(path, blind) { // not seen is not gone
			now[path] = k
			continue
		}
		add("deleted", path, k, known{})
	}
	if total > reportAtOnce {
		out = append(out, observation{dataset: "host.files", category: "file", action: "many-files-changed", log: [3]string{"file_event", "", "integrity"},
			fields: map[string]string{"event.count": strconv.Itoa(total)}, message: fmt.Sprintf("%d files have changed at once, for example by an update. %d of them are reported one by one.", total, reportAtOnce)})
	}
	return out, nil
}

func (a *Agent) watchFiles(ctx context.Context) error {
	w := &integrity{root: strings.TrimSuffix(a.conf.Integrity.Root, "/"), paths: a.conf.Integrity.Paths, ignore: a.conf.Integrity.Ignore, state: filepath.Join(a.conf.DataDir, "files.json")}
	if err := w.load(); err != nil {
		slog.Error("the remembered files cannot be read, the agent begins again", "error", err)
		w.have = nil
	}
	return every(ctx, time.Duration(a.conf.Integrity.Seconds)*time.Second, func() error {
		was := w.have
		found, err := w.round(ctx)
		if err != nil {
			return err
		}
		a.count("files", w.watched)
		if len(found) > 0 {
			// Read before report, which masks in the fields what looks like a secret,
			// also in a path. A file must not escape the search by its name.
			var changed []string
			for _, o := range found {
				if o.action == "created" || o.action == "changed" {
					changed = append(changed, o.fields["file.path"])
				}
			}
			if err := a.report(found...); err != nil {
				w.have = was // again in the next round
				return err
			}
			for _, p := range changed {
				a.suspect(suspect{path: p, how: "changed"})
			}
		}
		if len(found) > 0 || was == nil || len(was) != len(w.have) {
			return w.save()
		}
		return nil
	})
}
