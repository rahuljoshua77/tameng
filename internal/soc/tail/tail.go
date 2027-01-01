// Package tail follows log files across rotation, truncation and restarts.
//
// Each line gets a key that stays the same when the line is read again, so that
// a crash between delivering lines and remembering the position leads to a
// repeated delivery that the receiver recognises, and never to a gap.
package tail

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"
)

// MaxLine is the longest line. What goes beyond is cut off.
const MaxLine = 200 << 10

const (
	perTurn  = 1 << 20 // bytes of one file before the others have their turn
	maxFiles = 1000
	// linger is how long a file is still read after it has lost its name: the
	// program writes into it until it is told to open the new one.
	linger = 5 * time.Second
)

// Watch names files and how to read them.
type Watch struct {
	Path   string `json:"path"` // may contain * and ?
	Format string `json:"format,omitempty"`
}

// Line is one line of a file.
type Line struct {
	Path, Format, Data, Key string
}

// Status tells how a file is doing.
type Status struct {
	Path    string    `json:"path"`
	Lines   int64     `json:"lines"`
	Behind  int64     `json:"behind_bytes"`
	Problem string    `json:"problem,omitempty"`
	Last    time.Time `json:"last,omitzero"`
}

// Follower reads the files.
type Follower struct {
	watches []Watch
	state   string // file with the positions
	scan    time.Duration
	poll    time.Duration

	files map[string]*file // path -> the file that has this name now
	old   []*file          // renamed files that are not read to the end yet
	first bool             // nothing was remembered: begin at the end

	mu     sync.Mutex
	status map[string]*Status
}

type file struct {
	path, format string
	f            *os.File
	at           int64 // behind the last delivered line
	gen          string
	inode        string
	skip         bool      // inside of a line that is too long
	left         time.Time // when it lost its name
	done         bool      // it has, and is read to the end
}

type position struct {
	Path  string `json:"path"`
	Inode string `json:"inode"`
	Gen   string `json:"gen"`
	At    int64  `json:"at"`
}

// New prepares to follow files. Positions are kept in the file state.
func New(watches []Watch, state string) (*Follower, error) {
	for _, w := range watches {
		if _, err := filepath.Match(w.Path, ""); err != nil || !filepath.IsAbs(w.Path) {
			return nil, fmt.Errorf("%q is not a full path or pattern", w.Path)
		}
	}
	return &Follower{watches: watches, state: state, scan: 10 * time.Second, poll: 300 * time.Millisecond, files: map[string]*file{}, status: map[string]*Status{}}, nil
}

// Status lists all files.
func (t *Follower) Status() []Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Status, 0, len(t.status))
	for _, s := range t.status {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func (t *Follower) note(path string, f func(*Status)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.status[path]
	if s == nil {
		s = &Status{Path: path}
		t.status[path] = s
	}
	f(s)
}

// Run delivers lines until the context ends. deliver returns when the lines are
// safe; after an error they are delivered again.
func (t *Follower) Run(ctx context.Context, deliver func(context.Context, []Line) error) error {
	saved, err := t.load()
	if err != nil {
		return err
	}
	t.find(saved)
	if err := t.save(); err != nil { // the generations have to be known before the first line leaves
		return err
	}
	defer func() {
		for _, f := range t.all() {
			f.f.Close()
		}
	}()
	scanned := time.Now()
	for {
		busy := false
		for _, f := range t.all() {
			more, err := t.read(ctx, f, deliver)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				slog.Warn("lines could not be delivered, trying again", "file", f.path, "error", err)
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(2 * time.Second):
				}
			}
			busy = busy || more
		}
		if time.Since(scanned) >= t.scan || t.moved() {
			t.find(nil)
			if err := t.save(); err != nil {
				slog.Error("the positions of the log files could not be stored", "error", err)
			}
			scanned = time.Now()
		}
		if busy && ctx.Err() == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(t.poll):
		}
	}
}

func (t *Follower) all() []*file {
	out := append([]*file(nil), t.old...)
	paths := make([]string, 0, len(t.files))
	for p := range t.files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		out = append(out, t.files[p])
	}
	return out
}

// moved notices at once when a name belongs to another file.
func (t *Follower) moved() bool {
	for _, f := range t.files {
		if replaced(f) {
			return true
		}
	}
	return false
}

func replaced(f *file) bool {
	now, err := os.Stat(f.path)
	if err != nil {
		return false // until the new file exists the old one is still read
	}
	was, err := f.f.Stat()
	// A file that is emptied stays the same one; read notices that.
	return err != nil || !os.SameFile(now, was)
}

// deleted says that a file has no name left and nobody has written to it for a
// while. To hold it would keep its room on the disk taken.
func deleted(f *file) bool {
	if _, err := os.Stat(f.path); !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	st, err := f.f.Stat()
	return err == nil && unlinked(st) && time.Since(st.ModTime()) > time.Minute
}

func generation() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b) // never fails
	return hex.EncodeToString(b)
}

// find opens files that are new. saved is only given at the start.
func (t *Follower) find(saved map[string]position) {
	start := saved != nil
	for p, f := range t.files {
		if replaced(f) || deleted(f) {
			f.left = time.Now()
			t.old = append(t.old, f)
			delete(t.files, p)
		}
	}
	for _, w := range t.watches {
		paths := []string{w.Path}
		if bytes.ContainsAny([]byte(w.Path), "*?[") {
			paths, _ = filepath.Glob(w.Path) // the pattern was checked by New
		}
		for _, p := range paths {
			if t.files[p] != nil {
				continue
			}
			if len(t.files) >= maxFiles {
				t.note(p, func(s *Status) { s.Problem = fmt.Sprintf("not read, more than %d files match", maxFiles) })
				continue
			}
			h, err := openLog(p)
			if err != nil {
				t.note(p, func(s *Status) { s.Problem = err.Error() })
				continue
			}
			st, err := h.Stat()
			if err != nil || !st.Mode().IsRegular() {
				h.Close()
				t.note(p, func(s *Status) { s.Problem = "not a regular file" })
				continue
			}
			f := &file{path: p, format: w.Format, f: h, gen: generation(), inode: inode(st)}
			if was, ok := saved[p]; start && ok {
				if was.Inode == f.inode && was.At <= st.Size() {
					f.at, f.gen = was.At, was.Gen
				} else {
					t.rest(was, w.Format)
				}
			} else if start && t.first {
				f.at = st.Size() // what happened before must not alarm anybody now
			}
			t.files[p] = f
			t.note(p, func(s *Status) { s.Problem = "" })
		}
	}
}

// rest finds the file that was renamed while nobody was looking, to read the
// lines that were still missing.
func (t *Follower) rest(was position, format string) {
	if was.Inode == "" {
		return
	}
	near, _ := filepath.Glob(was.Path + "*")
	for _, p := range near {
		st, err := os.Stat(p)
		if err != nil || inode(st) != was.Inode || st.Size() < was.At {
			continue
		}
		if h, err := openLog(p); err == nil {
			t.old = append(t.old, &file{path: was.Path, format: format, f: h, gen: was.Gen, at: was.At, inode: was.Inode})
			return
		}
	}
}

// read delivers the complete lines behind the position of a file.
func (t *Follower) read(ctx context.Context, f *file, deliver func(context.Context, []Line) error) (more bool, err error) {
	st, err := f.f.Stat()
	if err != nil {
		return false, err
	}
	size := st.Size()
	if size < f.at { // emptied: everything in it is new
		f.at, f.gen, f.skip = 0, generation(), false
		if err := t.save(); err != nil {
			return false, err
		}
	}
	old := t.files[f.path] != f
	over := old && time.Since(f.left) >= linger // nothing more is written to it
	f.done = old && size == f.at
	if size == f.at {
		if over {
			t.drop(f)
		}
		return false, nil
	}
	buf := make([]byte, min(max(size-f.at, 64<<10), perTurn))
	n, err := f.f.ReadAt(buf, f.at)
	if err != nil && !errors.Is(err, io.EOF) {
		t.note(f.path, func(s *Status) { s.Problem = err.Error() })
		return false, nil
	}
	buf = buf[:n]
	var lines []Line
	done := 0
	for {
		i := bytes.IndexByte(buf[done:], '\n')
		if i < 0 {
			break
		}
		if data := bytes.TrimRight(buf[done:done+i], "\r"); len(data) > 0 && !f.skip {
			lines = append(lines, Line{f.path, f.format, string(data[:min(len(data), MaxLine)]), f.gen + "-" + strconv.FormatInt(f.at+int64(done), 10)})
		}
		f.skip = false
		done += i + 1
	}
	skip := false
	switch left := len(buf) - done; {
	case over && f.at+int64(n) == size && left > 0: // nobody will finish this line any more
		if !f.skip {
			lines = append(lines, Line{f.path, f.format, string(buf[done:min(len(buf), done+MaxLine)]), f.gen + "-" + strconv.FormatInt(f.at+int64(done), 10)})
		}
		done = len(buf)
	case left > MaxLine:
		if !f.skip {
			lines = append(lines, Line{f.path, f.format, string(buf[done : done+MaxLine]), f.gen + "-" + strconv.FormatInt(f.at+int64(done), 10)})
		}
		skip, done = true, len(buf)
	}
	if done == 0 {
		return false, nil
	}
	if len(lines) > 0 {
		if err := deliver(ctx, lines); err != nil {
			return false, err
		}
	}
	f.at += int64(done)
	f.skip = f.skip || skip
	t.note(f.path, func(s *Status) {
		s.Lines, s.Behind, s.Problem = s.Lines+int64(len(lines)), size-f.at, ""
		s.Last = time.Now().UTC()
	})
	if err := t.save(); err != nil {
		slog.Error("the positions of the log files could not be stored", "error", err)
	}
	return size > f.at && done > 0 && n == perTurn, nil
}

func (t *Follower) drop(f *file) {
	f.f.Close()
	for i, x := range t.old {
		if x == f {
			t.old = append(t.old[:i], t.old[i+1:]...)
			break
		}
	}
	if t.files[f.path] != nil {
		return
	}
	if _, err := os.Stat(f.path); errors.Is(err, fs.ErrNotExist) {
		t.mu.Lock()
		delete(t.status, f.path)
		t.mu.Unlock()
	}
}

func (t *Follower) load() (map[string]position, error) {
	b, err := os.ReadFile(t.state)
	if errors.Is(err, os.ErrNotExist) {
		t.first = true
		return map[string]position{}, nil
	} else if err != nil {
		return nil, err
	}
	var list []position
	if err := json.Unmarshal(b, &list); err != nil {
		slog.Error("the stored positions of the log files are damaged; reading continues at the end of each file", "error", err)
		t.first = true
		return map[string]position{}, nil
	}
	out := map[string]position{}
	for _, p := range list {
		out[p.Path] = p
	}
	return out, nil
}

func (t *Follower) save() error {
	list := make([]position, 0, len(t.files))
	seen := map[string]bool{}
	for _, f := range t.all() { // an unfinished old file is more important than the new one
		// Of a file that has lost its name and is read to the end nothing is left to remember.
		if !seen[f.path] && !f.done {
			seen[f.path] = true
			list = append(list, position{f.path, f.inode, f.gen, f.at})
		}
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return replace(t.state, b)
}

// replace writes a file so that a crash leaves the old or the new content.
func replace(path string, b []byte) error {
	tmp := path + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
