package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/api"
	"github.com/rahuljoshua77/tameng/internal/soc/ingest"
	"github.com/rahuljoshua77/tameng/internal/soc/queue"
	"github.com/rahuljoshua77/tameng/internal/soc/respond"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
	"github.com/rahuljoshua77/tameng/internal/soc/tail"
	"github.com/rahuljoshua77/tameng/internal/system"
)

// watch is what the server knows about its own state.
type watch struct {
	one      sync.Mutex // examines at a time
	backing  sync.Mutex // one backup at a time: a second one would remove the first as cut off
	mu       sync.Mutex
	problems map[string]api.Problem
	before   ingest.Snapshot
	stuck    time.Time
	at       time.Time
	cpu      float64
	load     float64 // share of one processor in the last round
	backup   time.Time
	failed   string // the last backup
	clean    time.Time
	disk     string // how scarce it was in the last round
	damaged  int64  // bytes of the queue in the last round
	faults   uint64 // of the enrichment
	held     map[string]heldProblem
	told     map[string]bool // problems that somebody was told about
	sources  map[string]*sourceWatch
}

// What happens at a moment, such as a loss, stays on the page for a while.
type heldProblem struct {
	api.Problem
	until time.Time
}

// sourceWatch compares the numbers of a source with those of one to two hours ago.
type sourceWatch struct {
	from, next tally
	turn       time.Time
}

type tally struct{ events, failures int64 }

const (
	holdProblem = 10 * time.Minute
	// A warning is announced when it has lasted for so long. Many end by themselves.
	patience = 10 * time.Minute
)

func (w *watch) init() {
	w.problems, w.at, w.cpu = map[string]api.Problem{}, time.Now(), system.CPU()
	w.held, w.told, w.sources = map[string]heldProblem{}, map[string]bool{}, map[string]*sourceWatch{}
}

const round = 15 * time.Second

// guard looks after the platform itself. A detection that fails silently is
// worse than none, because everybody relies on it.
func (s *Server) guard(ctx context.Context) {
	t := time.NewTicker(round)
	defer t.Stop()
	for {
		if err := s.look(ctx, time.Now()); err != nil && ctx.Err() == nil {
			slog.Error("the state of the server could not be examined", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// look finds out what is wrong now, and tells what has changed.
func (s *Server) look(ctx context.Context, now time.Time) error {
	s.watch.one.Lock()
	defer s.watch.one.Unlock()
	found, lost := map[string]api.Problem{}, map[string]string{}
	bad := func(id, level, f string, a ...any) {
		found[id] = api.Problem{ID: id, Level: level, Text: fmt.Sprintf(f, a...), Since: now.UTC()}
	}
	// moment is for what has happened just now and may not happen again.
	moment := func(id, level, f string, a ...any) {
		bad(id, level, f, a...)
		s.watch.held[id] = heldProblem{found[id], now.Add(holdProblem)}
	}
	var failures []error
	x, q := s.pipe.Stats.Snapshot(), s.q.State()
	w := &s.watch
	w.mu.Lock()
	old := w.before
	w.before = x
	if q.Waiting == 0 && !s.pipe.Busy() || x.Processed+x.Failed+x.Repeated != old.Processed+old.Failed+old.Repeated {
		w.stuck = time.Time{}
	} else if w.stuck.IsZero() {
		w.stuck = now
	}
	stuck := w.stuck
	if cpu := system.CPU(); now.After(w.at) {
		w.load, w.cpu, w.at = (cpu-w.cpu)/now.Sub(w.at).Seconds(), cpu, now
	}
	if w.failed != "" {
		bad("backup", "warning", "The last backup failed: %s", w.failed)
	}
	w.mu.Unlock()

	if err := s.st.Ping(ctx); err != nil {
		bad("database", "critical", "The database does not answer: %v", err)
	}
	if x.StoreError != "" {
		bad("storing", "critical", "Nothing can be stored at the moment, new events wait in the queue: %s", x.StoreError)
	}
	if !stuck.IsZero() && now.Sub(stuck) > time.Minute {
		bad("stuck", "critical", "Events wait, but none has been processed for %s.", now.Sub(stuck).Round(time.Second))
	}
	switch share := float64(q.Waiting) / float64(q.Limit); {
	case share > .9:
		bad("queue", "critical", "The queue is %.0f%% full. When it is full, senders are turned away.", share*100)
	case share > .5:
		bad("queue", "warning", "The queue is %.0f%% full, events arrive faster than they are processed.", share*100)
	}
	if free, total, ok := system.Disk(s.conf.DataDir); ok && total > 0 {
		if l := scarce(free, total, w.disk); l != "" {
			bad("disk", l, "Only %s of the disk are free.", size(int64(free)))
		}
		w.disk = found["disk"].Level
	}
	if n := q.Corrupted - w.damaged; n > 0 {
		moment("corrupted", "critical", "A file of the queue is damaged. Records of %s that were confirmed already are lost. Check the disk.", size(n))
	}
	w.damaged = q.Corrupted
	if n := s.enrich.Faults.Load(); n > w.faults {
		moment("enrichment", "warning", "%d events could not be enriched. Threat intelligence, countries and the inspection of requests are missing in them. See the log of the server.", n-w.faults)
		w.faults = n
	}
	for day, why := range s.st.Damaged() {
		at, _ := time.Parse("20060102", day)
		bad("damaged-"+day, "critical", "The events of %s are damaged and missing in searches. New events are stored. %s", at.Format("2 January 2006"), why)
	}
	for source, d := range x.Clocks {
		how := "late"
		if d < 0 {
			how = "ahead"
		}
		bad("clock-"+source, "warning", "The times of %s are always %s or more %s. Its clock is wrong, or it delivers late. Rules that compare it with other machines may miss an attack.", source, d.Abs().Round(time.Minute), how)
	}
	if n := x.Dropped - old.Dropped; n > 0 && x.Dropped > 0 {
		moment("dropped", "critical", "%d syslog messages were lost in the last %s.", n, round)
	}
	if n := x.Engine.Evicted - old.Engine.Evicted; n > 0 && x.Engine.Evicted > 0 {
		moment("memory", "warning", "Rules had to forget %d groups too early, because very many addresses or users appear at once.", n)
	}
	if x.Panics > old.Panics {
		moment("decoder", "critical", "A decoder or the correlation failed inside. Events were not examined completely. See the log of the server and Dead letters.")
	}
	if s.cert != nil {
		if e := s.cert.expires(); !e.IsZero() && e.Sub(now) < 14*24*time.Hour {
			bad("certificate", "warning", "The certificate of the server is valid until %s only.", e.UTC().Format("2 January 2006"))
		}
	}
	if s.respond.Paused() {
		bad("paused", "warning", "Automatic measures are paused.")
	}
	if off := s.catalog.SwitchedOff(); len(off) > 0 {
		bad("rules", "warning", "Own rules or decoders that do not work with this version were switched off at the start: %s.", strings.Join(off, ", "))
	}
	if fs, err := s.st.Feeds(ctx); err != nil {
		failures = append(failures, err)
	} else {
		for _, f := range fs {
			if f.Enabled && f.HasSecret && strings.HasPrefix(strings.ToLower(f.URL), "http://") {
				bad(fmt.Sprintf("feed-open-%d", f.ID), "warning", "The key for the feed %s is sent without encryption. Use an address with https.", f.Name)
			}
			if f.Enabled && f.Failures >= 3 {
				bad(fmt.Sprintf("feed-%d", f.ID), "warning", "The feed %s could not be fetched %d times in a row: %s", f.Name, f.Failures, f.Error)
			}
		}
	}
	if cs, err := s.st.Channels(ctx); err != nil {
		failures = append(failures, err)
	} else {
		s.respond.Know(cs)
		for _, c := range cs {
			if c.Enabled && c.Error != "" {
				bad(fmt.Sprintf("channel-%d", c.ID), "warning", "Messages to %s do not arrive: %s", c.Name, c.Error)
			}
		}
	}
	if s.files != nil {
		for _, f := range s.files.Status() {
			if f.Problem != "" {
				bad("file-"+f.Path, "warning", "%s cannot be read: %s", f.Path, f.Problem)
			}
		}
	}

	// Sources and agents that have fallen silent.
	silent, back, err := s.st.MarkSilent(ctx, now)
	failures = append(failures, err)
	for _, x := range silent {
		failures = append(failures, s.tell(now, "source-silent", map[string]string{"tameng.source": x.ID, "tameng.last_event": x.LastSeen.Format(time.RFC3339)}, "The source "+x.ID+" has gone silent."))
	}
	for _, x := range back {
		failures = append(failures, s.tell(now, "source-back", map[string]string{"tameng.source": x.ID}, "The source "+x.ID+" is back."))
	}
	if l, err := s.st.Sources(ctx); err != nil {
		failures = append(failures, err)
	} else {
		for _, x := range l {
			if f, n := w.unreadable(x, now); f >= 10 && f*10 > n {
				bad("unreadable-"+x.ID, "warning", "%d of the last %d records of %s could not be understood, so no rule sees them. See Dead letters.", f, n, x.ID)
			}
			if x.Silent {
				bad("silent-"+x.ID, "warning", "%s has sent nothing since %s.", x.ID, x.LastSeen.UTC().Format("2 Jan 15:04 UTC"))
			}
		}
	}
	if l, err := s.st.Agents(ctx); err != nil {
		failures = append(failures, err)
	} else {
		alive := map[string]string{}
		for _, a := range l {
			if !a.Disabled && now.Sub(a.LastSeen) < api.AgentGone {
				name := strings.ToLower(a.Name)
				if _, two := alive[name]; two {
					bad("twins-"+name, "warning", "Two agents call themselves %s. Their events and measures are mixed up. Give one of them another name, or disable it.", a.Name)
				}
				alive[name] = a.ID
				var st struct {
					Clock float64 `json:"clock_behind_seconds"`
				}
				if json.Unmarshal(a.Status, &st) == nil && math.Abs(st.Clock) > 120 {
					how := "behind"
					if st.Clock < 0 {
						how = "ahead"
					}
					bad("clock-agent-"+a.ID, "warning", "The clock of %s is %s %s. The agent corrects the times of its events, but the logs on the machine itself are wrong.", a.Name, time.Duration(math.Abs(st.Clock)*float64(time.Second)).Round(time.Second), how)
				}
			}
			// After a start of the server the agents need a moment to report.
			if !a.Disabled && now.Sub(a.LastSeen) > api.AgentGone && now.Sub(s.started) > api.AgentGone {
				lost["agent-"+a.ID] = a.Name
				bad("agent-"+a.ID, "warning", "The agent on %s has not reported since %s.", a.Name, a.LastSeen.UTC().Format("2 Jan 15:04 UTC"))
			}
		}
	}
	w.mu.Lock()
	for id, h := range w.held {
		if now.After(h.until) {
			delete(w.held, id)
		} else if _, still := found[id]; !still {
			found[id] = h.Problem
		}
	}
	w.mu.Unlock()
	return errors.Join(append(failures, s.changed(ctx, now, found, lost))...)
}

// unreadable returns how many records of a source were not understood in the
// last one to two hours, and how many it has sent.
func (w *watch) unreadable(x store.Source, now time.Time) (failed, all int64) {
	t := w.sources[x.ID]
	have := tally{x.Events, x.Failures}
	if t == nil {
		t = &sourceWatch{from: have, next: have, turn: now}
		if now.Sub(x.FirstSeen) < time.Hour {
			t.from, t.next = tally{}, tally{}
		}
		w.sources[x.ID] = t
	}
	if now.Sub(t.turn) > time.Hour {
		t.from, t.next, t.turn = t.next, have, now
	}
	f := have.failures - t.from.failures
	return f, f + have.events - t.from.events
}

// stops lists the problems with which the pipeline itself stands still. A
// message about them must not wait in it.
var stops = map[string]bool{"storing": true, "stuck": true, "queue": true, "database": true}

// Some problems are told in another way, or somebody has caused them on purpose.
func spoken(id string) bool {
	return id == "paused" || strings.HasPrefix(id, "silent-") || strings.HasPrefix(id, "agent-")
}

// changed compares the problems with those of the last round. What is new
// becomes an event, so that the rules and channels treat it like any other
// finding.
func (s *Server) changed(ctx context.Context, now time.Time, found map[string]api.Problem, lost map[string]string) error {
	w := &s.watch
	w.mu.Lock()
	old := w.problems
	for id, p := range found {
		if o, ok := old[id]; ok {
			p.Since = o.Since
			found[id] = p
		}
	}
	w.problems = found
	w.mu.Unlock()
	var errs []error
	for id, p := range found {
		o, had := old[id]
		worse := p.Level == "critical" && (!had || o.Level != "critical")
		if !had || worse {
			slog.Warn("a problem of the platform", "problem", id, "level", p.Level, "text", p.Text)
		}
		switch {
		case lost[id] != "":
			if !had {
				errs = append(errs, s.tell(now, "agent-lost", map[string]string{"host.name": lost[id]}, p.Text))
			}
		case worse:
			if w.told[id] = true; stops[id] {
				s.respond.Urgent(ctx, p.Text)
			}
			errs = append(errs, s.tell(now, "detection-degraded", map[string]string{"tameng.problem": id}, p.Text))
		case p.Level != "critical" && !w.told[id] && !spoken(id) && (id == "memory" || now.Sub(p.Since) >= patience):
			w.told[id] = true
			errs = append(errs, s.tell(now, "platform-warning", map[string]string{"tameng.problem": id}, p.Text))
		}
	}
	for id, p := range old {
		if _, still := found[id]; !still {
			slog.Info("a problem is solved", "problem", id, "after", now.Sub(p.Since).Round(time.Second).String())
			delete(w.told, id)
			if p.Level == "critical" {
				errs = append(errs, s.tell(now, "detection-restored", map[string]string{"tameng.problem": id}, "Solved: "+p.Text))
			}
		}
	}
	return errors.Join(errs...)
}

// tell puts an event about the platform into its own pipeline.
func (s *Server) tell(now time.Time, action string, fields map[string]string, text string) error {
	b, err := json.Marshal(map[string]any{"tameng": "agent", "time": now.UTC().Format(time.RFC3339Nano), "dataset": "tameng.health", "category": "host", "action": action, "message": text,
		"log": map[string]string{"product": "tameng", "service": "health"}, "fields": fields})
	if err != nil {
		return err
	}
	err = s.in.Add(ingest.Record{Source: "tameng", Format: "tameng-agent", Received: now.UTC(), Data: string(b)})
	if errors.Is(err, queue.ErrFull) || errors.Is(err, queue.ErrClosed) {
		return nil // the problem itself is on the page about the system
	}
	return err
}

// tellExploited puts an event about a machine with exploited holes into the
// pipeline, so that the rules, incidents and channels treat it like any other.
func (s *Server) tellExploited(fields map[string]string, text string) error {
	now := time.Now().UTC()
	b, err := json.Marshal(map[string]any{"tameng": "agent", "time": now.Format(time.RFC3339Nano), "dataset": "host.packages", "category": "configuration", "action": "vulnerability-exploited", "outcome": "failure", "message": text,
		"log": map[string]string{"product": "tameng", "service": "vulnerabilities"}, "fields": fields})
	if err != nil {
		return err
	}
	// An error is returned also when the queue is full, so that it is tried again.
	return s.in.Add(ingest.Record{Source: "tameng", Format: "tameng-agent", Received: now, Data: string(b)})
}

// Problems lists what is wrong, the serious things first.
func (s *Server) Problems() []api.Problem {
	s.watch.mu.Lock()
	defer s.watch.mu.Unlock()
	out := make([]api.Problem, 0, len(s.watch.problems)+1)
	// Whoever looks after everything else can stand still as well.
	if d := time.Since(s.watch.at); d > 8*round {
		out = append(out, api.Problem{ID: "guard", Level: "critical", Since: s.watch.at.UTC(), Text: fmt.Sprintf("The server has not examined its own state for %s, so other problems may be missing here.", d.Round(time.Second))})
	}
	for _, p := range s.watch.problems {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Level != out[j].Level {
			return out[i].Level == "critical"
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func size(n int64) string {
	for _, u := range []struct {
		n    int64
		name string
	}{{1e9, "GB"}, {1e6, "MB"}, {1e3, "KB"}} {
		if n >= u.n {
			return fmt.Sprintf("%.1f %s", float64(n)/float64(u.n), u.name)
		}
	}
	return fmt.Sprintf("%d bytes", n)
}

// State is the page about the system.
type State struct {
	Version    string          `json:"version"`
	Started    time.Time       `json:"started"`
	Go         string          `json:"go"`
	OS         string          `json:"os"`
	Processors int             `json:"processors"`
	Load       float64         `json:"cpu_share"` // of one processor
	Memory     uint64          `json:"memory_bytes"`
	Goroutines int             `json:"goroutines"`
	DiskFree   uint64          `json:"disk_free_bytes"`
	DiskTotal  uint64          `json:"disk_total_bytes"`
	Database   int64           `json:"database_bytes"`
	Events     int64           `json:"stored_events"`
	Days       int             `json:"stored_days"`
	Oldest     time.Time       `json:"oldest_day,omitzero"`
	Schema     int             `json:"schema_version"`
	Pipeline   ingest.Snapshot `json:"pipeline"`
	Queue      queue.State     `json:"queue"`
	Problems   []api.Problem   `json:"problems"`
	Routes     []api.RouteStat `json:"routes"`
	Rules      int             `json:"rules"`
	Blind      int             `json:"rules_without_data"`
	Files      []tail.Status   `json:"files"`
	LastBackup time.Time       `json:"last_backup,omitzero"`
	BackupOn   bool            `json:"scheduled_backup"`
}

// Describe collects the numbers for the page about the system.
func (s *Server) Describe(ctx context.Context) (any, error) {
	o := State{Version: s.version, Started: s.started.UTC(), Go: runtime.Version(), OS: runtime.GOOS + "/" + runtime.GOARCH, Processors: runtime.NumCPU(), Memory: system.Memory(), Goroutines: runtime.NumGoroutine(),
		Database: s.st.Size(), Pipeline: s.pipe.Stats.Snapshot(), Queue: s.q.State(), Problems: s.Problems(), Routes: s.api.Routes(), Files: []tail.Status{}, BackupOn: s.conf.BackupHours > 0}
	o.DiskFree, o.DiskTotal, _ = system.Disk(s.conf.DataDir)
	var err error
	if o.Days, o.Oldest, o.Events, err = s.st.Partitions(ctx); err != nil {
		return nil, err
	}
	if o.Schema, err = s.st.Schema(ctx); err != nil {
		return nil, err
	}
	set := s.catalog.Set()
	for _, r := range set.Rules() {
		if r.Quiet || r.Muted {
			continue
		}
		o.Rules++
		if !set.HasData(r.ID) {
			o.Blind++
		}
	}
	if s.files != nil {
		o.Files = s.files.Status()
	}
	s.watch.mu.Lock()
	o.Load, o.LastBackup = s.watch.load, s.watch.backup
	s.watch.mu.Unlock()
	return o, nil
}

// --- regular work

func (s *Server) housekeeping(ctx context.Context) {
	if s.conf.BackupDir != "" {
		if l, err := backups(s.conf.BackupDir); err == nil && len(l) > 0 {
			if st, err := os.Stat(l[len(l)-1]); err == nil {
				s.watch.mu.Lock()
				s.watch.backup = st.ModTime()
				s.watch.mu.Unlock()
			}
		}
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		s.keep(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) keep(ctx context.Context, now time.Time) {
	set := s.set.Load()
	s.watch.mu.Lock()
	clean, backup := now.Sub(s.watch.clean) > time.Hour, s.conf.BackupHours > 0 && now.Sub(s.watch.backup) > time.Duration(s.conf.BackupHours)*time.Hour
	if clean {
		s.watch.clean = now
	}
	s.watch.mu.Unlock()
	if set.SilenceMinutes > 0 {
		if err := s.st.WatchNewSources(ctx, int64(set.SilenceMinutes)*60); err != nil && ctx.Err() == nil {
			slog.Error("new sources could not be watched", "error", err)
		}
	}
	if clean {
		day := 24 * time.Hour
		dropped, err := s.st.Cleanup(ctx, store.Keep{Events: time.Duration(set.EventDays) * day, Alerts: time.Duration(set.IncidentDays) * day, Audit: time.Duration(set.AuditDays) * day, Once: respond.Once()}, now)
		if err != nil && ctx.Err() == nil {
			slog.Error("old data could not be removed", "error", err)
		}
		if len(dropped) > 0 {
			slog.Info("old events were removed", "days", strings.Join(dropped, ", "))
		}
		if n, err := s.st.ExpireIndicators(ctx); err != nil && ctx.Err() == nil {
			slog.Error("old indicators could not be removed", "error", err)
		} else if n > 0 {
			if err := s.intel.Reload(ctx); err != nil && ctx.Err() == nil {
				slog.Error("the indicators could not be read", "error", err)
			}
		}
		if err := s.catalog.Exceptions(ctx); err != nil && ctx.Err() == nil { // some have run out
			slog.Error("the exceptions could not be read", "error", err)
		}
	}
	if backup {
		if dir, err := s.Backup(ctx); err != nil && ctx.Err() == nil {
			slog.Error("the backup failed", "error", err)
		} else if err == nil {
			slog.Info("a backup was written", "path", dir)
		}
	}
}

func backups(dir string) ([]string, error) {
	l, err := filepath.Glob(filepath.Join(dir, "tameng-????????-??????"))
	slices.Sort(l)
	return l, err
}

// Backup writes a copy of the databases while everything goes on, and removes
// the oldest copies.
func (s *Server) Backup(ctx context.Context) (dir string, err error) {
	// The scheduled one and one asked for by hand can be due at the same time.
	s.watch.backing.Lock()
	defer s.watch.backing.Unlock()
	defer func() {
		s.watch.mu.Lock()
		defer s.watch.mu.Unlock()
		if s.watch.failed = ""; err != nil {
			s.watch.failed = err.Error()
			// The next try is not due immediately.
			s.watch.backup = time.Now().Add(-time.Duration(s.conf.BackupHours)*time.Hour + 30*time.Minute)
			return
		}
		s.watch.backup = time.Now()
	}()
	to := s.conf.BackupDir
	if to == "" {
		to = filepath.Join(s.conf.DataDir, "backups")
	}
	if err := os.MkdirAll(to, 0o700); err != nil {
		return "", err
	}
	// What a backup has left behind that was cut off, for example by a power cut.
	if l, err := filepath.Glob(filepath.Join(to, "tameng-????????-??????.partial")); err == nil {
		for _, x := range l {
			if err := os.RemoveAll(x); err != nil {
				return "", err
			}
		}
	}
	for at := time.Now().UTC(); ; at = at.Add(time.Second) { // a second one in the same second
		dir = filepath.Join(to, "tameng-"+at.Format("20060102-150405"))
		if _, err := os.Stat(dir); err != nil {
			break
		}
	}
	if err := s.st.Backup(ctx, dir); err != nil {
		return "", err
	}
	if err := errors.Join(syncTree(dir), syncFile(to)); err != nil {
		return "", err
	}
	l, err := backups(to)
	if err != nil {
		return dir, err
	}
	for len(l) > s.conf.BackupKeep {
		if err := os.RemoveAll(l[0]); err != nil {
			return dir, err
		}
		l = l[1:]
	}
	return dir, nil
}

// Restore puts a backup in the place of the databases while the server does
// not run. With replace the present ones are moved aside, never removed. With
// skip, days whose events are damaged are left out instead of refusing the whole
// backup, and listed.
func Restore(conf Config, from string, replace, skip bool) (aside string, left []string, err error) {
	if st, err := os.Stat(filepath.Join(from, "tameng.db")); err != nil || !st.Mode().IsRegular() {
		return "", nil, fmt.Errorf("%s is not a backup of Tameng", from)
	}
	if err := os.MkdirAll(conf.DataDir, 0o700); err != nil {
		return "", nil, err
	}
	unlock, err := system.Lock(filepath.Join(conf.DataDir, "lock"))
	if err != nil {
		return "", nil, fmt.Errorf("stop the server first: %w", err)
	}
	defer unlock()
	db := filepath.Join(conf.DataDir, "db")
	part := db + ".partial"
	if err := os.RemoveAll(part); err != nil {
		return "", nil, err
	}
	if err := os.CopyFS(part, os.DirFS(from)); err != nil {
		return "", nil, err
	}
	// Try it before anything is changed.
	key, err := masterKey(conf.DataDir)
	if err != nil {
		return "", nil, err
	}
	st, err := store.Open(part, key)
	if err != nil {
		return "", nil, fmt.Errorf("the backup cannot be used: %w", err)
	}
	if err = st.Check(context.Background()); err == nil {
		if skip {
			left, err = st.Without(context.Background())
		} else if err = st.CheckAll(context.Background()); err != nil {
			err = fmt.Errorf("%w; with -skip-damaged the other days are restored", err)
		}
	}
	if err = errors.Join(err, st.Close()); err != nil {
		return "", nil, fmt.Errorf("the backup is damaged: %w", err)
	}
	if err := syncTree(part); err != nil {
		return "", nil, err
	}
	if _, err := os.Stat(db); err == nil {
		if !replace {
			return "", nil, fmt.Errorf("there is a database in %s already", db)
		}
		aside = db + ".before-" + time.Now().UTC().Format("20060102-150405")
		if err := os.Rename(db, aside); err != nil {
			return "", nil, err
		}
	}
	if err := os.Rename(part, db); err != nil {
		return aside, nil, err
	}
	return aside, left, syncFile(conf.DataDir)
}

// syncTree makes sure that a copy is on the disk before it takes the place of
// the original.
func syncTree(dir string) error {
	return filepath.WalkDir(dir, func(path string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return syncFile(path)
	})
}

func syncFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	err = f.Sync()
	if runtime.GOOS == "windows" {
		err = nil // neither directories nor files that are only read can be synced there
	}
	return errors.Join(err, f.Close())
}

// scarce judges the free space. A share alone would call 30 GB on a large disk
// critical, although nothing is at risk yet. What was scarce before is only
// enough again with some more room, because a disk at the limit would start and
// end the same warning all day.
func scarce(free, total uint64, before string) string {
	if before != "" {
		if l := scarce(free*4/5, total, ""); l == before {
			return l
		}
	}
	share := float64(free) / float64(total)
	switch {
	case free < 512<<20, share < .02 && free < 2<<30:
		return "critical"
	case share < .05, free < 2<<30:
		return "warning"
	}
	return ""
}
