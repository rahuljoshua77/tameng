package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/queue"
	"github.com/rahuljoshua77/tameng/internal/soc/tail"
	"github.com/rahuljoshua77/tameng/internal/soc/wire"
	tamengsystem "github.com/rahuljoshua77/tameng/internal/system"
)

// observation is something that the agent has seen: either a record of another
// program (data and format), or its own (all the other fields).
type observation struct {
	key, format, file, data string
	at                      time.Time

	dataset, category, action, outcome, message string
	log                                         [3]string // category, product, service
	fields                                      map[string]string
}

func digest(v ...string) string {
	h := sha256.Sum256([]byte(strings.Join(v, "\x00")))
	return hex.EncodeToString(h[:16])
}

// Agent watches one machine.
type Agent struct {
	conf    Config
	version string
	link    *link
	q       *queue.Queue
	files   *tail.Follower
	act     *actor
	unlock  func()
	started time.Time
	proc    string        // /proc
	fast    time.Duration // between two looks at the processes
	hello   time.Duration // between two reports to the server

	mu       sync.Mutex
	counts   map[string]int64
	problems map[string]problem
	lost     int64
	sent     int64
	contact  time.Time
	trouble  string
	tools    map[string]string // programs, replaced in tests

	suspects chan suspect // files that the search for malware should look at now
	hunt     atomic.Pointer[hunter]
	live     live // what the kernel reports by itself
}

// problem is a failure of a part. It counts until the part has run for a while
// without another one; without a time it stays.
type problem struct {
	text string
	at   time.Time
}

const forgetAfter = 6 * time.Minute // longer than the longest pause between two tries

var errNotHere = errors.New("not on this machine")

// New prepares an agent that has joined a server.
func New(c Config, version string) (*Agent, error) {
	id, err := loadIdentity(&c)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("this machine has not joined a server yet; create an enrollment token in the dashboard and run: tameng agent join")
	} else if err != nil {
		return nil, err
	}
	a := &Agent{conf: c, version: version, link: newLink(&c), started: time.Now(), proc: "/proc", fast: 2 * time.Second, hello: 10 * time.Second, counts: map[string]int64{}, problems: map[string]problem{}, tools: map[string]string{}, suspects: make(chan suspect, 1000)}
	a.link.me = id
	if a.unlock, err = tamengsystem.Lock(filepath.Join(c.DataDir, "lock")); err != nil {
		return nil, fmt.Errorf("another agent uses %s: %w", c.DataDir, err)
	}
	from := int64(0)
	if b, err := os.ReadFile(a.position()); err == nil {
		from, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
	if a.q, err = queue.Open(filepath.Join(c.DataDir, "spool"), int64(c.SpoolMB)<<20, from); err != nil {
		a.unlock()
		return nil, err
	}
	if len(c.Logs) > 0 {
		if a.files, err = tail.New(c.Logs, filepath.Join(c.DataDir, "tail.json")); err != nil {
			return nil, errors.Join(err, a.q.Close())
		}
	}
	a.act = newActor(a)
	return a, nil
}

func (a *Agent) position() string { return filepath.Join(a.conf.DataDir, "sent") }

func (a *Agent) tool(name string) string {
	if t := a.tools[name]; t != "" {
		return t
	}
	return name
}

func (a *Agent) add(what string, n int) {
	a.mu.Lock()
	a.counts[what] += int64(n)
	a.mu.Unlock()
}

func (a *Agent) count(what string, n int) {
	a.mu.Lock()
	a.counts[what] = int64(n)
	a.mu.Unlock()
}

// every calls something at once and then again and again. Errors are reported
// to the server and do not end it.
func every(ctx context.Context, d time.Duration, f func() error) error {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		if err := f(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// watch keeps a part running. It starts it again after a failure, and the
// server learns why.
func (a *Agent) watch(ctx context.Context, name string, f func(context.Context) error) {
	wait := time.Second
	for ctx.Err() == nil {
		began := time.Now()
		err := f(ctx)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errNotHere) {
			wait = 5 * time.Minute
		} else if err != nil {
			slog.Warn("a part of the agent has failed and is started again", "part", name, "error", err, "wait", wait.String())
			a.mu.Lock()
			a.problems[name] = problem{event.Clip(err.Error(), 300), time.Now()}
			a.mu.Unlock()
		}
		if time.Since(began) > 5*time.Minute {
			wait = time.Second
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
		wait = min(2*wait, 5*time.Minute)
	}
}

// --- into the spool

// told is how the value of a field reaches the server. What the server sends back,
// such as the path of a program, has to be compared with this form.
func told(v string) string { return event.Mask(event.Clip(v, 8000)) }

func (a *Agent) record(o observation) ([]byte, error) {
	if o.at.IsZero() {
		o.at = time.Now()
	}
	shift := a.link.shift.Load()
	w := wire.Observation{Key: o.key, Time: o.at.UTC().Add(time.Duration(shift) * time.Millisecond), Shift: shift, Format: o.format, File: event.Clip(o.file, 1000), Zone: o.at.Local().Format("-07:00"), Data: o.data}
	if o.format == "" {
		for k, v := range o.fields {
			if v == "" {
				delete(o.fields, k)
				continue
			}
			// Passwords on command lines do not have to leave the machine.
			o.fields[k] = told(v)
		}
		b, err := json.Marshal(map[string]any{"tameng": "agent", "time": o.at.UTC().Format(time.RFC3339Nano), "dataset": o.dataset, "category": o.category, "action": o.action, "outcome": o.outcome, "message": event.Mask(o.message),
			"log": map[string]string{"category": o.log[0], "product": o.log[1], "service": o.log[2]}, "fields": o.fields})
		if err != nil {
			return nil, err
		}
		w.Format, w.Data = "tameng-agent", string(b)
	}
	if w.Key == "" {
		w.Key = digest(w.Data, w.Time.String())
	} else {
		w.Key = digest(w.Key)
	}
	return json.Marshal(w)
}

func (a *Agent) store(l []observation) error {
	recs := make([][]byte, 0, len(l))
	for _, o := range l {
		b, err := a.record(o)
		if err != nil {
			return err
		}
		recs = append(recs, b)
	}
	return a.q.Append(recs...)
}

// report stores what cannot be read a second time. When the spool is full it is
// lost, and counted.
func (a *Agent) report(l ...observation) error {
	if len(l) == 0 {
		return nil
	}
	err := a.store(l)
	if errors.Is(err, queue.ErrFull) {
		a.mu.Lock()
		a.lost += int64(len(l))
		a.mu.Unlock()
		return nil
	}
	return err
}

// insist waits until there is room. It is for sources that remember their
// position, so that waiting loses nothing.
func (a *Agent) insist(ctx context.Context, l []observation) error {
	if len(l) == 0 {
		return nil
	}
	for {
		err := a.store(l)
		if !errors.Is(err, queue.ErrFull) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func (a *Agent) lines(ctx context.Context, l []tail.Line) error {
	batch := make([]observation, len(l))
	for i, x := range l {
		batch[i] = observation{key: "file " + x.Path + " " + x.Key, format: x.Format, file: x.Path, data: x.Data}
	}
	return a.insist(ctx, batch)
}

// --- to the server

const (
	atOnce    = 1000
	atOnceLen = 8 << 20
)

func (a *Agent) outcome(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err == nil {
		if a.trouble != "" {
			slog.Info("the server can be reached again")
		}
		a.contact, a.trouble = time.Now(), ""
		return
	}
	if m := err.Error(); m != a.trouble {
		slog.Warn("the server cannot be reached, everything waits on the disk", "error", err)
		a.trouble = m
	}
}

// deliver empties the spool. A record is only removed after the server has
// confirmed it.
func (a *Agent) deliver(ctx context.Context) error {
	wait := time.Second
	for ctx.Err() == nil {
		recs, err := a.q.Read(atOnce, time.Second)
		if err != nil {
			return err
		}
		for len(recs) > 0 && ctx.Err() == nil {
			n, size := 0, 0
			lines := make([][]byte, 0, len(recs))
			for n < len(recs) && (n == 0 || size+len(recs[n].Data) < atOnceLen) {
				lines = append(lines, slices.Clip(recs[n].Data))
				size += len(recs[n].Data)
				n++
			}
			err := a.link.events(ctx, lines)
			var no *refused
			if errors.As(err, &no) && (no.Status == 400 || no.Status == 413 || no.Status == 422) {
				// Something in it is not acceptable. Find out what, and keep the rest.
				if n > 1 {
					bad := 0
					if bad, err = a.oneByOne(ctx, lines); bad > 0 {
						slog.Error("the server does not accept some records", "records", bad, "reason", no.Message)
					}
				} else {
					slog.Error("the server does not accept a record", "reason", no.Message)
					a.mu.Lock()
					a.lost++
					a.mu.Unlock()
					err = nil
				}
			}
			if a.outcome(err); err != nil {
				select {
				case <-ctx.Done():
				case <-time.After(wait + rand.N(wait)): // not all agents at the same moment
				}
				wait = min(2*wait, time.Minute)
				continue
			}
			wait = time.Second
			upTo := recs[n-1].Next
			if err := writeFile(a.position(), []byte(strconv.FormatInt(upTo, 10))); err != nil {
				return err
			}
			if err := a.q.Release(upTo); err != nil {
				return err
			}
			a.mu.Lock()
			a.sent += int64(n)
			a.mu.Unlock()
			recs = recs[n:]
		}
	}
	return ctx.Err()
}

func (a *Agent) oneByOne(ctx context.Context, lines [][]byte) (bad int, err error) {
	for _, l := range lines {
		err := a.link.events(ctx, [][]byte{l})
		var no *refused
		if errors.As(err, &no) && (no.Status == 400 || no.Status == 413 || no.Status == 422) {
			bad++
			a.mu.Lock()
			a.lost++
			a.mu.Unlock()
		} else if err != nil {
			return bad, err // everything again later; the server knows the keys
		}
	}
	return bad, nil
}

// Status is what the server shows about an agent.
type Status struct {
	Started  time.Time         `json:"started"`
	Waiting  int64             `json:"waiting_bytes"`
	Sent     int64             `json:"sent"`
	Lost     int64             `json:"lost"`
	Memory   uint64            `json:"memory_bytes"`
	CPU      float64           `json:"cpu_seconds"`
	Counts   map[string]int64  `json:"counts"`
	Problems map[string]string `json:"problems"`
	Files    []tail.Status     `json:"files"`
	Blocked  int               `json:"blocked"`
	Isolated bool              `json:"isolated"`
	Clock    float64           `json:"clock_behind_seconds"` // what the server is ahead
}

func (a *Agent) status() Status {
	s := Status{Started: a.started.UTC(), Waiting: a.q.State().Waiting, Memory: tamengsystem.Memory(), CPU: tamengsystem.CPU(), Counts: map[string]int64{}, Problems: map[string]string{}, Files: []tail.Status{}, Clock: float64(a.link.shift.Load()) / 1000}
	if a.files != nil {
		for _, f := range a.files.Status() {
			if len(s.Files) < 100 {
				s.Files = append(s.Files, f)
			}
		}
	}
	// Asked first: the actor can be busy with nft, and nothing that counts may wait for that.
	s.Blocked, s.Isolated = a.act.state()
	a.mu.Lock()
	defer a.mu.Unlock()
	s.Sent, s.Lost = a.sent, a.lost
	for k, v := range a.counts {
		s.Counts[k] = v
	}
	for k, v := range a.problems {
		if v.at.IsZero() || time.Since(v.at) < forgetAfter {
			s.Problems[k] = v.text
		}
	}
	return s
}

// compare finds out whether the clock of this machine is wrong. The rules put
// the events of all machines in one order, so what this one delivers is shifted.
// A difference of a few seconds is normal and is left alone.
func (a *Agent) compare(server, asked, answered time.Time) {
	if server.IsZero() || answered.Sub(asked) > 10*time.Second {
		return
	}
	d := server.Sub(asked.Add(answered.Sub(asked) / 2)).Round(time.Second)
	if d.Abs() < 30*time.Second {
		d = 0
	}
	if old := time.Duration(a.link.shift.Swap(d.Milliseconds())) * time.Millisecond; (old - d).Abs() > 30*time.Second {
		slog.Warn("the clock of this machine differs from that of the server; the times of events are corrected", "difference", d.String())
	}
}

const inventoryEvery = 6 * time.Hour

// talk reports to the server and carries out what it asks for.
func (a *Agent) talk(ctx context.Context) error {
	var sent, made time.Time
	var list []byte // the inventory, until the server has it
	return every(ctx, a.hello, func() error {
		st, err := json.Marshal(a.status())
		if err != nil {
			return err
		}
		h := wire.Hello{Version: a.version, OS: system().OS, Capabilities: a.act.can, Addresses: addresses(), Status: st}
		full := time.Since(sent) > inventoryEvery
		if full {
			// Reading it costs much, so it is not read again while the server is away.
			if list == nil || time.Since(made) > inventoryEvery {
				if list, err = json.Marshal(inventory(ctx, a)); err != nil {
					return err
				}
				made = time.Now()
			}
			h.Inventory = list
		}
		var out wire.Orders
		asked := time.Now()
		err = a.link.json(ctx, "POST", "/agent/hello", h, &out)
		answered := time.Now()
		// A failure here must not keep the measures from being carried out: the
		// server counts them as running from now on.
		if err := a.act.keep(ctx, err); err != nil {
			slog.Warn("the isolation could not be restored", "error", err)
			a.mu.Lock()
			a.problems["isolation"] = problem{event.Clip(err.Error(), 300), time.Now()}
			a.mu.Unlock()
		}
		if a.outcome(err); err != nil {
			return nil // it is said already
		}
		a.compare(out.Time, asked, answered)
		if full {
			sent, list = time.Now(), nil
		}
		for _, o := range out.Actions {
			res := a.act.do(ctx, o)
			slog.Info("a measure of the server", "kind", o.Kind, "status", o.Status, "ok", res.OK, "result", res.Result)
			if err := a.link.json(ctx, "POST", fmt.Sprintf("/agent/actions/%d", o.ID), res, nil); err != nil {
				slog.Warn("the result of a measure could not be reported", "error", err)
			}
		}
		return nil
	})
}

// Run works until the context ends.
func (a *Agent) Run(ctx context.Context) error {
	defer a.unlock()
	parts := map[string]func(context.Context) error{"files": a.watchFiles, "server": a.talk, "delivery": a.deliver}
	if len(a.conf.Integrity.Paths) == 0 {
		delete(parts, "files")
	}
	if a.files != nil {
		parts["logs"] = func(ctx context.Context) error { return a.files.Run(ctx, a.lines) }
	}
	if exists(filepath.Join(a.proc, "self", "stat")) {
		if a.conf.Processes {
			parts["processes"] = a.watchProcesses
			if a.conf.Kernel {
				parts["kernel"] = a.watchKernel
			}
		}
		if a.conf.Connections {
			parts["connections"] = a.watchConnections
		}
	}
	if a.conf.Setup {
		parts["setup"] = a.watchSetup
	}
	if a.conf.Packages.Watch {
		parts["packages"] = a.watchPackages
	}
	if a.conf.Malware.On {
		parts["malware"] = a.watchMalware
	}
	if a.conf.Docker != "" {
		parts["docker"] = a.watchDocker
	}
	if a.useJournal() {
		parts["journal"] = a.watchJournal
	}
	if runtime.GOOS == "windows" || a.tools["wevtutil"] != "" {
		for _, c := range a.conf.Channels {
			parts["windows "+c] = func(ctx context.Context) error { return a.watchChannel(ctx, c) }
		}
	}
	if slices.Contains(a.act.can, "block_ip") {
		parts["blocks"] = a.act.follow
	}
	names := make([]string, 0, len(parts))
	var wg sync.WaitGroup
	for n, f := range parts {
		names = append(names, n)
		wg.Add(1)
		go func() { defer wg.Done(); a.watch(ctx, n, f) }()
	}
	slices.Sort(names)
	slog.Info("the agent is running", "server", a.conf.Server, "parts", strings.Join(names, ", "), "allowed", strings.Join(a.act.can, ", "))
	wg.Wait()
	return a.q.Close()
}

func addresses() (out []string) {
	l, err := net.InterfaceAddrs()
	if err != nil {
		return []string{}
	}
	for _, x := range l {
		if p, err := netip.ParsePrefix(x.String()); err == nil && !p.Addr().IsLoopback() && !p.Addr().IsLinkLocalUnicast() && len(out) < 32 {
			out = append(out, p.Addr().Unmap().String())
		}
	}
	return out
}
