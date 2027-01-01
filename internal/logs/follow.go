package logs

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config names what to read.
type Config struct {
	Files  []string `json:"files"`  // read from now on, also after the file was rotated; "journald" for the system log
	Syslog string   `json:"syslog"` // UDP address that takes system log messages, "" for none
}

// Validate refuses an address that the internet could send to: UDP senders can
// claim any address, and so could get anybody blocked.
func (c Config) Validate() error {
	if c.Syslog != "" {
		a, err := netip.ParseAddrPort(c.Syslog)
		if err != nil {
			return fmt.Errorf("logs.syslog %q: use an address and a port, for example 127.0.0.1:5514", c.Syslog)
		}
		if !a.Addr().IsLoopback() && !a.Addr().IsPrivate() {
			return fmt.Errorf("logs.syslog %q must be a loopback or private address, because anybody who can send to it can get others blocked", c.Syslog)
		}
	}
	for _, f := range c.Files {
		if strings.TrimSpace(f) == "" {
			return errors.New("logs.files contains an empty name")
		}
	}
	return nil
}

// Source is what the dashboard shows about one log.
type Source struct {
	Name    string    `json:"name"`
	Lines   int64     `json:"lines"`
	Events  int64     `json:"events"` // lines that say something about a visitor
	Last    time.Time `json:"last"`
	Problem string    `json:"problem,omitempty"`
}

// Reader follows logs and hands on their events.
type Reader struct {
	emit func(Event)
	mu   sync.Mutex
	list []*tally
}

type tally struct {
	name          string
	lines, events atomic.Int64
	last          atomic.Int64
	problem       atomic.Pointer[string]
}

// NewReader calls emit for every event, from one goroutine for each source.
func NewReader(emit func(Event)) *Reader { return &Reader{emit: emit} }

// Sources lists what is read.
func (r *Reader) Sources() (out []Source) {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.list {
		s := Source{Name: t.name, Lines: t.lines.Load(), Events: t.events.Load()}
		if at := t.last.Load(); at > 0 {
			s.Last = time.Unix(at, 0)
		}
		if p := t.problem.Load(); p != nil {
			s.Problem = *p
		}
		out = append(out, s)
	}
	return out
}

func (r *Reader) source(name string) *tally {
	t := &tally{name: name}
	r.mu.Lock()
	r.list = append(r.list, t)
	r.mu.Unlock()
	return t
}

func (t *tally) trouble(err error) {
	if err == nil {
		t.problem.Store(nil)
		return
	}
	text := err.Error()
	if old := t.problem.Load(); old == nil || *old != text {
		slog.Warn("a log cannot be read", "log", t.name, "error", err)
	}
	t.problem.Store(&text)
}

func (r *Reader) line(t *tally, s string) {
	t.lines.Add(1)
	if e, ok := Parse(s); ok {
		t.events.Add(1)
		t.last.Store(time.Now().Unix())
		r.emit(e)
	}
}

// Run reads until ctx ends.
func (r *Reader) Run(ctx context.Context, c Config) {
	if r == nil {
		return
	}
	var wg sync.WaitGroup
	for _, f := range c.Files {
		t := r.source(f)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if f == Journald {
				r.journald(ctx, t)
			} else {
				r.follow(ctx, f, t)
			}
		}()
	}
	if c.Syslog != "" {
		t := r.source("syslog " + c.Syslog)
		wg.Add(1)
		go func() { defer wg.Done(); r.listen(ctx, c.Syslog, t) }()
	}
	wg.Wait()
}

// Scan reads a whole stream, such as an old log.
func Scan(in io.Reader, emit func(Event)) (lines, events int, err error) {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), maxLine)
	for sc.Scan() {
		lines++
		if e, ok := Parse(sc.Text()); ok {
			events++
			emit(e)
		}
	}
	return lines, events, sc.Err()
}

const maxLine = 256 << 10

// tail is a log file that is read piece by piece.
type tail struct {
	f     *os.File
	at    int64
	rest  []byte
	long  bool      // the line being read is too long and is left out up to its end
	fresh time.Time // when something was last added
}

// read hands on the lines that were added since the last time.
func (l *tail) read(ctx context.Context, buf []byte, line func(string)) {
	for ctx.Err() == nil {
		n, err := l.f.ReadAt(buf, l.at)
		if n > 0 {
			l.fresh = time.Now()
		}
		l.at += int64(n)
		l.rest = append(l.rest, buf[:n]...)
		for {
			i := bytes.IndexByte(l.rest, '\n')
			if i < 0 {
				break
			}
			if !l.long {
				line(string(l.rest[:i]))
			}
			l.rest, l.long = l.rest[i+1:], false
		}
		if len(l.rest) > maxLine {
			// Not a log. What follows of this line must not be read as a line of its own.
			l.rest, l.long = nil, true
		}
		if err != nil || n == 0 {
			return
		}
	}
}

// lingers is how long a file is still read after another one took its name. A
// web server writes to it until somebody tells it to open the new one, and goes
// on with the requests that began before.
const lingers = time.Minute

// follow reads what is added to a file. It starts at the end: what happened
// before must not get anybody blocked now.
func (r *Reader) follow(ctx context.Context, path string, t *tally) {
	var now, before *tail // the file with this name, and the one that had it
	shut := func(l **tail) {
		if *l != nil {
			(*l).f.Close()
			*l = nil
		}
	}
	defer shut(&now)
	defer shut(&before)
	buf := make([]byte, 64<<10)
	line := func(s string) { r.line(t, s) }
	first := true
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		if now == nil {
			f, err := os.Open(path)
			t.trouble(err)
			if err == nil {
				now = &tail{f: f, fresh: time.Now()}
				if first {
					now.at, _ = f.Seek(0, io.SeekEnd)
				}
			}
			first = false // a file that appears later is new from the beginning
		}
		if before != nil {
			before.read(ctx, buf, line)
			if time.Since(before.fresh) > lingers {
				shut(&before)
			}
		}
		if now != nil {
			now.read(ctx, buf, line)
			switch renamed, emptied := replaced(now.f, path, now.at); {
			case renamed:
				shut(&before)
				before, now = now, nil
				continue // read the new file at once
			case emptied:
				now.at, now.rest, now.long = 0, nil, false
				continue
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// replaced reports whether the name now belongs to another file, or the file
// was emptied. Until the new file exists the old one is still read.
func replaced(f *os.File, path string, at int64) (renamed, emptied bool) {
	now, err := os.Stat(path)
	if err != nil {
		return false, false
	}
	old, err := f.Stat()
	if err != nil || !os.SameFile(now, old) {
		return true, false
	}
	return false, now.Size() < at
}

func (r *Reader) listen(ctx context.Context, addr string, t *tally) {
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.trouble(err)
		return
	}
	go func() { <-ctx.Done(); conn.Close() }()
	buf := make([]byte, 64<<10)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() == nil {
				t.trouble(err)
			}
			return
		}
		lines := strings.Split(strings.TrimRight(string(buf[:n]), "\r\n\x00"), "\n")
		// A datagram with a priority is one message (RFC 5426). A line break in it
		// was chosen by somebody else, and what follows is not another message.
		if strings.HasPrefix(lines[0], "<") {
			lines = lines[:1]
		}
		for _, line := range lines {
			r.line(t, line)
		}
	}
}
