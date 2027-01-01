// Package journal appends decisions to a daily JSON Lines file. Identifiers are
// pseudonyms and evidence is redacted and then encrypted.
package journal

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// Entry is one recorded request or system event.
type Entry struct {
	Time     time.Time `json:"time"`
	Ref      string    `json:"ref,omitempty"`
	Event    string    `json:"event"` // request | verdict | patch | operator | system
	Client   string    `json:"client,omitempty"`
	Session  string    `json:"session,omitempty"`
	Route    string    `json:"route,omitempty"`
	Status   int       `json:"status,omitempty"`
	Action   string    `json:"action,omitempty"`
	Enforced bool      `json:"enforced,omitempty"` // the action was carried out
	Observed bool      `json:"observed,omitempty"` // Tameng only observes, so the action is what it would have done
	Score    float64   `json:"score,omitempty"`
	Method   string    `json:"method,omitempty"`
	Rules    []string  `json:"rules,omitempty"`
	Incident string    `json:"incident,omitempty"`
	Note     string    `json:"note,omitempty"`
	Evidence string    `json:"evidence_enc,omitempty"`
	Capture  string    `json:"capture_enc,omitempty"` // address, device and request, when the operator asked for them
	Readable string    `json:"capture,omitempty"`     // the same, unencrypted, when the operator chose that
}

// Journal writes in the background so a slow disk never slows a request.
type Journal struct {
	dir     string
	keep    int
	max     int64
	now     core.Clock
	ch      chan Entry
	done    chan struct{}
	Dropped atomic.Int64
}

// Open starts the writer. keep is the retention in days.
func Open(dir string, keep int, now core.Clock) (*Journal, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	j := &Journal{dir: dir, keep: keep, max: MaxDay, now: now, ch: make(chan Entry, 4096), done: make(chan struct{})}
	go j.run()
	return j, nil
}

// Add queues an entry. When the queue is full the entry is dropped and counted;
// protecting traffic matters more than logging it.
func (j *Journal) Add(e Entry) {
	if j == nil {
		return
	}
	if e.Time.IsZero() {
		e.Time = j.now()
	}
	select {
	case j.ch <- e:
	default:
		j.Dropped.Add(1)
	}
}

// MaxDay caps the log of one day, so that a flood of attacks cannot fill the
// disk. What is left out is counted as dropped.
const MaxDay = 512 << 20

func (j *Journal) run() {
	defer close(j.done)
	var f *os.File
	var w *bufio.Writer
	var size int64
	day, pending := "", int64(0)
	// closeFile also runs after a failed write. A bufio.Writer stays broken after
	// its first error, so only a new one can continue when space is free again.
	closeFile := func() {
		if f == nil {
			return
		}
		if w.Flush() != nil {
			j.Dropped.Add(pending)
		}
		_ = f.Close()
		f, pending = nil, 0
	}
	defer closeFile()
	var quiet time.Time
	warn := func(err error) {
		if time.Since(quiet) > time.Minute {
			quiet = time.Now()
			slog.Error("the journal cannot be written", "error", err)
		}
	}
	flush := time.NewTicker(time.Second)
	defer flush.Stop()
	for {
		select {
		case e, ok := <-j.ch:
			if !ok {
				return
			}
			if d := e.Time.Format("20060102"); d != day || f == nil {
				closeFile()
				nf, err := os.OpenFile(filepath.Join(j.dir, "events-"+d+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
				if err != nil {
					warn(err)
					j.Dropped.Add(1)
					continue
				}
				size = 0
				if st, err := nf.Stat(); err == nil {
					size = st.Size()
				}
				f, w, day = nf, bufio.NewWriter(nf), d
				if size > 0 {
					// A crash may have cut off the last line; this one must not join it.
					// Read skips the empty line that this makes otherwise.
					_ = w.WriteByte('\n')
					size++
				}
				j.expire()
			}
			b, _ := json.Marshal(e)
			if size += int64(len(b)) + 1; size > j.max {
				j.Dropped.Add(1)
				continue
			}
			pending++
			if _, err := w.Write(append(b, '\n')); err != nil {
				warn(err)
				closeFile()
			}
		case <-flush.C:
			if f == nil {
				continue
			}
			if err := w.Flush(); err != nil {
				warn(err)
				closeFile()
			}
			pending = 0
		}
	}
}

func (j *Journal) expire() {
	if j.keep <= 0 {
		return
	}
	cutoff := j.now().AddDate(0, 0, -j.keep).Format("20060102")
	files, _ := filepath.Glob(filepath.Join(j.dir, "events-*.jsonl"))
	for _, p := range files {
		if d := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "events-"), ".jsonl"); d < cutoff {
			_ = os.Remove(p)
		}
	}
}

// Close drains the queue.
func (j *Journal) Close() {
	if j == nil {
		return
	}
	close(j.ch)
	<-j.done
}

// Dir is where the daily files are.
func (j *Journal) Dir() string {
	if j == nil {
		return ""
	}
	return j.dir
}

// Read prints a day's entries with decrypted evidence, for investigations. A
// line that a crash or a full disk has cut off does not hide the others. What
// was captured follows the evidence.
func Read(path string, p *core.Privacy, emit func(Entry, string)) error {
	return Scan(path, p, "", func(e Entry, evidence, capture string) {
		if capture != "" {
			evidence += "\n--- captured ---\n" + capture
		}
		emit(e, evidence)
	})
}

// Scan is Read with the evidence and the capture kept apart. Only lines that
// contain hint are decoded, so that looking for one incident does not cost a
// full parse of a large day; the caller still checks what it gets.
func Scan(path string, p *core.Privacy, hint string, emit func(e Entry, evidence, capture string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	open := func(sealed string) string {
		if sealed == "" {
			return ""
		}
		plain, err := p.Open(sealed)
		if err != nil {
			return "(cannot be decrypted: different key?)"
		}
		return plain
	}
	broken, want := 0, []byte(hint)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 || !bytes.Contains(line, want) {
			continue
		}
		var e Entry
		if json.Unmarshal(line, &e) != nil {
			broken++
			continue
		}
		capture := e.Readable
		if capture == "" {
			capture = open(e.Capture)
		}
		emit(e, open(e.Evidence), capture)
	}
	if err := sc.Err(); err != nil || broken == 0 {
		return err
	}
	return fmt.Errorf("%d damaged lines were left out", broken)
}
