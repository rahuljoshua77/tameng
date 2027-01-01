package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/tail"
)

// Sources that are not files: the journal of systemd, the event log of Windows
// and the events of Docker.

// journalLine turns an entry of "journalctl --output=json" into the form of a
// line in a log file, which all the decoders for system logs understand.
func journalLine(b []byte) (line, cursor string, at time.Time, err error) {
	var e struct {
		Cursor  string          `json:"__CURSOR"`
		Time    string          `json:"__REALTIME_TIMESTAMP"`
		Host    string          `json:"_HOSTNAME"`
		Name    string          `json:"SYSLOG_IDENTIFIER"`
		Comm    string          `json:"_COMM"`
		PID     string          `json:"_PID"`
		Message json.RawMessage `json:"MESSAGE"`
	}
	if err = json.Unmarshal(b, &e); err != nil {
		return
	}
	var text string
	if json.Unmarshal(e.Message, &text) != nil {
		var raw []byte // bytes that are not valid text come as a list of numbers
		var n []int
		if json.Unmarshal(e.Message, &n) != nil {
			return "", e.Cursor, at, nil
		}
		for _, x := range n {
			raw = append(raw, byte(x))
		}
		text = strings.ToValidUTF8(string(raw), "\uFFFD")
	}
	us, err := strconv.ParseInt(e.Time, 10, 64)
	if err != nil {
		return "", e.Cursor, at, err
	}
	if e.Name == "" {
		e.Name = e.Comm
	}
	at = time.UnixMicro(us).UTC()
	// Nobody can add a second line with a forged sender.
	text = strings.NewReplacer("\n", " ", "\r", " ").Replace(text)
	id := strings.NewReplacer(" ", "_", "[", "(", ":", "_").Replace(e.Name)
	if e.PID != "" {
		id += "[" + e.PID + "]"
	}
	return fmt.Sprintf("%s %s %s: %s", at.Format("2006-01-02T15:04:05.000000Z07:00"), e.Host, id, text), e.Cursor, at, nil
}

func (a *Agent) watchJournal(ctx context.Context) error {
	state := filepath.Join(a.conf.DataDir, "journal")
	// Without --all a field over 4 kB arrives empty: long commands and messages.
	args := []string{"--follow", "--output=json", "--all", "--priority=info", "--no-pager"}
	if b, err := os.ReadFile(state); err == nil && len(b) > 0 {
		args = append(args, "--after-cursor="+strings.TrimSpace(string(b)))
	} else {
		args = append(args, "--lines=0")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, a.tool("journalctl"), args...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var problem bytes.Buffer
	cmd.Stderr = &limited{w: &problem, left: 2000}
	if err := cmd.Start(); err != nil {
		return err
	}
	in := bufio.NewReaderSize(out, 64<<10)
	own, cursor, unsaved := strconv.Itoa(os.Getpid()), "", 0
	save := func() error {
		if unsaved == 0 {
			return nil
		}
		unsaved = 0
		return writeFile(state, []byte(cursor))
	}
	var batch []observation
	for err == nil {
		var b []byte
		if b, err = entry(in); len(b) > 1 {
			line, c, at, e := journalLine(b)
			if e == nil && line != "" && !strings.Contains(line, "["+own+"]: ") {
				batch = append(batch, observation{key: "journal " + c, at: at, format: "syslog", file: "journal", data: event.Clip(line, tail.MaxLine)})
			}
			if c != "" {
				cursor = c
				unsaved++
			}
		}
		if len(batch) > 0 && (in.Buffered() == 0 || len(batch) >= 200) || err != nil {
			if e := a.insist(ctx, batch); e != nil {
				err = e
				break
			}
			a.add("journal", len(batch))
			batch = batch[:0]
			if e := save(); e != nil {
				err = e
			}
		}
	}
	cancel()
	waited := cmd.Wait()
	if errors.Is(err, io.EOF) {
		return fmt.Errorf("journalctl has ended: %v %s", waited, bytes.TrimSpace(problem.Bytes()))
	}
	return err
}

// entry reads one line. One that is longer than the agent can use, such as one
// with a core dump in it, is read to its end but not kept.
func entry(in *bufio.Reader) (line []byte, err error) {
	for long := false; ; {
		part, err := in.ReadSlice('\n')
		if long = long || len(line)+len(part) >= 1<<20; !long {
			line = append(line, part...)
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			if long {
				line = nil
			}
			return line, err
		}
	}
}

type limited struct {
	w    io.Writer
	left int
}

func (l *limited) Write(b []byte) (int, error) {
	n := min(l.left, len(b))
	l.left -= n
	if _, err := l.w.Write(b[:n]); err != nil {
		return 0, err
	}
	return len(b), nil
}

// --- Windows

// splitEvents cuts the output of wevtutil into single events.
func splitEvents(b []byte) (out []string) {
	for {
		i := bytes.Index(b, []byte("<Event "))
		if i < 0 {
			return out
		}
		b = b[i:]
		j := bytes.Index(b, []byte("</Event>"))
		if j < 0 {
			return out
		}
		out = append(out, string(b[:j+len("</Event>")]))
		b = b[j+len("</Event>"):]
	}
}

func recordID(x string) uint64 {
	_, v, _ := strings.Cut(x, "<EventRecordID>")
	v, _, _ = strings.Cut(v, "<")
	n, _ := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
	return n
}

func (a *Agent) watchChannel(ctx context.Context, channel string) error {
	state := filepath.Join(a.conf.DataDir, "channel-"+url.PathEscape(channel))
	last := uint64(0)
	if b, err := os.ReadFile(state); err == nil {
		last, _ = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}
	ask := func(args ...string) ([]string, error) {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		out, err := exec.CommandContext(ctx, a.tool("wevtutil"), append([]string{"qe", channel, "/f:xml", "/uni:false"}, args...)...).Output()
		if err != nil {
			var e *exec.ExitError
			if errors.As(err, &e) {
				return nil, fmt.Errorf("%s: %s", channel, bytes.TrimSpace(e.Stderr))
			}
			return nil, err
		}
		return splitEvents(out), nil
	}
	return every(ctx, 2*a.fast, func() error {
		newest, err := ask("/c:1", "/rd:true")
		if err != nil || len(newest) == 0 {
			return err
		}
		top := recordID(newest[0])
		switch {
		case top == 0:
			return nil
		case last == 0: // the first time
			last = top - 1
		case top < last: // the log was emptied, and everything in it is new
			last = 0
		}
		for last < top {
			l, err := ask("/c:500", fmt.Sprintf("/q:*[System[(EventRecordID>%d)]]", last))
			if err != nil || len(l) == 0 {
				return err
			}
			var batch []observation
			for _, x := range l {
				id := recordID(x)
				// An emptied log counts from the beginning again.
				batch = append(batch, observation{key: fmt.Sprintf("windows %s %d %s", channel, id, digest(x)), format: "windows", file: channel, data: x})
				last = max(last, id)
			}
			if err := a.insist(ctx, batch); err != nil {
				return err
			}
			a.add("windows events", len(batch))
			if err := writeFile(state, []byte(strconv.FormatUint(last, 10))); err != nil {
				return err
			}
		}
		return nil
	})
}

// --- Docker

func (a *Agent) watchDocker(ctx context.Context) error {
	if !exists(a.conf.Docker) {
		return errNotHere
	}
	c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "unix", a.conf.Docker)
	}}}
	// Health checks run commands in containers all the time; they would only
	// hide what matters.
	kinds, err := json.Marshal(map[string][]string{"type": {"container", "network", "volume", "image", "plugin"}})
	if err != nil {
		return err
	}
	state := filepath.Join(a.conf.DataDir, "docker")
	since := strconv.FormatInt(time.Now().Unix(), 10)
	if b, err := os.ReadFile(state); err == nil && len(b) > 0 {
		since = strings.TrimSpace(string(b))
	}
	r, err := http.NewRequestWithContext(ctx, "GET", "http://docker/events?since="+url.QueryEscape(since)+"&filters="+url.QueryEscape(string(kinds)), nil)
	if err != nil {
		return err
	}
	res, err := c.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("docker answers %s", res.Status)
	}
	d := json.NewDecoder(res.Body)
	for {
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil {
			return fmt.Errorf("the connection to docker has ended: %w", err)
		}
		var e struct {
			Action   string
			TimeNano int64 `json:"timeNano"`
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			return err
		}
		if strings.Contains(e.Action, "healthcheck") || strings.HasPrefix(e.Action, "health_status") {
			continue
		}
		if err := a.insist(ctx, []observation{{key: fmt.Sprintf("docker %d %s", e.TimeNano, digest(string(raw))), at: time.Unix(0, e.TimeNano), format: "docker-events", file: "docker", data: string(raw)}}); err != nil {
			return err
		}
		a.add("docker events", 1)
		if e.TimeNano > 0 {
			if err := writeFile(state, []byte(fmt.Sprintf("%d.%09d", e.TimeNano/1e9, e.TimeNano%1e9))); err != nil {
				return err
			}
		}
	}
}

// useJournal decides whether the journal is read: on systems that write no log
// files. Reading both would count everything twice.
func (a *Agent) useJournal() bool {
	if a.conf.Journal != "auto" {
		return a.conf.Journal == "on"
	}
	if _, err := exec.LookPath(a.tool("journalctl")); err != nil {
		return false
	}
	files := slices.ContainsFunc([]string{"/var/log/auth.log", "/var/log/secure"}, exists)
	if files {
		slog.Info("the journal is not read, because the same is in /var/log")
	}
	return !files
}
