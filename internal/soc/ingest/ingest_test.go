package ingest

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/soc/detect"
	"github.com/rahuljoshua77/tameng/internal/soc/enrich"
	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/incident"
	"github.com/rahuljoshua77/tameng/internal/soc/parse"
	"github.com/rahuljoshua77/tameng/internal/soc/queue"
	"github.com/rahuljoshua77/tameng/internal/soc/rules"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

type line struct {
	st *store.Store
	q  *queue.Queue
	p  *Pipeline
	in *Intake
}

func open(tb testing.TB, dir string, every time.Duration) *line {
	tb.Helper()
	die := func(err error) {
		if err != nil {
			tb.Fatal(err)
		}
	}
	st, err := store.Open(filepath.Join(dir, "db"), bytes.Repeat([]byte("k"), 32))
	die(err)
	pos, state, err := Resume(context.Background(), st)
	die(err)
	q, err := queue.Open(filepath.Join(dir, "queue"), 1<<30, pos)
	die(err)
	rs, err := rules.Builtin()
	die(err)
	set, err := detect.NewSet(rs)
	die(err)
	p := NewPipeline(st, q, enrich.New(), incident.NewManager(st, func(string) int { return 1 }), set, parse.NewSet(nil), every)
	die(p.Load(pos, state))
	return &line{st, q, p, NewIntake(p)}
}

func (l *line) close() { l.q.Close(); l.st.Close() }

// drain processes everything that is in the queue.
func (l *line) drain(tb testing.TB) {
	tb.Helper()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.p.Run(ctx) }()
	for end := time.Now().Add(time.Minute); ; {
		if l.q.State().Waiting == 0 && !l.p.Busy() {
			time.Sleep(50 * time.Millisecond) // what was read a moment ago
			if !l.p.Busy() {
				break
			}
		}
		if time.Now().After(end) {
			tb.Fatal("the queue was not processed within a minute")
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	if err := <-done; err != nil {
		tb.Fatal(err)
	}
}

var began = time.Now().UTC().Truncate(time.Second).Add(-10 * time.Minute)

// login writes the line of a failed or successful login.
func login(i int, src, result string, at time.Time) Record {
	return Record{Source: "test", Host: "web-1", Format: "", Received: time.Now().UTC(),
		Data: fmt.Sprintf("<38>1 %s web-1 sshd %d - - %s password for root from %s port %d ssh2", at.Format(time.RFC3339), 1000+i, result, src, 20000+i%40000)}
}

func TestFromLineToIncident(t *testing.T) {
	l := open(t, t.TempDir(), time.Hour)
	defer l.close()
	var changes []incident.Change
	l.p.Changed = func(_ context.Context, c incident.Change) { changes = append(changes, c) }
	var recs []Record
	for i := range 30 {
		recs = append(recs, login(i, "203.0.113.9", "Failed", began.Add(time.Duration(i)*time.Second)))
	}
	recs = append(recs, login(31, "203.0.113.9", "Accepted", began.Add(40*time.Second)))
	recs = append(recs, Record{Source: "test", Format: "json", Received: time.Now(), Data: "{not json"})
	if err := l.in.Add(recs...); err != nil {
		t.Fatal(err)
	}
	l.drain(t)
	ctx := context.Background()
	list, n, err := l.st.Incidents(ctx, store.IncidentFilter{}, store.Page{Limit: 10})
	if err != nil || n != 1 {
		t.Fatalf("%d incidents, %v", n, err)
	}
	alerts, _, _ := l.st.Alerts(ctx, store.AlertFilter{Incident: list[0].ID}, store.Page{Limit: 50})
	ids := []string{}
	for _, a := range alerts {
		ids = append(ids, a.RuleID)
	}
	if len(alerts) < 2 || alerts[0].Host != "web-1" || alerts[0].Src != "203.0.113.9" {
		t.Errorf("%v %+v", ids, list[0])
	}
	ev, err := l.st.Evidence(ctx, "", list[0].ID, 100)
	if err != nil || len(ev) == 0 || !strings.Contains(ev[0].Message, "203.0.113.9") {
		t.Errorf("an incident must lead to the original line: %v %v", ev, err)
	}
	if len(changes) == 0 || !changes[0].New {
		t.Errorf("%+v", changes)
	}
	dead, n, _ := l.st.DeadLetters(ctx, "", "", store.Page{Limit: 10})
	if n != 1 || dead[0].Data != "{not json" || dead[0].Reason == "" {
		t.Errorf("what cannot be read must be kept: %+v", dead)
	}
	src, _ := l.st.Sources(ctx)
	if len(src) != 1 || src[0].Events != 31 || src[0].Failures != 1 {
		t.Errorf("%+v", src)
	}
}

func TestRepeatedDelivery(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir, time.Hour)
	r := login(1, "203.0.113.9", "Failed", began)
	r.Key = "agent-7"
	if err := l.in.Add(r, r); err != nil {
		t.Fatal(err)
	}
	l.drain(t)
	l.close()
	// Also after a restart.
	l = open(t, dir, time.Hour)
	defer l.close()
	if err := l.in.Add(r); err != nil {
		t.Fatal(err)
	}
	l.drain(t)
	if _, _, n, _ := l.st.Partitions(context.Background()); n != 1 {
		t.Errorf("%d events", n)
	}
	if n := l.p.Stats.Repeated.Load(); n != 1 {
		t.Errorf("%d repeated", n)
	}
}

const crashDir = "TAMENG_TEST_CRASH_DIR"

// crashBase is the time of the first record, the same in all processes.
var crashBase = func() time.Time {
	if v, err := strconv.ParseInt(os.Getenv("TAMENG_TEST_CRASH_BASE"), 10, 64); err == nil {
		return time.Unix(v, 0)
	}
	return time.Now().Truncate(time.Second).Add(-6 * time.Hour)
}()

// TestCrashHelper is the process that TestCrash kills. It says on its output
// how many records it has confirmed.
func TestCrashHelper(t *testing.T) {
	dir := os.Getenv(crashDir)
	if dir == "" {
		t.Skip("is started by TestCrash")
	}
	from, _ := strconv.Atoi(os.Getenv("TAMENG_TEST_CRASH_FROM"))
	l := open(t, dir, 40*time.Millisecond)
	go func() { _ = l.p.Run(context.Background()) }()
	for i := from; ; i += 10 {
		var recs []Record
		for j := i; j < i+10; j++ {
			recs = append(recs, crashRecord(j))
		}
		if err := l.in.Add(recs...); err != nil {
			t.Fatal(err)
		}
		fmt.Printf("confirmed %d\n", i+10)
		if i > from+1500 { // enough to be killed in the middle of
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(3 * time.Millisecond)
	}
}

func crashRecord(i int) Record {
	r := login(i, fmt.Sprintf("203.0.113.%d", 1+i%40), "Failed", crashBase.Add(time.Duration(i)*50*time.Millisecond))
	r.Key = strconv.Itoa(i)
	return r
}

func TestCrash(t *testing.T) {
	if testing.Short() {
		t.Skip("starts and kills processes")
	}
	dir := t.TempDir()
	confirmed := 0
	for round := range 6 {
		c := exec.Command(os.Args[0], "-test.run=^TestCrashHelper$", "-test.v")
		// Each round sends the last records once more, as a sender does that has
		// not seen the confirmation.
		c.Env = append(os.Environ(), crashDir+"="+dir, "TAMENG_TEST_CRASH_FROM="+strconv.Itoa(max(0, confirmed-50)), "TAMENG_TEST_CRASH_BASE="+strconv.FormatInt(crashBase.Unix(), 10))
		out, err := c.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		// Killed at any moment, but not before it has begun, however slow the
		// computer is.
		var armed bool
		last := time.AfterFunc(time.Minute, func() { _ = c.Process.Kill() })
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if !armed && strings.HasPrefix(sc.Text(), "confirmed ") {
				armed = true
				time.AfterFunc(time.Duration(50+rand.IntN(700))*time.Millisecond, func() { _ = c.Process.Kill() })
			}
			if n, ok := strings.CutPrefix(sc.Text(), "confirmed "); ok {
				if v, err := strconv.Atoi(n); err == nil {
					confirmed = max(confirmed, v)
				}
			}
		}
		_ = c.Wait() // it was killed
		last.Stop()
		t.Logf("round %d: %d records confirmed", round, confirmed)
	}
	if confirmed < 500 {
		t.Fatalf("only %d records were confirmed, the test proves nothing", confirmed)
	}
	l := open(t, dir, time.Hour)
	defer l.close()
	l.drain(t)
	ctx := context.Background()
	_, _, stored, err := l.st.Partitions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Up to ten more can be there: stored, but killed before the confirmation.
	if stored < int64(confirmed) || stored > int64(confirmed)+10 {
		t.Errorf("%d records were confirmed and %d are stored", confirmed, stored)
	}
	sum, err := l.st.Sum(ctx, "events", time.Unix(0, 0), time.Now().AddDate(5, 0, 0), 10)
	if err != nil || len(sum) != 1 || int64(sum[0].N) != stored {
		t.Errorf("the counters say %v for %d events (%v)", sum, stored, err)
	}

	// The same records without any crash must lead to the same alerts.
	calm := open(t, t.TempDir(), time.Hour)
	defer calm.close()
	var recs []Record
	for i := range int(stored) {
		recs = append(recs, crashRecord(i))
	}
	for len(recs) > 0 {
		n := min(1000, len(recs))
		if err := calm.in.Add(recs[:n]...); err != nil {
			t.Fatal(err)
		}
		recs = recs[n:]
	}
	calm.drain(t)
	tell := func(st *store.Store) map[string]int {
		list, n, err := st.Alerts(ctx, store.AlertFilter{}, store.Page{Limit: 500})
		if err != nil || n == 0 {
			t.Fatalf("%d alerts, %v", n, err)
		}
		m := map[string]int{}
		for _, a := range list {
			m[a.ID+" "+a.RuleID+" "+a.Src] = a.Count
		}
		return m
	}
	a, b := tell(l.st), tell(calm.st)
	t.Logf("%d events, %d alerts", stored, len(b))
	for k := range b {
		if a[k] != b[k] {
			t.Errorf("%s: %d after crashes, %d without", k, a[k], b[k])
		}
	}
	if len(a) != len(b) {
		t.Errorf("%d alerts after crashes, %d without", len(a), len(b))
	}
}

func TestSyslog(t *testing.T) {
	l := open(t, t.TempDir(), time.Hour)
	defer l.close()
	ctx, stop := context.WithCancel(context.Background())
	s := NewSyslog(l.in, []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	udp, err := s.UDP(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := s.TCP(ctx, "127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := func(i int) string {
		return login(i, "203.0.113.9", "Failed", began.Add(time.Duration(i)*time.Second)).Data
	}
	u, _ := net.Dial("udp", udp.String())
	fmt.Fprint(u, msg(1))
	c, _ := net.Dial("tcp", tcp.String())
	fmt.Fprintf(c, "%s\n%s\r\n", msg(2), msg(3))
	fmt.Fprintf(c, "%d %s%d %s", len(msg(4)), msg(4), len(msg(5)), msg(5))
	c.Close()
	for end := time.Now().Add(5 * time.Second); l.p.Stats.Received.Load() < 5 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	// Nobody else may write into the log.
	other := NewSyslog(l.in, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	a, err := other.TCP(ctx, "127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	x, _ := net.Dial("tcp", a.String())
	fmt.Fprintf(x, "%s\n", msg(6))
	x.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := x.Read(make([]byte, 1)); err == nil {
		t.Error("the connection of a stranger stayed open")
	}
	stop()
	s.Wait()
	other.Wait()
	l.drain(t)
	if _, _, n, _ := l.st.Partitions(context.Background()); n != 5 {
		t.Errorf("%d events", n)
	}
	src, _ := l.st.Sources(context.Background())
	if len(src) != 1 || src[0].ID != "syslog:127.0.0.1" {
		t.Errorf("%+v", src)
	}
}

func TestRecordForm(t *testing.T) {
	r := Record{Source: "s", Agent: "a", Host: "h", Format: "f", File: "/x", Key: "k", Zone: "+07:00", Received: time.UnixMilli(1_790_000_000_123).UTC(), Retried: 2, Data: "d\x00ä"}
	b := r.encode()
	got, err := decode(b)
	if err != nil || got != r {
		t.Errorf("%+v %v", got, err)
	}
	for i := range b {
		if _, err := decode(b[:i]); err == nil {
			t.Errorf("a record cut at %d was accepted", i)
		}
	}
}

func BenchmarkPipeline(b *testing.B) {
	inspect.Warm()
	at := func(i int) time.Time { return began.Add(time.Duration(i) * time.Millisecond) }
	b.Run("logins", func(b *testing.B) {
		flood(b, func(i int) Record {
			return login(i, fmt.Sprintf("203.0.%d.%d", i/250%250, 1+i%250), "Failed", at(i))
		})
	})
	b.Run("web", func(b *testing.B) {
		flood(b, func(i int) Record {
			return Record{Source: "test", Received: at(i), Data: fmt.Sprintf(`198.18.%d.%d - - [%s] "GET /product/%d?ref=%d HTTP/1.1" 200 %d "-" "Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0"`, i/250%250, 1+i%250, at(i).Format("02/Jan/2006:15:04:05 -0700"), i%20000, i, 500+i%40000)}
		})
	})
}

func flood(b *testing.B, record func(i int) Record) {
	l := open(b, b.TempDir(), 10*time.Second)
	defer l.close()
	recs := make([]Record, 0, 500)
	for i := 0; i < b.N; {
		recs = recs[:0]
		for ; len(recs) < 500 && i < b.N; i++ {
			recs = append(recs, record(i))
		}
		if err := l.in.Add(recs...); err != nil {
			b.Fatal(err)
		}
	}
	b.ResetTimer()
	l.drain(b)
}

// The queue can still hold records of the version before, which had no zone.
func TestRecordOfTheFirstVersion(t *testing.T) {
	r := Record{Source: "s", Agent: "a", Host: "h", Format: "f", File: "/x", Key: "k", Received: time.UnixMilli(1_790_000_000_123).UTC(), Data: "d"}
	b := r.encode()
	shift := bytes.IndexByte(b, 's') - 2                               // the shift is one byte, before the length of the first text
	b = append([]byte{2}, append(b[1:shift:shift], b[shift+1:]...)...) // as the second version
	if got, err := decode(b); err != nil || got != r {
		t.Errorf("version 2: %+v %v", got, err)
	}
	at := bytes.LastIndexByte(b, 'k') + 1
	old := append([]byte{1}, b[1:at]...)
	old = append(old, b[at+1:]...) // without the length of the zone
	if got, err := decode(old); err != nil || got != r {
		t.Errorf("%+v %v", got, err)
	}
}

func TestMessagesOfAStream(t *testing.T) {
	const m = "<38>Dec 27 08:15:01 web-1 sshd[1]: x"
	long := "<38>" + strings.Repeat("a", MaxRecord+100)
	for name, c := range map[string]struct {
		in   string
		want []string
	}{
		"lines":                  {m + "\n" + m + "\r\n", []string{m, m}},
		"lengths":                {fmt.Sprintf("%d %s%d %s", len(m), m, len(m), m), []string{m, m}},
		"a date in front":        {"2026-12-27T08:15:01Z web-1 app: x\n2026-12-27 08:15:02 web-1 app: y\n" + m + "\n", []string{"2026-12-27T08:15:01Z web-1 app: x", "2026-12-27 08:15:02 web-1 app: y", m}},
		"a number in front":      {"200 requests\n7\n" + m + "\n", []string{"200 requests", "7", m}},
		"an address in front":    {`203.0.113.9 - - "GET /"` + "\n", []string{`203.0.113.9 - - "GET /"`}},
		"only digits":            {strings.Repeat("1", 100_000) + "\n" + m + "\n", []string{strings.Repeat("1", 100_000), m}},
		"a length that is a lot": {fmt.Sprintf("%d %s%d %s", len(long), long, len(m), m), []string{long[:MaxRecord], m}},
	} {
		br, got := bufio.NewReaderSize(strings.NewReader(c.in), 64<<10), []string(nil)
		for {
			x, err := message(br)
			if x != "" {
				got = append(got, x)
			}
			if err != nil {
				if err != io.EOF {
					t.Errorf("%s: %v", name, err)
				}
				break
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %d messages: %.200q", name, len(got), got)
		}
	}
}

// A mistake in the engine must not end the server, which would meet the same
// event again after the start.
func TestFailureOfTheEngine(t *testing.T) {
	l := open(t, t.TempDir(), time.Hour)
	defer l.close()
	e := &event.Event{ID: "x", Time: time.Now(), Received: time.Now()}
	if got := l.p.correlate(&item{e: e, hits: detect.Hits{1 << 20}}); got != nil || l.p.Stats.Panics.Load() != 1 {
		t.Errorf("%v, %d failures counted", got, l.p.Stats.Panics.Load())
	}
}

// Only the server speaks about its own state.
func TestHealthOfTheServerCannotBeFaked(t *testing.T) {
	l := open(t, t.TempDir(), time.Hour)
	defer l.close()
	line := fmt.Sprintf(`{"timestamp":"%s","log":{"product":"tameng","service":"health"},"event":{"action":"detection-degraded","category":"host"},"tameng":{"problem":"queue"}}`, time.Now().UTC().Format(time.RFC3339))
	for _, src := range []string{"http:key/x", "tameng"} {
		if err := l.in.Add(Record{Source: src, Received: time.Now().UTC(), Data: line}); err != nil {
			t.Fatal(err)
		}
	}
	l.drain(t)
	if n := l.p.Stats.Alerts.Load(); n != 1 {
		t.Errorf("%d alerts, only the one of the server is right", n)
	}
}

// Senders choose names such as the dataset. They must not fill the memory and
// the database with numbers.
func TestManyNamesFromOneSender(t *testing.T) {
	l := open(t, t.TempDir(), time.Hour)
	defer l.close()
	var recs []Record
	for i := range 3 * maxLabels {
		recs = append(recs, Record{Source: "http:key/x", Received: time.Now().UTC(), Data: fmt.Sprintf(`{"event.dataset":"set-%d","log.product":"p-%d"}`, i, i)})
	}
	if err := l.in.Add(recs...); err != nil {
		t.Fatal(err)
	}
	l.drain(t)
	sum, err := l.st.Sum(context.Background(), "dataset", time.Unix(0, 0), time.Now().Add(time.Hour), 10*maxLabels)
	if err != nil || len(sum) != maxLabels+1 || sum[0].Value != "(others)" || sum[0].N != 2*maxLabels {
		t.Errorf("%d names, %+v, %v", len(sum), sum[:min(2, len(sum))], err)
	}
}

// The server is told to stop in the middle of a flood. It finishes what it has
// begun and nothing else, and the rest is processed after the next start.
func TestAStopDuringAFlood(t *testing.T) {
	dir := t.TempDir()
	l := open(t, dir, time.Hour)
	const all = 20_000
	for n := 0; n < all; n += 1000 {
		var recs []Record
		for i := range 1000 {
			recs = append(recs, Record{Source: "test", Host: "web-1", Format: "json", Received: time.Now().UTC(), Data: fmt.Sprintf(`{"event.dataset":"shop","n":"%d"}`, n+i)})
		}
		if err := l.in.Add(recs...); err != nil {
			t.Fatal(err)
		}
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.p.Run(ctx) }()
	for l.p.Stats.Processed.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	stop()
	at := l.p.Stats.Processed.Load()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	first := l.p.Stats.Processed.Load()
	if first > at+2*batchSize || first >= all {
		t.Errorf("%d more records were processed after the stop", first-at)
	}
	l.close()
	l = open(t, dir, time.Hour)
	defer l.close()
	l.drain(t)
	if n := l.p.Stats.Processed.Load(); first+n != all {
		t.Errorf("%d before and %d after the stop, of %d", first, n, all)
	}
}
