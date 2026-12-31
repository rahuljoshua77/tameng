package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/api"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// hookOf starts a receiver for messages and makes it a channel for everything
// from the given level.
func (x *site) hookOf(admin *client, level string) func() []string {
	var mu sync.Mutex
	var got []string
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		got = append(got, string(b))
	}))
	x.t.Cleanup(hook.Close)
	admin.must("POST", "/channels", map[string]any{"name": "duty", "kind": "webhook", "url": hook.URL, "min_level": level, "enabled": true}, nil)
	return func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(got) }
}

func private() Config {
	c := DefaultConfig()
	c.Intel.PrivateNetworks = []string{"127.0.0.0/8"}
	return c
}

// on starts a server in a directory that is kept for the next one.
func on(t *testing.T, dir string) *site {
	c := private()
	c.Listen, c.DataDir, c.TLS.Off, c.CheckpointSec, c.QueueMB = "127.0.0.1:0", dir, true, 1, 64
	return run(t, c)
}

func (x *site) problems() string {
	out := ""
	for _, p := range x.s.Problems() {
		out += p.Level + " " + p.ID + ": " + p.Text + "\n"
	}
	return out
}

func (x *site) lookAt(at time.Time) {
	x.t.Helper()
	if err := x.s.look(context.Background(), at); err != nil {
		x.t.Fatal(err)
	}
}

// ask opens an address without an account.
func (x *site) ask(path string) (int, string) {
	x.t.Helper()
	r, err := http.Get(x.url + path)
	if err != nil {
		x.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, strings.TrimSpace(string(b))
}

// Today's file for events is damaged. New events are stored and examined all the
// same, somebody is told, and searches go on.
func TestADamagedDayStopsNothing(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	x := on(t, dir)
	admin := x.admin()
	in := x.key(admin, "ingest")
	in.must("POST", "/ingest", `{"event.dataset":"shop","user":"before"}`, nil)
	x.settle()
	x.stop()
	l, _ := filepath.Glob(filepath.Join(dir, "db", "events", "*.db"))
	for _, f := range l {
		_ = os.Remove(f + "-wal")
		_ = os.Remove(f + "-shm")
		if err := os.WriteFile(f, bytes.Repeat([]byte("damaged "), 4096), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	x = on(t, dir)
	in.x, admin = x, x.person("admin", password+" 2")
	in.must("POST", "/ingest", `{"event.dataset":"shop","user":"after"}`, nil)
	x.settle()
	var ev struct{ Items []json.RawMessage }
	admin.must("GET", "/events?dataset=shop", nil, &ev)
	if len(ev.Items) != 1 {
		t.Errorf("%d events are found", len(ev.Items))
	}
	x.lookAt(time.Now())
	if p := x.problems(); !strings.Contains(p, "critical damaged-") {
		t.Errorf("nobody is told:\n%s", p)
	}
	if aside, _ := filepath.Glob(filepath.Join(dir, "db", "events", "*.damaged-*")); len(aside) == 0 {
		t.Error("the damaged file is gone")
	}
	var b struct{ Path string }
	if admin.must("POST", "/system/backup", nil, &b); b.Path == "" {
		t.Error("no backup is possible any more")
	}
}

// Nothing can be stored, so the pipeline stands still. The message about that
// must not wait in it.
func TestSomebodyIsToldThatThePipelineStandsStill(t *testing.T) {
	t.Parallel()
	x := on(t, t.TempDir())
	admin := x.admin()
	in := x.key(admin, "ingest")
	got := x.hookOf(admin, "critical")
	x.settle()
	x.lookAt(time.Now())
	db := filepath.Join(x.s.conf.DataDir, "db", "events")
	if err := os.Rename(db, db+".gone"); err != nil { // a volume that has disappeared
		t.Fatal(err)
	}
	if err := os.WriteFile(db, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	in.must("POST", "/ingest?source=late", fmt.Sprintf(`{"event.dataset":"shop","user":"u2","@timestamp":%q}`, time.Now().UTC().Format(time.RFC3339)), nil)
	stored := func() bool { return x.s.pipe.Stats.Snapshot().StoreError == "" }
	if !stored() {
		t.Log("the first try has failed already")
	}
	for i := range 40 {
		if time.Sleep(100 * time.Millisecond); !stored() || i == 39 {
			break
		}
	}
	if stored() {
		t.Skip("the open file is still written to on this system")
	}
	x.lookAt(time.Now().Add(15 * time.Second))
	x.lookAt(time.Now().Add(30 * time.Second))
	x.until("the message", func() bool { return len(got()) > 0 })
	if l := got(); len(l) != 1 || !strings.Contains(l[0], "Tameng itself needs help") {
		t.Errorf("%v", l)
	}
	if code, text := x.ask("/statusz"); code != 503 || text != "critical" {
		t.Errorf("nothing can be stored: %d %q", code, text)
	}
	if code, _ := x.ask("/readyz"); code != 200 {
		t.Errorf("a new start does not help against a full disk: %d", code)
	}
	if err := os.Remove(db); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(db+".gone", db); err != nil {
		t.Fatal(err)
	}
	x.until("the pipeline", stored)
	x.lookAt(time.Now().Add(45 * time.Second))
	if code, _ := x.ask("/statusz"); code != 200 {
		t.Errorf("afterwards: %d\n%s", code, x.problems())
	}
}

func TestRestoreNamesDamagedDays(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	x := on(t, dir)
	admin := x.admin()
	x.key(admin, "ingest").must("POST", "/ingest", `{"event.dataset":"shop","user":"u1"}`, nil)
	x.settle()
	var b struct{ Path string }
	admin.must("POST", "/system/backup", nil, &b)
	x.stop()
	l, _ := filepath.Glob(filepath.Join(b.Path, "events", "*.db"))
	if len(l) == 0 {
		t.Fatal("no events in the backup")
	}
	good, err := os.ReadFile(l[0])
	if err != nil {
		t.Fatal(err)
	}
	conf := x.s.conf
	for what, bytes := range map[string][]byte{"cut in half": good[:len(good)/2], "overwritten": bytes.Repeat([]byte("damaged "), len(good)/8)} {
		if err := os.WriteFile(l[0], bytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Restore(conf, b.Path, true, false); err == nil || !strings.Contains(err.Error(), "-skip-damaged") {
			t.Errorf("%s: %v", what, err)
		}
	}
	if _, left, err := Restore(conf, b.Path, true, true); err != nil || len(left) != 1 {
		t.Fatalf("%v %v", left, err)
	}
	x = on(t, dir)
	if code, body := x.person("admin", password+" 2").do("GET", "/events?dataset=shop", nil); code != 200 {
		t.Errorf("%d %s", code, body)
	}
}

// Which problems does somebody hear about who does not look at the page?
func TestWhichProblemsAreAnnounced(t *testing.T) {
	t.Parallel()
	type rounds [][]api.Problem
	w := func(id string) api.Problem { return api.Problem{ID: id, Level: "warning", Text: id + " is not well"} }
	c := func(id string) api.Problem { return api.Problem{ID: id, Level: "critical", Text: id + " has failed"} }
	long := func(l ...api.Problem) (r rounds) {
		for range 50 { // 12.5 minutes
			r = append(r, l)
		}
		return r
	}
	for _, k := range []struct {
		name string
		r    rounds
		want string
	}{
		{"critical at once", rounds{{c("decoder")}}, "detection-degraded"},
		{"a warning for a moment", rounds{{w("disk")}, {}}, ""},
		{"warnings that last", long(w("unreadable-vpn"), w("file-/var/log/auth.log")), "platform-warning platform-warning"},
		{"a warning becomes critical", rounds{{w("disk")}, {c("disk")}, {c("disk")}}, "detection-degraded"},
		{"one that was announced becomes critical", append(long(w("disk")), []api.Problem{c("disk")}), "platform-warning detection-degraded"},
		{"said in another way", long(w("silent-x"), w("paused")), ""},
	} {
		t.Run(k.name, func(t *testing.T) {
			x := start(t, nil)
			admin := x.admin()
			x.settle()
			at := time.Now()
			for _, ps := range k.r {
				found := map[string]api.Problem{}
				for _, p := range ps {
					p.Since = at
					found[p.ID] = p
				}
				x.s.watch.one.Lock() // the server examines itself meanwhile
				err := x.s.changed(context.Background(), at, found, nil)
				x.s.watch.one.Unlock()
				if err != nil {
					t.Fatal(err)
				}
				at = at.Add(15 * time.Second)
			}
			x.settle()
			var ev struct{ Items []struct{ Action string } }
			admin.must("GET", "/events?dataset=tameng.health&limit=50&to="+at.Add(time.Hour).UTC().Format(time.RFC3339), nil, &ev)
			var got []string
			for i := len(ev.Items) - 1; i >= 0; i-- {
				got = append(got, ev.Items[i].Action)
			}
			if strings.Join(got, " ") != k.want {
				t.Errorf("got %q, want %q", got, k.want)
			}
		})
	}
}

// Everything that a small source sends is not understood any more.
func TestASmallSourceThatIsNotUnderstood(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	in := x.key(x.admin(), "ingest")
	now := time.Now()
	x.lookAt(now)
	for i := range 20 {
		in.must("POST", "/ingest?source=vpn&format=cloudtrail", fmt.Sprintf("this is not what the decoder expects %d", i), nil)
		in.must("POST", "/ingest?source=shop", fmt.Sprintf(`{"event.dataset":"shop","user":"u%d"}`, i), nil)
	}
	x.settle()
	x.until("the numbers of the source", func() bool {
		l, err := x.s.st.Sources(context.Background())
		return err == nil && slices.ContainsFunc(l, func(s store.Source) bool { return s.Failures == 20 })
	})
	x.lookAt(now.Add(15 * time.Second))
	if p := x.problems(); !strings.Contains(p, "warning unreadable-") || strings.Contains(p, "shop") {
		t.Errorf("%s", p)
	}
	x.lookAt(now.Add(90 * time.Minute))
	x.lookAt(now.Add(151 * time.Minute))
	x.lookAt(now.Add(152 * time.Minute))
	if p := x.problems(); strings.Contains(p, "unreadable-") {
		t.Errorf("two quiet hours later: %s", p)
	}
}

func TestADamagedQueueIsAProblem(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	x := on(t, dir)
	in := x.key(x.admin(), "ingest")
	for i := range 100 {
		in.must("POST", "/ingest", fmt.Sprintf(`{"event.dataset":"shop","user":"u%d"}`, i), nil)
	}
	x.settle()
	x.stop()
	// The same records once more, confirmed and waiting while the server is down,
	// and a damage in the middle of them.
	l, _ := filepath.Glob(filepath.Join(dir, "queue", "*.q"))
	last := l[len(l)-1]
	b, err := os.ReadFile(last)
	if err != nil {
		t.Fatal(err)
	}
	n := len(b)
	b = append(b, b...)
	copy(b[n+n/2:], "damaged damaged damaged")
	if err := os.WriteFile(last, b, 0o600); err != nil {
		t.Fatal(err)
	}
	x = on(t, dir)
	x.until("the damage", func() bool { return x.s.q.State().Corrupted > 0 })
	now := time.Now()
	x.lookAt(now)
	x.lookAt(now.Add(time.Minute))
	if p := x.problems(); !strings.Contains(p, "critical corrupted") {
		t.Errorf("confirmed records are lost, and no problem says so:\n%s", p)
	}
	x.lookAt(now.Add(time.Hour))
	if p := x.problems(); strings.Contains(p, "corrupted") {
		t.Errorf("an hour later: %s", p)
	}
}

func TestARepeatedDeliveryIsProcessedOnce(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	in := x.key(x.admin(), "ingest")
	x.settle()
	before := x.s.pipe.Stats.Snapshot()
	in.head = map[string]string{"Idempotency-Key": "invented-0001"}
	for range 5 {
		in.must("POST", "/ingest", `{"event.dataset":"shop","user":"u1"}`, nil)
	}
	x.until("all of them", func() bool { return x.s.pipe.Stats.Snapshot().Repeated-before.Repeated == 4 })
	if n := x.s.pipe.Stats.Snapshot(); n.Processed-before.Processed != 1 {
		t.Errorf("%d are called processed", n.Processed-before.Processed)
	}
}

func (x *site) enroll(admin *client, name string) (token string, code int) {
	x.t.Helper()
	var tok struct{ Token string }
	admin.must("POST", "/enrollments", map[string]any{"name": "servers", "hours": 1, "uses": 5}, &tok)
	c := &client{x: x, http: http.DefaultClient}
	var e struct{ ID, Token string }
	code, b := c.do("POST", "/agent/enroll", map[string]any{"token": tok.Token, "name": name, "os": "linux", "arch": "amd64", "version": "1"})
	if code/100 == 2 {
		if err := jsonInto(b, &e); err != nil {
			x.t.Fatal(err)
		}
	}
	return e.Token, code
}

func TestTwoMachinesWithOneName(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	admin := x.admin()
	first, code := x.enroll(admin, "web-1")
	if code/100 != 2 {
		t.Fatal(code)
	}
	if _, code := x.enroll(admin, "WEB-1"); code != 409 {
		t.Errorf("a second machine took the name of one that is reporting: %d", code)
	}
	// The machine was set up again: the first agent has been silent for a while.
	db := filepath.Join(x.s.conf.DataDir, "db", "tameng.db")
	x.exec(db, `UPDATE agents SET last_seen = last_seen - 600000`)
	second, code := x.enroll(admin, "web-1")
	if code/100 != 2 {
		t.Fatalf("after ten minutes: %d", code)
	}
	x.settle()
	before := x.s.pipe.Stats.Snapshot()
	for i, token := range []string{first, second} {
		c := &client{x: x, http: http.DefaultClient, token: token}
		c.must("POST", "/agent/hello", map[string]any{"version": "1", "os": "linux", "status": map[string]any{"clock_behind_seconds": 7200 * i}}, nil)
		c.head = map[string]string{"Content-Type": "application/x-ndjson"}
		c.must("POST", "/agent/events", fmt.Sprintf(`{"key":"windows Security 4711 1200","time":%q,"format":"json","data":"{\"event.dataset\":\"shop\",\"user\":\"machine%d\"}"}`, time.Now().UTC().Format(time.RFC3339Nano), i), nil)
	}
	x.settle()
	if n := x.s.pipe.Stats.Snapshot(); n.Repeated != before.Repeated {
		t.Error("the record of the second machine was thrown away as a repetition")
	}
	var ev struct{ Items []json.RawMessage }
	if admin.must("GET", "/events?source=agent:web-1", nil, &ev); len(ev.Items) != 2 {
		t.Errorf("%d records are stored", len(ev.Items))
	}
	x.lookAt(time.Now())
	if p := x.problems(); !strings.Contains(p, "twins-web-1") || !strings.Contains(p, "clock-agent-") || !strings.Contains(p, "2h0m0s behind") {
		t.Errorf("%s", p)
	}
}

// The clock of the machine is three hours late. Its events are put where they belong.
func TestTheClockOfAnAgentIsCorrected(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	admin := x.admin()
	token, _ := x.enroll(admin, "web-1")
	c := &client{x: x, http: http.DefaultClient, token: token, head: map[string]string{"Content-Type": "application/x-ndjson"}}
	now := time.Now().UTC().Truncate(time.Millisecond)
	c.must("POST", "/agent/events", fmt.Sprintf(`{"key":"a1","shift_ms":10800000,"time":%q,"format":"json","data":"{\"@timestamp\":\"%s\",\"event.dataset\":\"shop\",\"user\":\"u\"}"}`, now.Format(time.RFC3339Nano), now.Add(-3*time.Hour).Format(time.RFC3339Nano)), nil)
	x.settle()
	var ev struct {
		Items []struct {
			Time   time.Time
			Fields map[string]string
		}
	}
	admin.must("GET", "/events?dataset=shop", nil, &ev)
	if len(ev.Items) != 1 || !ev.Items[0].Time.Equal(now) || ev.Items[0].Fields["event.original_time"] == "" {
		t.Errorf("%+v, now is %v", ev.Items, now)
	}
}

func TestTheNoteOfAnApprovalIsKept(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	admin := x.admin()
	var a store.Action
	admin.must("POST", "/actions", map[string]any{"kind": "block_ip", "target": "203.0.113.9", "reason": "r", "minutes": 60}, &a)
	admin.must("POST", fmt.Sprintf("/actions/%d/approve", a.ID), map[string]string{"reason": "agreed with the owner"}, &a)
	l, _, err := x.s.st.AuditLog(context.Background(), "", "action.approved", "", store.Page{})
	if err != nil || len(l) != 1 || !strings.Contains(l[0].Detail, "agreed with the owner") || !strings.Contains(l[0].Detail, "proposed by admin") {
		t.Errorf("%+v %v", l, err)
	}
	admin.must("POST", "/actions", map[string]any{"kind": "block_ip", "target": "203.0.113.10", "reason": "r", "minutes": 60}, &a)
	admin.must("POST", fmt.Sprintf("/actions/%d/approve", a.ID), nil, &a) // without a note
}

// What another machine sees that watches the server from outside, without an
// account: whether detection works, and nothing else.
func TestTheStatusForOthers(t *testing.T) {
	t.Parallel()
	x := on(t, t.TempDir())
	admin := x.admin()
	if code, text := x.ask("/statusz"); code != 200 || text != "ready" {
		t.Errorf("at the start: %d %q", code, text)
	}
	admin.must("POST", "/feeds", map[string]any{"name": "list", "kind": "otx", "url": "http://127.0.0.1:1/", "secret": "a-key", "enabled": true, "every_seconds": 86400, "confidence": 50, "lifetime_seconds": 86400}, nil)
	x.lookAt(time.Now())
	if p := x.problems(); !strings.Contains(p, "warning feed-open-") {
		t.Errorf("a key goes over the network in the clear, and nobody is told:\n%s", p)
	}
	if code, _ := x.ask("/statusz"); code != 200 {
		t.Errorf("a warning is no failure: %d", code)
	}
	// The part that finds all this out stands still.
	x.s.watch.mu.Lock()
	x.s.watch.at = time.Now().Add(-5 * time.Minute)
	x.s.watch.mu.Unlock()
	if code, _ := x.ask("/statusz"); code != 503 || !strings.Contains(x.problems(), "critical guard:") {
		t.Errorf("nobody examines the server: %d\n%s", code, x.problems())
	}
}
