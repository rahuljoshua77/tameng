package server

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

func numbered(from, n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, `{"@timestamp":"%s","message":"line %d","user":{"name":"u%d"},"source":{"ip":"203.0.113.%d"}}`+"\n", time.Now().UTC().Format(time.RFC3339Nano), from+i, i%50, i%250)
	}
	return b.String()
}

func countIn(t *testing.T, file, q string) (n int64) {
	db, err := sql.Open("sqlite", "file:"+file+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.QueryRow(q).Scan(&n); err != nil {
		t.Fatal(q, err)
	}
	return n
}

// TestBackupWhileBusy writes a backup in the middle of deliveries and
// restores it twice: over the old directory, and on a new machine.
func TestBackupWhileBusy(t *testing.T) {
	t.Parallel()
	conf := func(dir string) Config {
		c := DefaultConfig()
		c.Listen, c.DataDir, c.TLS.Off, c.CheckpointSec, c.QueueMB = "127.0.0.1:0", dir, true, 1, 64
		return c
	}
	c := conf(t.TempDir())
	x := run(t, c)
	ing := &caller{x: x, role: "ingest"}
	pause := 10 * time.Millisecond
	if testing.Short() { // make race: a tenth of the events is a crowd there
		pause = 100 * time.Millisecond
	}
	stop, done := make(chan struct{}), make(chan int)
	go func() {
		n := 0
		for {
			select {
			case <-stop:
				done <- n
				return
			default:
			}
			if code, _ := ing.call("POST", "/ingest", numbered(n, 500)); code == 200 {
				n += 500
			}
			time.Sleep(pause)
		}
	}()
	time.Sleep(3 * time.Second)
	at := time.Now()
	dir, err := x.s.Backup(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(at)
	time.Sleep(time.Second)
	close(stop)
	sent := <-done
	x.settle()
	x.stop()
	day := time.Now().UTC().Format("20060102")
	file := countIn(t, filepath.Join(dir, "events", day+".db"), `SELECT count(*) FROM events`)
	said := countIn(t, filepath.Join(dir, "tameng.db"), `SELECT sum(events) FROM partitions`)
	pos := countIn(t, filepath.Join(dir, "tameng.db"), `SELECT position FROM checkpoint`)
	t.Logf("sent %d; backup in %s: %d events in the file, %d by the table partitions, checkpoint %d", sent, took.Round(time.Millisecond), file, said, pos)
	count := func(x *site) (n int) {
		cur := ""
		for {
			l, next, err := x.s.st.Events(context.Background(), store.EventFilter{User: "", Fields: map[string]string{"event.dataset": "custom.json"}}, 500, cur)
			if err != nil {
				t.Fatal(err)
			}
			n += len(l)
			if cur = next; next == "" {
				return n
			}
		}
	}
	// A new machine: only the backup, no queue.
	c2 := conf(t.TempDir())
	key, err := os.ReadFile(filepath.Join(c.DataDir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c2.DataDir, "master.key"), key, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Restore(c2, dir, false, false); err != nil {
		if _, _, err = Restore(c2, dir, true, false); err != nil {
			t.Fatal(err)
		}
	}
	y := run(t, c2)
	n0 := count(y)
	ing2 := &caller{x: y, role: "ingest"}
	code, out := ing2.call("POST", "/ingest", numbered(1_000_000, 700))
	time.Sleep(2 * time.Second)
	y.settle()
	n1 := count(y)
	t.Logf("new machine: %d events, after 700 new ones (%d %s) %d", n0, code, out, n1)
	if n1-n0 != 700 {
		t.Errorf("new machine: 700 events were accepted, %d are stored", n1-n0)
	}
	y.stop()
	// The same machine: the queue still has everything.
	if _, _, err := Restore(c, dir, true, false); err != nil {
		t.Fatal(err)
	}
	z := run(t, c)
	time.Sleep(2 * time.Second)
	z.settle()
	if n := count(z); n != sent {
		t.Errorf("same machine: %d of %d events", n, sent)
	} else {
		t.Logf("same machine: all %d events are there, none twice", n)
	}
	time.Sleep(1500 * time.Millisecond)
	var src int64
	l, _ := z.s.st.Sources(context.Background())
	for _, s := range l {
		if strings.HasPrefix(s.ID, "http:") {
			src += s.Events
		}
	}
	time.Sleep(1500 * time.Millisecond) // a checkpoint
	var cnt int64
	cs, _ := z.s.st.Sum(context.Background(), "dataset", time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 50)
	for _, c := range cs {
		if c.Value == "custom.json" {
			cnt = c.N
		}
	}
	t.Logf("same machine: counter of events %d, by source %d, sent %d", cnt, src, sent)
	if cnt != int64(sent) {
		t.Errorf("the counter says %d, sent were %d", cnt, sent)
	}
}
