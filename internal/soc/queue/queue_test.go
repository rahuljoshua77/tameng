package queue

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func open(t testing.TB, dir string, from int64) *Queue {
	t.Helper()
	q, err := Open(dir, 200<<20, from)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { q.Close() })
	return q
}

func drain(t testing.TB, q *Queue) (out []string, at int64) {
	t.Helper()
	for {
		rs, err := q.Read(100, 10*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		if len(rs) == 0 {
			return out, at
		}
		for _, r := range rs {
			out, at = append(out, string(r.Data)), r.Next
		}
	}
}

func TestOrderAndRestart(t *testing.T) {
	dir := t.TempDir()
	q := open(t, dir, 0)
	for i := range 10 {
		if err := q.Append(fmt.Appendf(nil, "record %d", i)); err != nil {
			t.Fatal(err)
		}
	}
	rs, _ := q.Read(4, 0)
	at := rs[3].Next
	q.Close()

	// The reader had confirmed four records, the rest comes again.
	q = open(t, dir, at)
	got, _ := drain(t, q)
	if len(got) != 6 || got[0] != "record 4" {
		t.Errorf("%q", got)
	}
}

func TestTornRecordIsCutOff(t *testing.T) {
	dir := t.TempDir()
	q := open(t, dir, 0)
	_ = q.Append([]byte("one"), []byte("two"))
	q.Close()
	name := filepath.Join(dir, "0000000000000000.q")
	f, _ := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.Write([]byte{200, 0, 0, 0, 1, 2, 3, 4, 'h', 'a'})
	f.Close()
	q = open(t, dir, 0)
	if err := q.Append([]byte("three")); err != nil {
		t.Fatal(err)
	}
	if got, _ := drain(t, q); fmt.Sprint(got) != "[one two three]" {
		t.Errorf("%q", got)
	}
}

func TestDamagedFileIsSkipped(t *testing.T) {
	dir := t.TempDir()
	q := open(t, dir, 0)
	big := bytes.Repeat([]byte("x"), 1<<20)
	for range 70 { // more than one file
		if err := q.Append(big); err != nil {
			t.Fatal(err)
		}
	}
	if q.State().Files < 2 {
		t.Fatal("a second file is expected")
	}
	f, _ := os.OpenFile(filepath.Join(dir, "0000000000000000.q"), os.O_WRONLY, 0)
	_, _ = f.WriteAt([]byte("damage"), 10<<20)
	f.Close()
	got, at := drain(t, q)
	if len(got) >= 70 || len(got) < 10 || q.State().Corrupted == 0 {
		t.Errorf("%d records, %+v", len(got), q.State())
	}
	if err := q.Release(at); err != nil || q.State().Files != 1 {
		t.Errorf("%v, %+v", err, q.State())
	}
}

func TestFull(t *testing.T) {
	q, err := Open(t.TempDir(), 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	n := 0
	for ; n < 100; n++ {
		if err = q.Append(make100()); err != nil {
			break
		}
	}
	if !errors.Is(err, ErrFull) || n != 9 {
		t.Fatalf("%v after %d", err, n)
	}
	_, _ = q.Read(5, 0)
	if err := q.Append(make100()); err != nil {
		t.Errorf("there is room again: %v", err)
	}
	if q.Append(nil) == nil || q.Append(make([]byte, maxRecord+1)) == nil {
		t.Error("impossible records were accepted")
	}
}

func make100() []byte { return bytes.Repeat([]byte("a"), 100) }

func TestManyWriters(t *testing.T) {
	q := open(t, t.TempDir(), 0)
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 50 {
				if err := q.Append(fmt.Appendf(nil, "%d/%02d", w, i)); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	seen := map[string]bool{}
	last := map[byte]string{}
	for deadline := time.Now().Add(20 * time.Second); len(seen) < 400 && time.Now().Before(deadline); {
		rs, err := q.Read(50, 50*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rs {
			s := string(r.Data)
			if seen[s] || last[s[0]] >= s {
				t.Fatalf("%s came twice or out of order", s)
			}
			seen[s], last[s[0]] = true, s
		}
	}
	wg.Wait()
	if len(seen) != 400 {
		t.Errorf("%d records", len(seen))
	}
}

func BenchmarkAppend(b *testing.B) {
	q := open(b, b.TempDir(), 0)
	batch := make([][]byte, 500)
	for i := range batch {
		batch[i] = bytes.Repeat([]byte("e"), 400)
	}
	go func() {
		for {
			if _, err := q.Read(5000, time.Second); err != nil {
				return
			}
			q.mu.Lock()
			at := q.read
			q.mu.Unlock()
			_ = q.Release(at)
		}
	}()
	b.SetBytes(500 * 400)
	for b.Loop() {
		for errors.Is(q.Append(batch...), ErrFull) {
			time.Sleep(time.Millisecond)
		}
	}
	b.ReportMetric(float64(b.N*500)/b.Elapsed().Seconds(), "records/s")
}

// A file that was damaged while the server was off holds records behind the
// damage that somebody relies on. They cannot be read, but it has to be said.
func TestDamageIsNotCutOffInSilence(t *testing.T) {
	dir := t.TempDir()
	q := open(t, dir, 0)
	_ = q.Append([]byte("one"), []byte("two"), []byte("three"), []byte("four"))
	tail := q.State().Tail
	q.Close()
	f, _ := os.OpenFile(filepath.Join(dir, "0000000000000000.q"), os.O_WRONLY, 0)
	_, _ = f.WriteAt([]byte("X"), 2*header+3) // the first letter of "two"
	f.Close()
	q = open(t, dir, 0)
	if err := q.Append([]byte("five")); err != nil {
		t.Fatal(err)
	}
	got, at := drain(t, q)
	if fmt.Sprint(got) != "[one five]" {
		t.Errorf("%q", got)
	}
	if s := q.State(); s.Corrupted != tail-(header+3) {
		t.Errorf("%d bytes are missing, the queue says %d", tail-(header+3), s.Corrupted)
	}
	if err := q.Release(at); err != nil || q.State().Files != 1 {
		t.Errorf("%v %+v", err, q.State())
	}
}

func TestZerosAfterAPowerFailure(t *testing.T) {
	dir := t.TempDir()
	q := open(t, dir, 0)
	_ = q.Append([]byte("one"))
	q.Close()
	name := filepath.Join(dir, "0000000000000000.q")
	i, _ := os.Stat(name)
	_ = os.Truncate(name, i.Size()+4096)
	q = open(t, dir, 0)
	_ = q.Append([]byte("two"))
	if got, _ := drain(t, q); fmt.Sprint(got) != "[one two]" || q.State().Corrupted != 0 {
		t.Errorf("%q %+v", got, q.State())
	}
}

// When the disk fails while a new file is begun, the next attempt must work.
func TestNewFileAfterAFailure(t *testing.T) {
	q := open(t, t.TempDir(), 0)
	_ = q.Append([]byte("one"))
	good := q.file
	broken, _ := os.Open(os.DevNull)
	broken.Close()
	q.file = broken
	if err := q.next(); err == nil {
		t.Fatal("a file that cannot be synced was accepted")
	}
	q.file = good
	if err := q.next(); err != nil {
		t.Fatal(err)
	}
	_ = q.Append([]byte("two"))
	if got, _ := drain(t, q); fmt.Sprint(got) != "[one two]" {
		t.Errorf("%q", got)
	}
}
