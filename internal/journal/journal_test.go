package journal

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

func TestJournal(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 3, 31, 10, 0, 0, 0, time.UTC)
	old := filepath.Join(dir, "events-20260228.jsonl")
	kept := filepath.Join(dir, "events-20260302.jsonl")
	for _, p := range []string{old, kept} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	priv, _ := core.NewPrivacy([]byte("first-test-key-first-test-key-0000"))
	j, err := Open(dir, 30, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	j.Add(Entry{Event: "request", Ref: "R1", Evidence: priv.Seal("piece of evidence")})
	j.Close()
	p := filepath.Join(dir, "events-20260331.jsonl")
	raw, err := os.ReadFile(p)
	if err != nil || strings.Contains(string(raw), "piece") {
		t.Fatalf("evidence must be encrypted on disk: %s %v", raw, err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatal(st.Mode())
	}
	n := 0
	if err := Read(p, priv, func(e Entry, ev string) {
		n++
		if e.Ref != "R1" || ev != "piece of evidence" {
			t.Errorf("%+v %q", e, ev)
		}
	}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Error("an expired log was not deleted")
	}
	if _, err := os.Stat(kept); err != nil {
		t.Error("a log that is still kept was deleted")
	}
}

func TestLogContinuesAfterADiskProblemAndStaysSmall(t *testing.T) {
	dir := t.TempDir()
	j, err := Open(dir, 0, func() time.Time { return time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	j.max = 400
	// A directory in the place of the file: it cannot be opened.
	file := filepath.Join(dir, "events-20260301.jsonl")
	if err := os.Mkdir(file, 0o700); err != nil {
		t.Fatal(err)
	}
	j.Add(Entry{Event: "lost"})
	for range 100 {
		if j.Dropped.Load() > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	for range 50 {
		j.Add(Entry{Event: "kept"})
	}
	j.Close()
	raw, _ := os.ReadFile(file)
	if n := strings.Count(string(raw), "kept"); n < 2 || len(raw) > 400 || int64(n)+j.Dropped.Load() != 51 {
		t.Errorf("%d kept, %d bytes, %d dropped", n, len(raw), j.Dropped.Load())
	}
}

// A crash can cut off the last line. The rest of the day must stay readable.
func TestACutOffLineDoesNotHideTheRest(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "events-20260301.jsonl")
	if err := os.WriteFile(p, []byte(`{"event":"request","ref":"R0"}`+"\n"+`{"time":"2026-03-01T00:00:00Z","ref":"R1","ev`), 0o600); err != nil {
		t.Fatal(err)
	}
	j, err := Open(dir, 0, func() time.Time { return time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{"R2", "R3", "R4"} {
		j.Add(Entry{Event: "request", Ref: r})
	}
	j.Close()
	priv, _ := core.NewPrivacy([]byte("first-test-key-first-test-key-0000"))
	seen := ""
	err = Read(p, priv, func(e Entry, _ string) { seen += e.Ref + " " })
	if seen != "R0 R2 R3 R4 " {
		t.Errorf("readable: %q, error: %v", seen, err)
	}
}
