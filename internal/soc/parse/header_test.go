package parse

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// A line has to be taken apart as by this pattern.
var reOld = re(`^(?:<(\d{1,3})>)?([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) (\S{1,255}) ([\w./@-]{1,80})(?:\((pam_\w{1,30})\))?(?:\[(\d+)\])?: ?(.*)$`)

func TestOldLinesAreReadAsByThePattern(t *testing.T) {
	rng := rand.New(rand.NewPCG(8, 3))
	parts := []string{"Dec 27 08:15:02", "Dec  7 08:15:02", "2026-12-27T08:15:02+07:00", "2026-12-27T", "<34>", "<1234>", "<>", " ", " ", " ", "  ", "web-1", "h\xff\u00e9", strings.Repeat("\u00e9", 255), strings.Repeat("p", 80), "sshd", "su", "(pam_unix)", "(pam_)", "(pam_unix", "a/b.c@", "[12]", "[]", "[x]", ":", ": ", ":  ", "\n", "\t", "Failed", "x"}
	hits := 0
	for range 150_000 {
		s := ""
		if rng.IntN(2) == 0 {
			s = parts[rng.IntN(5)%4] + " web-1 su"
		}
		for range rng.IntN(8) {
			s += parts[rng.IntN(len(parts))]
		}
		m := reOld.FindStringSubmatch(s)
		o, ok := readOld(s)
		if (m != nil) != ok || ok && !slices.Equal(m[1:], []string{o.Priority, o.Date, o.Host, o.program, o.module, o.pid, o.message}) {
			t.Fatalf("%q: the pattern finds %q, the reader %+v %v", s, m, o, ok)
		}
		if ok {
			hits++
		}
	}
	if hits < 5000 {
		t.Fatalf("only %d lines match, so this proves nothing", hits)
	}
}
