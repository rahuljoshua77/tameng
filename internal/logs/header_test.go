package logs

import (
	"math/rand/v2"
	"testing"
)

// The program behind a line has to be the one that this pattern finds.
var reProgram = re(`^(?:<\d{1,3}>)?(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) \S+ ([\w./()-]{1,80})(?:\[\d+\])?: (.*)$`)

func TestOldLinesAreReadAsByThePattern(t *testing.T) {
	rng := rand.New(rand.NewPCG(8, 2))
	parts := []string{"Dec 27 08:15:02", "Dec  7 08:15:02", "2026-12-27T08:15:02+07:00", "2026-12-27T", "<34>", "<1234>", "<>", " ", " ", " ", "  ", "web-1", "h\xff\u00e9", "sshd", "su(pam_unix)", "a/b.c", "[12]", "[]", "[x]", ":", ": ", ": ", "\n", "\t", "Failed", "x"}
	hits := 0
	for range 150_000 {
		s := ""
		if rng.IntN(2) == 0 {
			s = parts[rng.IntN(5)%4] + " web-1 sshd"
		}
		for range rng.IntN(8) {
			s += parts[rng.IntN(len(parts))]
		}
		m := reProgram.FindStringSubmatch(s)
		program, message, ok := oldLine(s)
		if (m != nil) != ok || ok && (m[1] != program || m[2] != message) {
			t.Fatalf("%q: the pattern finds %q, the reader %q %q %v", s, m, program, message, ok)
		}
		if ok {
			hits++
		}
	}
	if hits < 5000 {
		t.Fatalf("only %d lines match, so this proves nothing", hits)
	}
}
