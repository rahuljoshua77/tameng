package inspect

import (
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"
)

// The loops written by hand must do what the patterns say.
func TestBlanks(t *testing.T) {
	blank := regexp.MustCompile(`[\s\x{00a0}\x{2000}-\x{200b}\x{3000}]+`)
	parts := []string{"a", " ", "\t", "\n", "\v", "\f", "\r", "\u00a0", "\u200b", "\u3000", "é", "\xff", "java", "script", ":", "j", "avascript", "s"}
	rng := rand.New(rand.NewPCG(1, 1))
	split := 0
	for range tries(200_000, 30_000) {
		var b strings.Builder
		for range rng.IntN(8) {
			b.WriteString(parts[rng.IntN(len(parts))])
		}
		s := b.String()
		for _, with := range []string{"", " "} {
			if got, want := collapse(s, with), blank.ReplaceAllString(s, with); got != want {
				t.Fatalf("%q with %q: %q, want %q", s, with, got, want)
			}
		}
		want := strings.Count(blank.ReplaceAllString(s, ""), "javascript:") > strings.Count(s, "javascript:")
		if got := splitScript(s); got != want {
			t.Fatalf("%q: split %v, want %v", s, got, want)
		}
		if want {
			split++
		}
	}
	if split < tries(100, 15) {
		t.Errorf("only %d texts have a split word", split)
	}
}

func TestUnsplit(t *testing.T) {
	for in, want := range map[string]string{
		`;w'h'oami`:              `;whoami`,
		`;w"h"oami`:              `;whoami`,
		`;wh""oami`:              `;whoami`,
		`;c\at /e''tc/p\asswd`:   `;cat /etc/passwd`,
		`|w'h''o'ami`:            `|whoami`,
		`;wh$@oami;l${x}s;i${}d`: `;whoami;ls;id`,
		`it's "a" test; ok`:      `it's "a" test; ok`,
		`;a\`:                    `;a`,
		`;a$`:                    `;a$`,
		`;a'`:                    `;a'`,
	} {
		if got := unsplit(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestProseIsReadInOnePass(t *testing.T) {
	words := regexp.MustCompile(`\p{L}{2,}`)
	slow := func(s string) bool {
		if len(s) < 12 || len(words.FindAllString(s, 40)) < 4 || len(strings.Fields(s)) < 4 && strings.IndexFunc(s, func(r rune) bool { return r > 127 }) < 0 {
			return false
		}
		symbols, length := 0, 0
		for _, w := range strings.Fields(s) {
			if len(w) <= 60 {
				length += len(w) + 1
			}
		}
		for _, r := range s {
			if strings.ContainsRune("=<>(){}[];'\"|&$%*\\`", r) {
				symbols++
			}
		}
		return symbols*12 < length
	}
	parts := []string{"the", " ", " ", " ", "a", "é", "library", "(", ")", "'", "=", "1", "\n", "読書", "\xff", "\u00a0", strings.Repeat("x", 61), "."}
	rng := rand.New(rand.NewPCG(2, 2))
	yes := 0
	for range 100000 {
		var b strings.Builder
		for range rng.IntN(20) {
			b.WriteString(parts[rng.IntN(len(parts))])
		}
		s := b.String()
		want := slow(s)
		if got := looksLikeProse(s); got != want {
			t.Fatalf("%q: %v, want %v", s, got, want)
		}
		if want {
			yes++
		}
	}
	if yes < 1000 {
		t.Errorf("only %d texts are prose", yes)
	}
}
