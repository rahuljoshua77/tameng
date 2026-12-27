package lab

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A page that measures itself sends dozens of names that the route has never
// seen, in changing company, but always the same ones.
func TestAMeasuringScriptIsNoGuesser(t *testing.T) {
	t.Parallel()
	names := make([]string, 75)
	for i := range names {
		names[i] = "m" + strings.Repeat(string(rune('a'+i%26)), 1+i/26) + "x"
	}
	send := func(name func(request, i int) string) (refusedAt int) {
		l := warm(t, "enforce", App(), nil)
		for n := range 40 {
			q := []string{}
			for i := range 12 {
				q = append(q, name(n, i)+"=1")
			}
			w := l.Do("203.0.113.90", "", "GET", "/search?q=books&"+strings.Join(q, "&"), browser, "")
			if w.Code == http.StatusForbidden {
				return n + 1
			}
			l.Clock.Advance(5 * time.Second)
		}
		return 0
	}
	if n := send(func(n, i int) string { return names[(n*5+i)%len(names)] }); n != 0 {
		t.Errorf("a measuring script is refused at request %d", n)
	}
	word := func(k int) string { return fmt.Sprintf("%c%c%cz", 'a'+k%26, 'a'+k/26%26, 'a'+k/676) }
	if n := send(func(n, i int) string { return word(n*12 + i) }); n == 0 || n > 8 {
		t.Errorf("guessing is refused at request %d", n)
	}
	// Sending everything twice buys some time and no more.
	if n := send(func(n, i int) string { return word(n/2*12 + i) }); n == 0 {
		t.Error("guessing goes unnoticed when each request is repeated")
	}
}
