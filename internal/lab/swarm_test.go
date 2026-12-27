package lab

import (
	"fmt"
	"testing"
	"time"
)

// A scan that changes its address with every request.
func TestScanFromManyAddresses(t *testing.T) {
	for _, addresses := range []int{1, 5, 50} {
		l, err := New("enforce", App(), nil)
		if err != nil {
			t.Fatal(err)
		}
		l.WarmUp()
		ask := func(who, path string) bool {
			defer l.Clock.Advance(500 * time.Millisecond)
			return !stoppedByGateway(l.Do(l.ip(who), "", "GET", path, from(agents[0]), ""))
		}
		answered := 0
		for i := range 300 {
			if ask(fmt.Sprintf("scanner%d", i%addresses), fmt.Sprintf("/hidden-%c%c", 'a'+i%26, 'a'+i/26)) {
				answered++
			}
		}
		if limit := addresses + 25; answered > limit {
			t.Errorf("%d addresses: %d of 300 guesses answered, want %d at most", addresses, answered, limit)
		}
		// Meanwhile, people must not notice anything.
		for i := range 10 {
			who := fmt.Sprintf("newcomer%d", i)
			for _, path := range []string{"/an-old-link", "/products", "/another-old-link", "/", fmt.Sprintf("/typo-%c", 'a'+i), "/search?q=lamp"} {
				if !ask(who, path) {
					t.Errorf("%d addresses: %s was refused at %s", addresses, who, path)
				}
			}
			if first := fmt.Sprintf("first%d", i); !ask(first, fmt.Sprintf("/new-page-%c", 'a'+i)) {
				t.Errorf("%d addresses: the first request of a visitor was refused", addresses)
			}
		}
	}
}
