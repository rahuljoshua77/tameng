package inspect

import (
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

// Fragments refuse more than the rules for everywhere, and that has a price. It
// must stay small for what people write in ordinary forms.
func TestFragmentsAndOrdinaryText(t *testing.T) {
	look := func(s string) string {
		q := Parse(httptest.NewRequest("GET", "/x?q="+url.QueryEscape(s), nil), nil, false)
		defer q.Done()
		if f := Fragments(q); len(f) > 0 {
			return f[0].Rule
		}
		return ""
	}
	for _, s := range []string{"whoami", "/usr/bin/id", ";ls -la", "x|cat a", "$(id)", "for /d %i in (a*)", "print_r( )", "checkdate/*x*/()", "(![]+[])", "module.exports=1", "' or 1", `";select p`, "11!=1", "xor 12", "@@version", "..\\x", "file:///x", "http://[a::]", "http://2130706433/", "a\r\nfetch 1", "concat(a,b)", `{"$gt":""}`} {
		if look(s) == "" {
			t.Errorf("%q passes", s)
		}
	}
	for _, s := range []string{"a red shirt, size 42", "who is the best teacher?", "Find a hotel for 2 persons", "O'Brien & Sons", "10 > 5 is true", "please select a colour from the list", "3-4 days", "user@example.com", "https://shop.example.com/a?b=1", "2026-12-30T08:00:00Z", "rock 'n' roll", "Rp 150.000,-", "50% off; today only", "C'est la vie", "Jl. Sudirman No. 5 (lantai 2)"} {
		if r := look(s); r != "" {
			t.Errorf("%q is refused: %s", s, r)
		}
	}
	raw, err := os.ReadFile("../heal/benign.txt")
	if err != nil {
		t.Fatal(err)
	}
	n, hit := 0, 0
	for _, l := range strings.Split(string(raw), "\n") {
		if l = strings.TrimSpace(l); l == "" || l[0] == '#' {
			continue
		}
		n++
		if r := look(l); r != "" {
			hit++
			t.Logf("%s: %s", r, l)
		}
	}
	if hit*100 > n*6 {
		t.Errorf("%d of %d ordinary texts", hit, n)
	}
	t.Logf("%d of %d", hit, n)
}
