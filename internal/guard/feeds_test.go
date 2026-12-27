package guard

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAddressListFormats(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list.txt")
	text := `# Synthetic list, documentation ranges only
; another comment
198.51.100.7
203.0.113.0/24 ; SBL000000
"12","crowdsec","Ip:198.51.100.99","synthetic/ssh-bf","ban","US"
2001:db8:1::/48
::ffff:198.51.100.200
0.0.0.0/0
10.0.0.0/8
127.0.0.1
192.168.1.1
not an address
1.2.3
`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	var s netSet
	n, err := s.readFile(path)
	if err != nil || n != 5 {
		t.Errorf("%d entries, error %v", n, err)
	}
	for a, want := range map[string]bool{
		"198.51.100.7": true, "::ffff:198.51.100.7": true, "198.51.100.8": false, "203.0.113.200": true, "198.51.100.99": true,
		"198.51.100.200": true, "2001:db8:1:2::3": true, "2001:db8:2::1": false,
		"10.1.2.3": false, "127.0.0.1": false, "192.168.1.1": false, "8.8.8.8": false,
	} {
		if got := s.has(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %v, want %v", a, got, want)
		}
	}
	if (*netSet)(nil).has(netip.MustParseAddr("8.8.8.8")) {
		t.Error("an empty set lists an address")
	}
}

// A pattern that fits ordinary sentences would refuse customers.
func TestOperatorRulesAreTriedOnOrdinaryText(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	for text, ok := range map[string]bool{
		`[{"id":"greedy","title":"x","when":[{"in":"any","match":"[a-z]+ [a-z]+ [a-z]*a[a-z]*"}]}]`:                   false,
		`[{"id":"exact","title":"x","when":[{"in":"body","match":"synthetic-exploit-marker"}]}]`:                      true,
		`[{"id":"field","title":"x","when":[{"in":"body","name":"debug_shell","match":"."}]}]`:                        true,
		`[{"id":"typo","title":"x","when":[{"in":"body","match":"synthetic-exploit-marker"}],"enabled":true}]`:        false,
		`[{"id":"fine","title":"x","when":[{"in":"path","match":"^/old/"}]},{"id":"bad one","title":"x","off":true}]`: false,
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadRules(path); (err == nil) != ok {
			t.Errorf("%s\naccepted %v, want %v: %v", text, err == nil, ok, err)
		}
	}
	if _, err := ReadRules(filepath.Join(t.TempDir(), "missing.json")); err == nil || !strings.Contains(err.Error(), "missing.json") {
		t.Errorf("a missing file: %v", err)
	}
}
