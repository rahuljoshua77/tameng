package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func file(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tameng.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func load(t *testing.T, body string) (Config, error) {
	t.Helper()
	return Load(file(t, body))
}

func TestLoad(t *testing.T) {
	t.Setenv("OPENROUTER_API_KEY", "test-key")
	c, err := load(t, `{"upstream":"http://127.0.0.1:3000"}`)
	if err != nil || c.Mode != "observe" {
		t.Fatalf("the defaults must be safe: %q %v", c.Mode, err)
	}
	if raw, _ := json.Marshal(c); strings.Contains(string(raw), "test-key") {
		t.Fatal("the API key was written to the configuration")
	}
	for name, body := range map[string]string{
		"typo":                         `{"mdoe":"enforce"}`,
		"unknown mode":                 `{"mode":"block"}`,
		"upstream is not http":         `{"upstream":"file:///etc"}`,
		"public dashboard":             `{"admin":"0.0.0.0:9797"}`,
		"whole internet":               `{"allow_networks":[{"cidr":"0.0.0.0/0","reason":"x"}]}`,
		"exemption without a reason":   `{"allow_networks":[{"cidr":"192.0.2.0/24"}]}`,
		"exception for the whole site": `{"app":{"exceptions":[{"path":"/","methods":["xss"],"reason":"x"}]}}`,
		"exception with a typo":        `{"app":{"exceptions":[{"path":"/cms","methods":["xs"],"reason":"x"}]}}`,
		"exception without methods":    `{"app":{"exceptions":[{"path":"/cms","reason":"x"}]}}`,
		"exception without a reason":   `{"app":{"exceptions":[{"path":"/cms","methods":["xss"]}]}}`,
		"AI panel from one vendor":     `{"ai":{"triage":["a/x"],"skeptic":["a/y"]}}`,
		"AI without https":             `{"ai":{"base_url":"http://ai.example"}}`,
		"module that does not exist":   `{"protection":{"disabled_modules":["xs"]}}`,
		"rule that does not exist":     `{"protection":{"disabled_rules":["sqli.onion"]}}`,
	} {
		if _, err := load(t, body); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestSecretIsCreatedOnceAndPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	a, err := Secret("TAMENG_TEST_EMPTY", dir, "k", 32)
	if err != nil || len(a) < 32 {
		t.Fatal(err)
	}
	if b, _ := Secret("TAMENG_TEST_EMPTY", dir, "k", 32); string(a) != string(b) {
		t.Fatal("the key changed when it was read again")
	}
	if st, _ := os.Stat(filepath.Join(dir, "k")); st.Mode().Perm() != 0o600 {
		t.Fatal(st.Mode())
	}
	t.Setenv("TAMENG_TEST_SHORT", "abc")
	if _, err := Secret("TAMENG_TEST_SHORT", dir, "k", 32); err == nil {
		t.Fatal("a short key was accepted")
	}
}

func TestEnvironmentIsEnoughToStart(t *testing.T) {
	t.Setenv("TAMENG_UPSTREAM", "http://app:3000")
	t.Setenv("TAMENG_MODE", "enforce")
	t.Setenv("TAMENG_TRUSTED_PROXIES", "10.0.0.0/8, 192.0.2.1")
	c, err := Load(filepath.Join(t.TempDir(), "none.json"))
	if err != nil || c.Upstream != "http://app:3000" || c.Mode != "enforce" || len(c.TrustedProxies) != 2 {
		t.Fatalf("%+v %v", c, err)
	}
	t.Setenv("TAMENG_MODE", "enforced")
	if _, err := Load(filepath.Join(t.TempDir(), "none.json")); err == nil {
		t.Error("a wrong value was accepted")
	}
}

func TestUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tameng.json")
	const before = `{"upstream":"http://app:3000","app":{"own_hosts":["example.com"],"graphql_max_depth":7}}`
	if err := os.WriteFile(path, []byte(before), 0o640); err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{``, `{}`, `[]`, `{"mode":"x"}`, `{"upstream":"http://other"}`, `{"app":{"typo":1}}`, `{"allow_networks":[{"cidr":"0.0.0.0/0","reason":"x"}]}`} {
		if _, err := Update(path, []byte(wrong)); err == nil {
			t.Errorf("%s was accepted", wrong)
		}
		if raw, _ := os.ReadFile(path); string(raw) != before {
			t.Fatalf("%s changed the file", wrong)
		}
	}
	if c, err := Update(path, []byte(`{"mode":"enforce","app":{"own_hosts":["a.example.com"]}}`)); err != nil || c.Mode != "enforce" || c.App.OwnHosts[0] != "a.example.com" || c.App.GraphQLMaxDepth != 7 {
		t.Fatalf("%+v %v", c, err)
	}
	if c, err := Load(path); err != nil || c.Mode != "enforce" || c.Upstream != "http://app:3000" {
		t.Errorf("not stored: %+v %v", c, err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o640 {
		t.Errorf("permissions changed to %v", st.Mode())
	}
	t.Setenv("TAMENG_MODE", "observe")
	if _, err := Update(path, []byte(`{"mode":"enforce"}`)); !errors.Is(err, ErrReadOnly) {
		t.Errorf("a change that the environment would undo was accepted: %v", err)
	}
	if _, err := Update("", []byte(`{"decoys":false}`)); !errors.Is(err, ErrReadOnly) {
		t.Error(err)
	}
}

// The keys come from the environment, so a file that needs one is still valid
// when a setting changes, and no key is written into it.
func TestUpdateWithKeysFromTheEnvironment(t *testing.T) {
	peer, platform := strings.Repeat("k", 32), "gateway-key-of-a-test"
	t.Setenv("TAMENG_PEER_KEY", peer)
	t.Setenv("TAMENG_PLATFORM_KEY", platform)
	p := file(t, `{"upstream":"http://app:3000","peers":{"listen":"127.0.0.1:9798"},"platform":{"url":"https://soc.example.com:8443"}}`)
	if c, err := Update(p, []byte(`{"decoys":false}`)); err != nil || c.Decoys {
		t.Fatalf("%v", err)
	}
	if raw, _ := os.ReadFile(p); strings.Contains(string(raw), peer) || strings.Contains(string(raw), platform) {
		t.Error("a key was written into the file")
	}
}

// A full disk can leave an empty file behind. It must not become an empty key.
func TestASecretFileMustBeLongEnough(t *testing.T) {
	for name, body := range map[string]string{"empty": "", "blank": " \n", "short": "1234\n"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "admin.token"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := Secret("TAMENG_TEST_NONE", dir, "admin.token", 24); err == nil && len(s) < 24 {
			t.Errorf("%s file: accepted as the secret %q", name, s)
		}
	}
}

func TestAChangedListHoldsWhatWasSent(t *testing.T) {
	p := file(t, `{"upstream":"http://app:3000","allow_networks":[{"cidr":"192.0.2.0/24","reason":"support office"}],"app":{"exceptions":[{"path":"/cms","field":"content","methods":["xss"],"reason":"editors"}]}}`)
	if c, err := Update(p, []byte(`{"allow_networks":[{"cidr":"198.51.100.0/24"}]}`)); err == nil {
		t.Errorf("a network without a reason was stored with the reason of another one: %+v", c.AllowNetworks)
	}
	c, err := Update(p, []byte(`{"app":{"exceptions":[{"path":"/api","methods":["sqli"],"reason":"reports"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if x := c.App.Exceptions[0]; x.Field != "" {
		t.Errorf("the new exception got the field of the old one: %+v", x)
	}
	if _, err := Update(p, []byte(`{"app":{"exceptions":[{"path":"/x","reason":"no methods named"}]}}`)); err == nil {
		t.Error("an exception without methods was stored with the methods of another one")
	}
}

func TestChangesAtTheSameTimeAllSurvive(t *testing.T) {
	lost := 0
	for range 30 {
		p := file(t, `{"upstream":"http://app:3000"}`)
		var wg sync.WaitGroup
		for _, patch := range []string{`{"decoys":false}`, `{"mode":"enforce"}`, `{"pii_limit":77}`} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := Update(p, []byte(patch)); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		c, err := Load(p)
		if err != nil {
			t.Fatal(err)
		}
		if c.Decoys || c.Mode != "enforce" || c.PIILimit != 77 {
			lost++
		}
	}
	if lost > 0 {
		t.Errorf("a confirmed change was lost in %d of 30 runs", lost)
	}
}

func TestMistakesInTheFileAreReported(t *testing.T) {
	for name, body := range map[string]string{
		"everybody is a trusted proxy":     `{"trusted_proxies":["0.0.0.0/0"]}`,
		"everybody is a trusted proxy, v6": `{"trusted_proxies":["::/0"]}`,
		"text after the settings":          `{"mode":"observe"} {"mode":"enforce"}`,
		"API key in the clear":             `{"ai":{"base_url":"http://127.0.0.1.example.com/v1"}}`,
		"login_paths is not a pattern":     `{"behaviour":{"login_paths":"("}}`,
		"negative retention":               `{"retention_days":-1}`,
		"negative budget":                  `{"ai":{"daily_budget_usd":-1}}`,
		"negative rate":                    `{"behaviour":{"rps":-1}}`,
	} {
		if _, err := load(t, body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestABudgetOfZeroSpendsNothing(t *testing.T) {
	c, err := load(t, `{"ai":{"daily_budget_usd":0}}`)
	if err != nil || c.AI.DailyBudgetUSD != 0 {
		t.Errorf("a budget of 0 became %v USD, %v", c.AI.DailyBudgetUSD, err)
	}
}

// Everything protects from the start, and a file of an older version, which does
// not know the switches, keeps it that way.
func TestTheWholeProtectionIsOnByDefault(t *testing.T) {
	c, err := load(t, `{"upstream":"http://app:3000"}`)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Maze.Enabled {
		t.Error("the maze is off by default")
	}
	if p := c.Protection; p.DisabledModules == nil || p.DisabledRules == nil || len(p.DisabledModules)+len(p.DisabledRules) != 0 {
		t.Errorf("something is off by default: %+v", p)
	}
	// What the operator has written stays.
	if c, err := load(t, `{"upstream":"http://app:3000","maze":{"enabled":false}}`); err != nil || c.Maze.Enabled {
		t.Errorf("a maze that the file switches off is on: %v", err)
	}
}

func TestProtectionSwitchesInTheFile(t *testing.T) {
	p := file(t, `{"upstream":"http://app:3000","protection":{"disabled_rules":["sqli.time"]}}`)
	c, err := Update(p, []byte(`{"protection":{"disabled_modules":["xss","graphql"]}}`))
	if err != nil || len(c.Protection.DisabledModules) != 2 || len(c.Protection.DisabledRules) != 1 {
		t.Fatalf("%+v %v", c.Protection, err)
	}
	if c, err = Update(p, []byte(`{"protection":{"disabled_modules":["xss"],"disabled_rules":[]}}`)); err != nil || len(c.Protection.DisabledModules) != 1 || len(c.Protection.DisabledRules) != 0 {
		t.Errorf("%+v %v", c.Protection, err)
	}
	if _, err := Update(p, []byte(`{"protection":{"disabled_modules":["everything"]}}`)); err == nil {
		t.Error("a module that does not exist was stored")
	}
	if c, err := Load(p); err != nil || len(c.Protection.DisabledModules) != 1 || c.Protection.DisabledModules[0] != "xss" {
		t.Errorf("the file: %+v %v", c.Protection, err)
	}
}
