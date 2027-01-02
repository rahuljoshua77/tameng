package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// What is saved from the dashboard is there after a restart, and stays when
// something else is saved.
func TestExcludeIsStored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tameng.json")
	if err := os.WriteFile(path, []byte(`{"upstream":"http://app:3000"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{`{"hosts":["https://a.example.com"]}`, `{"hosts":["*.com"]}`, `{"hosts":["*"]}`, `{"hosts":["a.example.com:80"]}`,
		`{"paths":["/"]}`, `{"paths":["public"]}`, `{"paths":["/a/../b"]}`, `{"paths":["/a*"]}`, `{"paths":["/a%2e"]}`} {
		if _, err := Update(path, []byte(`{"exclude":`+wrong+`}`)); err == nil {
			t.Errorf("%s was accepted", wrong)
		}
	}
	for _, patch := range []string{`{"exclude":{"hosts":["static.example.com","*.dev.example.com"]}}`, `{"exclude":{"paths":["/public","/Assets/"]}}`, `{"decoys":false}`} {
		if _, err := Update(path, []byte(patch)); err != nil {
			t.Fatal(patch, err)
		}
	}
	c, err := Load(path)
	if err != nil || !slices.Equal(c.Exclude.Hosts, []string{"static.example.com", "*.dev.example.com"}) || !slices.Equal(c.Exclude.Paths, []string{"/public", "/Assets/"}) {
		t.Fatalf("not stored: %+v %v", c.Exclude, err)
	}
	if c, err = Update(path, []byte(`{"exclude":{"hosts":[]}}`)); err != nil || len(c.Exclude.Hosts) != 0 || len(c.Exclude.Paths) != 2 {
		t.Fatalf("not emptied: %+v %v", c.Exclude, err)
	}
}
