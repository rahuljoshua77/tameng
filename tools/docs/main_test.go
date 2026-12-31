package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/soc/parse"
)

const root = "../.."

func TestListsAreCurrent(t *testing.T) {
	for name := range parts {
		if _, now, want, err := compare(root, name); err != nil {
			t.Error(err)
		} else if now != want {
			t.Errorf("%s is out of date; run make docs", name)
		}
	}
}

var (
	reCode    = regexp.MustCompile("(?s)```.*?```|`[^`\\n]*`")
	reLink    = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	reHeading = regexp.MustCompile(`(?m)^#{1,6} (.+)$`)
	reDrop    = regexp.MustCompile(`[^\p{L}\p{N} _-]`)
)

// anchors are what GitHub makes of the headings.
func anchors(s string) map[string]bool {
	out := map[string]bool{}
	for _, m := range reHeading.FindAllStringSubmatch(regexp.MustCompile("(?s)```.*?```").ReplaceAllString(s, ""), -1) {
		h := strings.ToLower(reLink.ReplaceAllString(m[1], "]"))
		out[strings.ReplaceAll(reDrop.ReplaceAllString(h, ""), " ", "-")] = true
	}
	return out
}

func TestLinks(t *testing.T) {
	n := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && path != root && strings.HasPrefix(d.Name(), ".") && d.Name() != ".github" {
			return fs.SkipDir
		}
		if !strings.HasSuffix(path, ".md") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range reLink.FindAllStringSubmatch(reCode.ReplaceAllString(string(b), "x"), -1) {
			if strings.Contains(m[1], "://") || strings.HasPrefix(m[1], "mailto:") {
				continue
			}
			n++
			file, anchor, _ := strings.Cut(m[1], "#")
			to := path
			if file != "" {
				to = filepath.Join(filepath.Dir(path), filepath.FromSlash(file))
			}
			b, err := os.ReadFile(to)
			if st, e := os.Stat(to); e != nil || err != nil && !st.IsDir() {
				t.Errorf("%s: %s does not exist", path, m[1])
			} else if anchor != "" && !anchors(string(b))[anchor] {
				t.Errorf("%s: %s has no heading %s", path, to, anchor)
			}
		}
		return nil
	})
	if err != nil || n < 100 {
		t.Errorf("%d links, %v", n, err)
	}
}

// Every decoder that the guides to connecting systems name exists: in the
// addresses to which a relay delivers, and in the lists of files that an agent
// reads. A misspelled name would be refused only when somebody follows the guide.
func TestGuidesNameExistingDecoders(t *testing.T) {
	viaAddress := regexp.MustCompile(`\bformat=([a-z][a-z0-9-]*)`)
	viaFile := regexp.MustCompile(`"path":\s*"[^"]*",\s*"format":\s*"([a-z][a-z0-9-]*)"`)
	n := 0
	for _, file := range []string{"docs/integration.md", "docs/platform/api.md", "docs/platform/getting-started.md", "docs/platform/keycloak.md"} {
		b, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			t.Fatal(err)
		}
		for _, re := range []*regexp.Regexp{viaAddress, viaFile} {
			for _, m := range re.FindAllStringSubmatch(string(b), -1) {
				n++
				if !parse.Known(m[1]) {
					t.Errorf("%s names the decoder %s, which does not exist", file, m[1])
				}
			}
		}
	}
	if n < 15 {
		t.Errorf("only %d decoder names were found, the test no longer looks at the right place", n)
	}
}
