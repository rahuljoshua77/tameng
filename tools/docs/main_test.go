package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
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
