package ui

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"strings"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/soc/api"
)

var (
	call  = regexp.MustCompile("\\bapi\\((`[^`]*`|\"[^\"]*\")((?: \\+ [^,()]+(?:\\([^()]*(?:\\([^()]*\\))?[^()]*\\))?)*)(?:, (?:\"([A-Z]+)\"|([^\")]+)))?")
	hole  = regexp.MustCompile(`\$\{[^}]*\}`)
	param = regexp.MustCompile(`\{[^}]*\}`)
)

// A button that calls a route which does not exist would be a dead button.
func TestPagesUseExistingRoutes(t *testing.T) {
	have := map[string]bool{}
	for _, r := range api.Table() {
		have[r.Method+" "+param.ReplaceAllString(r.Path, "*")] = true
	}
	calls := 0
	err := fs.WalkDir(files, "static/js", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := files.ReadFile(name)
		if err != nil {
			return err
		}
		for _, m := range call.FindAllStringSubmatch(string(b), -1) {
			p := hole.ReplaceAllString(strings.Trim(m[1], "`\""), "*")
			p, _, _ = strings.Cut(p, "?")
			if strings.HasSuffix(p, "/") && m[2] != "" { // followed by an identifier
				p += "*"
			}
			method := m[3]
			if method == "" {
				method = "GET"
			}
			calls++
			if !have[method+" "+p] {
				t.Errorf("%s: %s %s does not exist (%s)", path.Base(name), method, p, m[0])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls < 90 {
		t.Errorf("only %d calls were found; does the pattern still fit?", calls)
	}
}

// A name that is imported but not exported leaves an empty page behind, and
// the browser hardly says why.
func TestImports(t *testing.T) {
	imports := regexp.MustCompile(`import \{([^}]*)\} from "\./([a-z]+\.js)"`)
	exports := regexp.MustCompile(`export (?:async )?(?:function|const|let|class) ([\w$]+)`)
	names, _ := fs.Glob(files, "static/js/*.js")
	have, found := map[string]bool{}, 0
	for _, n := range names {
		b, _ := files.ReadFile(n)
		for _, m := range exports.FindAllStringSubmatch(string(b), -1) {
			have[path.Base(n)+" "+m[1]] = true
		}
	}
	for _, n := range names {
		b, _ := files.ReadFile(n)
		for _, m := range imports.FindAllStringSubmatch(string(b), -1) {
			for _, name := range strings.Split(m[1], ",") {
				name, _, _ = strings.Cut(strings.TrimSpace(name), " as ")
				if found++; name != "" && !have[m[2]+" "+name] {
					t.Errorf("%s imports %q, which %s does not export", path.Base(n), name, m[2])
				}
			}
		}
	}
	if found < 50 {
		t.Errorf("only %d imports were found; does the pattern still fit?", found)
	}
}

// Text of an attacker must never become a part of the page.
func TestNoUnsafeCode(t *testing.T) {
	bad := regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|javascript:|\bstyle=|\son[a-z]+="`)
	_ = fs.WalkDir(files, "static", func(name string, d fs.DirEntry, err error) error {
		if d.IsDir() || !strings.Contains(".js.html.svg", path.Ext(name)) {
			return nil
		}
		b, _ := files.ReadFile(name)
		for i, l := range strings.Split(string(b), "\n") {
			if m := bad.FindString(l); m != "" && !strings.HasPrefix(strings.TrimSpace(l), "//") {
				t.Errorf("%s:%d: %s", name, i+1, m)
			}
		}
		return nil
	})
}

func TestHandler(t *testing.T) {
	for p, kind := range map[string]string{"/": "text/html", "/app.css": "text/css", "/js/app.js": "javascript", "/fonts/b612-400.woff2": "", "/js/": "404"} {
		w := httptest.NewRecorder()
		Handler().ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if kind == "404" {
			if w.Code != http.StatusNotFound {
				t.Errorf("%s shows a directory: %d", p, w.Code)
			}
			continue
		}
		if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), kind) {
			t.Errorf("%s: %d %s", p, w.Code, w.Header().Get("Content-Type"))
		}
	}
}
