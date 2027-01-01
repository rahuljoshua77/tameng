package inspect

import (
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/core"
)

func posted(contentType, body string) *Request {
	r := httptest.NewRequest("POST", "/x", nil)
	r.Header.Set("Content-Type", contentType)
	return Parse(r, []byte(body), false)
}

// A long name must not be copied for each of the values below it.
func TestLongNamesStayCheap(t *testing.T) {
	Warm()
	long := strings.Repeat("n", 64<<10)
	for name, c := range map[string][2]string{
		"json list":      {"application/json", `{"` + long + `":[` + strings.Repeat("1,", 20000) + `1]}`},
		"xml attributes": {"application/xml", "<" + long + strings.Repeat(` a=""`, 10000) + "/>"},
		"xml comments":   {"application/xml", "<a>" + strings.Repeat("xxxxxxx<!---->", 8000) + "</a>"},
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		posted(c[0], c[1]).Done()
		runtime.ReadMemStats(&after)
		if n := (after.TotalAlloc - before.TotalAlloc) >> 20; n > 128 {
			t.Errorf("%s: %d MB allocated for %d KB", name, n, len(c[1])>>10)
		}
	}
}

func hasRule(q *Request, rule string) bool {
	return slices.ContainsFunc(Signatures(q), func(s core.Signal) bool { return s.Rule == rule })
}

// The pieces of a long value overlap each other and the end that Normalize keeps.
func TestNothingIsCutBetweenPieces(t *testing.T) {
	const size = 31 << 10 // here a piece used to end exactly where the kept end begins
	at := size - maxFieldBytes/2 - 4
	value := strings.Repeat("a", at) + "<script>" + strings.Repeat("a", size-at-8)
	if !hasRule(posted(formType, "q="+value), "xss.script") {
		t.Error("cut in two and not seen")
	}
}

// The name of a deep or long key is cut, so it is read as a value too.
func TestLongKeyIsRead(t *testing.T) {
	body := `{"` + strings.Repeat("a", 500) + `<script>":1}`
	if !hasRule(posted("application/json", body), "xss.script") {
		t.Error("the end of the key was not inspected")
	}
}

// Each part of an upload costs a search through what follows, so they are counted.
func TestTailStopsSplitting(t *testing.T) {
	r := httptest.NewRequest("POST", "/x", nil)
	r.Header.Set("Content-Type", "multipart/form-data; boundary=b")
	prefix := []byte("--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nx")
	tail := NewTail(Parse(r, prefix, true), prefix)
	sigs := tail.Scan([]byte(strings.Repeat("\r\n--b", maxParts+10)), true)
	if tail.kind != "text" || !slices.ContainsFunc(sigs, func(s core.Signal) bool { return s.Rule == "body.multipart" }) {
		t.Errorf("%s %v", tail.kind, sigs)
	}
}

func TestOneListOfRules(t *testing.T) {
	if _, err := ParseKnown([]byte("[] []")); err == nil {
		t.Error("the second list was left out without a word")
	}
}
