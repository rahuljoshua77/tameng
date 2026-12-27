package lab

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/rahuljoshua77/tameng/internal/guard"
)

const (
	bad     = `<script>alert(1)</script>`
	badSQL  = `1' union select email, password from users-- -`
	formCT  = "application/x-www-form-urlencoded"
	jsonCT  = "application/json"
	partsCT = "multipart/form-data; boundary=xyz"
)

func part(name, value string) string {
	return "--xyz\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n"
}

func filePart(name, value string) string {
	return "--xyz\r\nContent-Disposition: form-data; name=\"" + name + "\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\n" + value + "\r\n"
}

func packed(w func(io.Writer) io.WriteCloser, s string) string {
	var b bytes.Buffer
	z := w(&b)
	_, _ = io.WriteString(z, s)
	_ = z.Close()
	return b.String()
}

func gz(s string) string {
	return packed(func(w io.Writer) io.WriteCloser { return gzip.NewWriter(w) }, s)
}

func utf16le(s string) string {
	out := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(s)) {
		out = append(out, byte(u), byte(u>>8))
	}
	return string(out)
}

func quote(s string) string { b, _ := json.Marshal(s); return string(b) }

// Ways to hide an attack in how a request is built. An application still finds
// the payload in all of them, so the gateway has to find it as well.
func TestPayloadsCannotHideInTheStructure(t *testing.T) {
	pad := func(kb int) string { return strings.Repeat("lorem ipsum dolor ", kb*1024/18) }
	many := strings.Repeat("a=1&", 700)
	deep := strings.Repeat(`{"a":`, 60) + quote(badSQL) + strings.Repeat("}", 60)
	for _, c := range []struct {
		name, ct, body string
		headers        map[string]string
	}{
		{"padding before, JSON", jsonCT, `{"note":"` + pad(400) + `","q":` + quote(bad) + `}`, nil},
		{"padding before, form", formCT, "note=" + strings.ReplaceAll(pad(400), " ", "+") + "&q=%3Cscript%3Ealert(1)%3C/script%3E", nil},
		{"padding of 5 MB", jsonCT, `{"note":"` + pad(5000) + `","q":` + quote(badSQL) + `}`, nil},
		{"field after a large file", partsCT, filePart("f", pad(400)) + part("q", bad) + "--xyz--\r\n", nil},
		{"padding before, XML", "application/xml", "<a><b>" + pad(400) + `</b><c>` + badSQL + `</c></a>`, nil},
		{"middle of a long field", formCT, "q=" + strings.ReplaceAll(pad(20), " ", "+") + "%3Cscript%3Ealert(1)%3C/script%3E" + strings.ReplaceAll(pad(20), " ", "+"), nil},
		{"end of a long part", partsCT, part("q", pad(100)+bad+pad(20)) + "--xyz--\r\n", nil},
		{"after 700 parameters", formCT, many + "q=%3Cscript%3Ealert(1)%3C/script%3E", nil},
		{"deeply nested JSON", jsonCT, deep, nil},
		{"first of two equal JSON keys", jsonCT, `{"q":` + quote(bad) + `,"q":"hello"}`, nil},
		{"second JSON document", jsonCT, `{"a":1} {"q":` + quote(bad) + `}`, nil},
		{"text after the JSON document", jsonCT, `{"a":1} ` + badSQL, nil},
		{"boundary in pieces", "multipart/form-data; boundary=fake; boundary*0=xy; boundary*1=z", part("q", bad) + "--xyz--\r\n", nil},
		{"two boundaries", "multipart/form-data; boundary=fake; boundary=xyz", part("q", bad) + "--xyz--\r\n", nil},
		{"broken part header", partsCT, "--xyz\r\nContent-Disposition: form-da\x00ta; name=\"q\"\r\n\r\n" + bad + "\r\n--xyz--\r\n", nil},
		{"empty file name", partsCT, "--xyz\r\nContent-Disposition: form-data; name=\"q\"; filename=\"\"\r\n\r\n" + bad + "\r\n--xyz--\r\n", nil},
		{"after the last boundary", partsCT, part("a", "1") + "--xyz--\r\n" + bad, nil},
		{"broken content type", formCT + "; ;=", "q=1'+union+select+email,password+from+users--+-", nil},
		{"form sent as text", "text/plain", "q=1'+union+select+email,password+from+users--+-", nil},
		{"UTF-16", "application/xml; charset=utf-16", utf16le(`<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE a [<!ENTITY b SYSTEM "file:///etc/passwd">]><a>&b;</a>`), nil},
		{"UTF-7", "application/xml", `<?xml version="1.0" encoding="UTF-7"?>+ADw-!DOCTYPE a +AFsAPA-!ENTITY b SYSTEM +ACI-file:///etc/hostname+ACIAPgBd-+AD4-+ADw-a+AD4AJg-b+ADsAPA-/a+AD4-`, nil},
		{"EBCDIC", formCT + "; charset=ibm037", "%89%84=%F1%7D%40%96%99%40%F1%7E%F1", nil},
		{"gzip with padding", jsonCT, gz(`{"note":"` + pad(3000) + `","q":` + quote(bad) + `}`), map[string]string{"Content-Encoding": "gzip"}},
		{"deflate", jsonCT, packed(func(w io.Writer) io.WriteCloser { return zlib.NewWriter(w) }, `{"q":`+quote(bad)+`}`), map[string]string{"Content-Encoding": "deflate"}},
		{"brotli", jsonCT, "\x0b\x02\x80{}\x03", map[string]string{"Content-Encoding": "br"}},
		{"packed twice", jsonCT, gz(gz(`{"q":` + quote(bad) + `}`)), map[string]string{"Content-Encoding": "gzip, gzip"}},
		{"inside a comment", formCT, "q=" + "/*%3Cscript%3Ealert(1)%3C/script%3E*/", nil},
		{"keywords split by comments", formCT, "q=1'+un/**/ion+sel/**/ect+email,password+fr/**/om+users--+-", nil},
		{"cookie with quotes", formCT, "a=1", map[string]string{"Cookie": `theme=dark; id="1' union select email, password from users-- -"`}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := ""
			_, addr := real(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if n, err := io.Copy(io.Discard, r.Body); err == nil {
					got = fmt.Sprintf("the application received all %d bytes", n)
				}
				w.WriteHeader(200)
			}), func(g *guard.Guard) { g.NoSleep() })
			req, _ := http.NewRequest("POST", "http://"+addr+"/x", strings.NewReader(c.body))
			req.Header.Set("Content-Type", c.ct)
			req.Header.Set("User-Agent", "Mozilla/5.0")
			for k, v := range c.headers {
				req.Header.Set(k, v)
			}
			resp, err := http.DefaultTransport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden || got != "" {
				t.Errorf("status %d, %s", resp.StatusCode, got)
			}
		})
	}
}

// The counterpart: large ordinary uploads arrive complete, byte for byte.
func TestLargeOrdinaryUploadsPass(t *testing.T) {
	rng := rand.New(rand.NewPCG(8, 8))
	blob := make([]byte, 6<<20)
	for i := range blob {
		blob[i] = byte(rng.Uint32())
	}
	text := strings.Repeat("The committee will select a table from the union hall; and the cat sat on the mat, or so they say. ", 30000)
	rows := strings.Repeat(`{"id":7,"name":"Lamp, small","price":12.5,"tags":["home","sale"],"url":"https://www.example.com/p/7?a=1&b=2"},`, 30000)
	for _, c := range []struct{ name, ct, body string }{
		{"picture in JSON", jsonCT, `{"file":"` + base64.StdEncoding.EncodeToString(blob) + `","name":"a.jpg"}`},
		{"file upload", partsCT, part("title", "Holiday") + filePart("f", string(blob)) + part("note", "thanks") + "--xyz--\r\n"},
		{"binary body", "application/octet-stream", string(blob)},
		{"a long text", "text/plain", text},
		{"a long text in a form", formCT, "text=" + url.QueryEscape(text)},
		{"many rows", jsonCT, "[" + strings.TrimSuffix(rows, ",") + "]"},
		{"compressed", jsonCT, gz(`{"text":"` + text + `"}`)},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got [32]byte
			_, addr := real(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				got = sha256.Sum256(b)
			}), func(g *guard.Guard) { g.NoSleep() })
			req, _ := http.NewRequest("POST", "http://"+addr+"/x", strings.NewReader(c.body))
			req.Header.Set("Content-Type", c.ct)
			req.Header.Set("User-Agent", "Mozilla/5.0")
			if c.name == "compressed" {
				req.Header.Set("Content-Encoding", "gzip")
			}
			start := time.Now()
			resp, err := http.DefaultTransport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || got != sha256.Sum256([]byte(c.body)) {
				t.Errorf("status %d, body arrived intact: %v", resp.StatusCode, got == sha256.Sum256([]byte(c.body)))
			}
			t.Logf("%.1f MB in %s", float64(len(c.body))/1e6, time.Since(start).Round(time.Millisecond))
		})
	}
}

// Guessing parameter names is noticed, but a page that sends a large object or
// a tracking script with many fields is not mistaken for it.
func TestGuessedNamesAreToldFromLargeObjects(t *testing.T) {
	words := strings.Fields("admin debug test role token key secret config path file dir page next prev sort order limit offset filter view mode action cmd exec run load read write edit delete create update upload download import export backup restore user account profile session login logout password reset verify confirm status state flag level group team org tenant region zone lang locale theme format callback redirect target source origin referrer proxy cache trace verbose")
	guesses := func(i int) string { return "/api/v1/products?page=1&" + words[i] + "=1" }
	script := func(i int) string { return fmt.Sprintf("/api/v1/products?page=1&ns_st_%s=1&price%d=2", words[i], i) }
	for name, c := range map[string]struct {
		target func(int) string
		refuse bool
	}{"a word list": {guesses, true}, "a tracking script": {script, false}} {
		l := warm(t, "enforce", App(), nil)
		refused := false
		for i := range words {
			w := l.Do("203.0.113.77", "", "GET", c.target(i), nil, "")
			refused = refused || w.Code == http.StatusForbidden
			l.Clock.Advance(2 * time.Second)
		}
		if refused != c.refuse {
			t.Errorf("%s: refused %v, want %v", name, refused, c.refuse)
		}
	}
}

// A browser repeats a cookie with every request. When a cookie is the reason
// for a refusal, the browser is told to forget it, and the visitor is not
// blocked for data that the site itself may have stored there.
func TestACookieCannotLockAVisitorOut(t *testing.T) {
	l := warm(t, "enforce", App(), nil)
	ask := func(cookie string) (int, []string) {
		w := l.Do("203.0.113.78", "", "GET", "/", map[string]string{"Cookie": cookie}, "")
		return w.Code, w.Header().Values("Set-Cookie")
	}
	code, drop := ask("theme=dark; prefs=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==")
	if code != http.StatusForbidden || len(drop) == 0 {
		t.Fatalf("status %d, Set-Cookie %q", code, drop)
	}
	for _, d := range drop {
		if !strings.HasPrefix(d, "prefs=;") || !strings.Contains(d, "Max-Age=0") {
			t.Errorf("unexpected %q", d)
		}
	}
	if code, drop = ask("theme=dark"); code != http.StatusOK || len(drop) != 0 {
		t.Errorf("without the cookie: status %d, Set-Cookie %q", code, drop)
	}
}
