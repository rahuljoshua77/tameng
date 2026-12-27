package lab

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

// Whatever a visitor sends, the detectors must neither crash nor hang. A crash
// would be caught and the request forwarded, which is a way past them.
func FuzzGateway(f *testing.F) {
	f.Add("GET", "/api/v1/products?page=1&sort=new", "text/plain", "", "")
	f.Add("POST", "/api/v1/orders", "application/json", "gzip", `{"a":[1,{"b":null}],"c":"${x:-y}"}`)
	f.Add("POST", "/graphql", "application/json", "", `{"query":"{a{b(c:\"d\"){e}}}"}`)
	f.Add("PUT", "/%2e%2e/%c0%af?a[]=1&a[b]=%u0041", "multipart/form-data; boundary=x", "", "--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.svg\"\r\n\r\n<svg/>\r\n--x--")
	f.Add("POST", "/login", "application/x-www-form-urlencoded", "", "username=a&password=%")
	l, err := New("enforce", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }), nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, method, target, ctype, encoding, body string) {
		if _, err := url.ParseRequestURI(target); err != nil || target[0] != '/' || method == "" {
			return
		}
		for _, c := range method {
			if c < 'A' || c > 'Z' {
				return
			}
		}
		before, begin := l.Guard.Count.Failures.Load(), time.Now()
		l.Do("203.0.113.150", "", method, target, map[string]string{"Content-Type": ctype, "Content-Encoding": encoding, "Authorization": ctype, "Cookie": "session=" + body, "X-Forwarded-For": target}, body)
		if l.Guard.Count.Failures.Load() != before {
			t.Error("a detector crashed")
		}
		if d := time.Since(begin); d > 2*time.Second {
			t.Errorf("took %v", d)
		}
		l.Clock.Advance(25 * time.Hour) // forget blocks, so that every input is inspected
	})
}
