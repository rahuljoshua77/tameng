package lab

import (
	"fmt"
	"github.com/rahuljoshua77/tameng/internal/inspect"
	"net/http"
	"testing"
	"time"
)

// The cost of one ordinary request through the whole gateway, with a site that
// answers at once. Run with: make bench
func BenchmarkOrdinaryRequest(b *testing.B) {
	inspect.Warm()
	l, err := New("enforce", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"ok":true}`)) }), nil)
	if err != nil {
		b.Fatal(err)
	}
	for name, do := range map[string]func(i int) int{
		"page": func(i int) int { return l.Do(l.ip(fmt.Sprint(i%500)), "", "GET", "/products", browser, "").Code },
		"search": func(i int) int {
			return l.Do(l.ip(fmt.Sprint(i%500)), "", "GET", "/search?q=library+books&page=2", browser, "").Code
		},
		"record": func(i int) int {
			return l.Do(l.ip(fmt.Sprint(i%500)), fmt.Sprint("user", i%500), "GET", fmt.Sprint("/api/v1/orders/", i%500), browser, "").Code
		},
		"json": func(i int) int {
			return l.Do(l.ip(fmt.Sprint(i%500)), "", "POST", "/api/v1/orders", jsonHeaders(), fmt.Sprintf(`{"product_id":%d,"amount":50000,"message":"Please wrap it nicely","gift":false}`, i)).Code
		},
	} {
		b.Run(name, func(b *testing.B) {
			for i := range b.N {
				l.Clock.Advance(100 * time.Millisecond) // 500 visitors, each comes back after 50 seconds
				if code := do(i); code != 200 {
					b.Fatal(code)
				}
			}
		})
	}
}
