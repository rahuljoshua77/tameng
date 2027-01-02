package lab

import (
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/config"
)

// What is left out reaches the application untouched; everything else is refused
// as before, also an address that only looks as if it were left out.
func TestExcludedFromProtection(t *testing.T) {
	_, _, ask := door(t, func(c *config.Config) {
		c.Exclude = config.Exclude{Hosts: []string{"static.example.com", "*.dev.example.com"}, Paths: []string{"/public/"}}
	}, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	const attack = "?q=1%27+union+select+email,+password+from+users--+-"
	for i, x := range []struct {
		url  string
		want int
	}{
		{"http://shop.example.com/search" + attack, http.StatusForbidden},
		{"http://static.example.com/search" + attack, http.StatusOK},
		{"http://STATIC.example.com:8080/search" + attack, http.StatusOK},
		{"http://a.dev.example.com/search" + attack, http.StatusOK},
		{"http://dev.example.com/search" + attack, http.StatusForbidden},
		{"http://evil-static.example.com/search" + attack, http.StatusForbidden},
		{"http://shop.example.com/public" + attack, http.StatusOK},
		{"http://shop.example.com/Public/a" + attack, http.StatusOK},
		{"http://shop.example.com/publicity" + attack, http.StatusForbidden},
		{"http://shop.example.com/public/../admin" + attack, http.StatusForbidden},
		{"http://shop.example.com/public/%2e%2e/admin" + attack, http.StatusForbidden},
		{"http://shop.example.com/public;x/../admin" + attack, http.StatusForbidden},
		{"http://shop.example.com/public//a" + attack, http.StatusForbidden},
	} {
		// Every request from another visitor, so that no block follows from the one before.
		if w := ask(fmt.Sprintf("203.0.113.%d", i+10), http.MethodGet, x.url, ""); w.Code != x.want {
			t.Errorf("%s: %d, want %d", x.url, w.Code, x.want)
		}
	}
}
