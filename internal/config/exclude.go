package config

import (
	"regexp"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/inspect"
)

// Exclude names what Tameng forwards without protecting it.
type Exclude struct {
	Hosts []string `json:"hosts"` // domains, such as static.example.com or *.dev.example.com
	Paths []string `json:"paths"` // and everything below them, such as /public
}

// A domain or an address; a wildcard needs a domain of two parts behind it.
var reExcludedHost = regexp.MustCompile(`^(\*(\.[a-z0-9-]+){2,}|[a-z0-9-]+(\.[a-z0-9-]+)+)$`)

func (c *Config) checkExclude(bad func(string, ...any)) {
	for _, h := range c.Exclude.Hosts {
		if !reExcludedHost.MatchString(strings.ToLower(h)) {
			bad("exclude.hosts %q: write a domain without scheme, port or path, such as static.example.com or *.dev.example.com", h)
		}
	}
	for _, p := range c.Exclude.Paths {
		x := strings.ToLower(p)
		if len(x) > 1 {
			x = strings.TrimSuffix(x, "/")
		}
		if x == "/" || !strings.HasPrefix(x, "/") || strings.ContainsAny(x, `?#*%;\`) || inspect.CanonicalPath(x) != x {
			bad("exclude.paths %q: write a path such as /public, without ?, #, * or %%; / would switch the protection off everywhere", p)
		}
	}
}
