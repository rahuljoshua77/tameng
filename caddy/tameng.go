// Package caddy runs Tameng inside Caddy, as a handler in front of whatever Caddy
// serves: files, PHP or another server. Bodies and answers are inspected.
//
//	{
//		order tameng first
//	}
//	shop.example.com {
//		tameng {
//			config /etc/tameng/tameng.json
//		}
//		reverse_proxy 127.0.0.1:3000
//	}
package caddy

import (
	"log/slog"
	"net/http"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/rahuljoshua77/tameng/embed"
)

func init() {
	caddy.RegisterModule(Handler{})
	httpcaddyfile.RegisterHandlerDirective("tameng", func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		var t Handler
		return &t, t.UnmarshalCaddyfile(h.Dispenser)
	})
}

// Handler is the module http.handlers.tameng.
type Handler struct {
	// Config is the configuration file of Tameng.
	Config string `json:"config"`

	shared *shared
}

// shared is one Tameng for all sites that name the same file, also while Caddy
// changes from one configuration to the next.
type shared struct{ *embed.Tameng }

func (s *shared) Destruct() error { s.Close(); return nil }

var pool = caddy.NewUsagePool()

// CaddyModule describes the module.
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.tameng", New: func() caddy.Module { return new(Handler) }}
}

// UnmarshalCaddyfile reads: tameng { config FILE }. Behind the name alone, Caddy
// would take a path for the part of the site that is meant.
func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	for d.NextBlock(0) {
		if d.Val() != "config" || !d.Args(&h.Config) {
			return d.ArgErr()
		}
	}
	if h.Config == "" {
		return d.Err("name the configuration file of Tameng: tameng { config FILE }")
	}
	return nil
}

// Provision starts Tameng.
func (h *Handler) Provision(caddy.Context) error {
	v, _, err := pool.LoadOrNew(h.Config, func() (caddy.Destructor, error) {
		t, err := embed.New(h.Config)
		if err != nil {
			return nil, err
		}
		return &shared{t}, nil
	})
	if err != nil {
		return err
	}
	h.shared = v.(*shared)
	return nil
}

// Cleanup ends it with the last site that uses it.
func (h *Handler) Cleanup() error {
	if h.shared == nil {
		return nil
	}
	_, err := pool.Delete(h.Config)
	return err
}

// ServeHTTP inspects a request and passes it on.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	var failed error
	h.shared.ServeHTTP(w, r, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failed = next.ServeHTTP(w, r); failed != nil {
			// Caddy makes the page for an error only when nothing was written yet, and
			// here something will be: the answer that Tameng passes on.
			code := http.StatusInternalServerError
			if e, ok := failed.(caddyhttp.HandlerError); ok && e.StatusCode != 0 {
				code = e.StatusCode
			}
			if code >= http.StatusInternalServerError { // Caddy never sees it, so nobody else says it
				slog.Error("the handler behind Tameng failed", "status", code, "error", failed)
			}
			http.Error(w, http.StatusText(code), code)
		}
	}))
	return nil
}

var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.CleanerUpper          = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
	_ caddyfile.Unmarshaler       = (*Handler)(nil)
)
