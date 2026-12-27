package guard

import (
	"fmt"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"sync"

	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/journal"
	"github.com/rahuljoshua77/tameng/internal/notify"
)

// A program that takes the scripts of a site apart finds in minutes what is
// hidden in them. It only reads what everybody may read, so nothing can be
// refused. What helps is to know first: Tameng looks once through each version
// of a script for credentials and for the original source code, and tells the
// owner. It says nothing about the visitor who happened to ask for the file.
const (
	maxScript = 4 << 20
	maxFiles  = 4096
)

type scripts struct {
	mu   sync.Mutex
	seen map[string]struct{}
	busy sync.Mutex // one at a time, they are large
}

func (s *scripts) fresh(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, known := s.seen[key]
	return !known
}

func (s *scripts) done(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil || len(s.seen) >= maxFiles {
		s.seen = map[string]struct{}{}
	}
	s.seen[key] = struct{}{}
}

func isScript(resp *http.Response) bool {
	switch path.Ext(resp.Request.URL.Path) {
	case ".js", ".mjs", ".map":
		return true
	}
	return strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "javascript")
}

// version names one state of a file.
func version(resp *http.Response) string {
	h := resp.Header
	return resp.Request.URL.Path + "|" + h.Get("Etag") + "|" + h.Get("Last-Modified") + "|" + fmt.Sprint(resp.ContentLength)
}

// script arranges that a script is looked through after it has been sent, unless
// that was done before.
func (g *Guard) script(resp *http.Response) {
	key := version(resp)
	if resp.StatusCode != http.StatusOK || !g.scripts.fresh(key) || !g.scripts.busy.TryLock() {
		return
	}
	resp.Body = &teeBody{ReadCloser: resp.Body, limit: maxScript, closed: func(body []byte, whole bool) {
		defer g.scripts.busy.Unlock()
		if !whole {
			return // the visitor left; the next one gets it from the beginning
		}
		g.exposed(resp.Request.URL.Path, gunzip(body, resp.Header.Get("Content-Encoding")))
		g.scripts.done(key)
	}}
}

func (g *Guard) exposed(file string, body []byte) {
	defer func() {
		if e := recover(); e != nil {
			g.Count.Failures.Add(1)
			slog.Error("a script could not be looked through", "error", fmt.Sprint(e))
		}
	}()
	for _, s := range inspect.Secrets(body) {
		g.Expose("secret "+s.Evidence, file, "A credential stands in a file that everybody can download ("+strings.TrimPrefix(s.Rule, "leak.")+"). Withdraw it and use a new one that stays on the server.")
	}
	if strings.HasSuffix(file, ".map") && inspect.SourceMap(body) {
		g.Expose("source map", file, "The original source code of your scripts can be downloaded, comments included, because its source map is public. Leave the .map files out of what you publish.")
	}
}

// Expose tells the operator once about something of their own that others can
// use. what identifies it.
func (g *Guard) Expose(what, where, text string) {
	if !g.brain.Expose(g.priv.Pseudonym("e", what), where, text) {
		return
	}
	slog.Warn("something of your own is exposed", "where", where, "what", text)
	g.log.Add(journal.Entry{Event: "system", Route: where, Note: "exposed: " + text})
	g.brain.Notify.Add(notify.Event{Event: "exposed", Text: text + " Where: " + where, Routes: []string{where}})
}
