package behaviour

import (
	"fmt"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// Whoever takes a site apart downloads its scripts and nothing else. A browser
// needs the styles, fonts and pictures as well. This is no attack, so it is
// recorded and refuses nothing, but it often comes before one.
const (
	manyScripts = 12
	manyMaps    = 3
)

func (a *actor) harvested(path string) {
	switch {
	case strings.HasSuffix(path, ".map"):
		if a.addScript(path) {
			a.maps++
		}
	case strings.HasSuffix(path, ".js"), strings.HasSuffix(path, ".mjs"):
		a.addScript(path)
	case static(path):
		a.sights++
	}
}

func (a *actor) addScript(path string) bool {
	if a.scripts == nil {
		a.scripts = set{}
	}
	return a.scripts.add(path, 64)
}

func (a *actor) harvestSignal(path string, add func(core.Signal)) {
	if len(a.scripts) < manyMaps || !strings.HasSuffix(path, ".js") && !strings.HasSuffix(path, ".mjs") && !strings.HasSuffix(path, ".map") {
		return
	}
	switch {
	case a.maps >= manyMaps:
		add(bsig("harvest.source-maps", "frontend-harvest", core.FamBehaviour, .4, "actor", fmt.Sprintf("downloaded %d source maps", a.maps)))
	case len(a.scripts) >= manyScripts && a.sights == 0:
		add(bsig("harvest.scripts", "frontend-harvest", core.FamBehaviour, .36, "actor", fmt.Sprintf("downloaded %d scripts, but no style, font or picture", len(a.scripts))))
	}
}

// unguarded notices a function that gives an answer to somebody without a login
// although everybody else had one. It needs an application that names accounts,
// because a session alone may be given to everybody.
func (t *Tracker) unguarded(v *Visit, route string) string {
	r := t.routes[route]
	if r == nil || !r.mature() {
		return ""
	}
	if _, account := t.identity(v); account {
		r.known++
		return ""
	}
	if v.Session != "" || v.User != "" {
		return "" // perhaps a login that has just ended, or one that begins
	}
	r.nobody++
	if r.nobody == 1 && r.known >= 5*matureRequests {
		return route
	}
	return ""
}
