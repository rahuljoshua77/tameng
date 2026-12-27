package behaviour

import (
	"fmt"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// A scanner that changes its address after every few requests stays below the
// limit of each single visitor. What it cannot hide is that many newcomers ask
// for pages that never existed, each for a different one. People who follow a
// dead link all ask for the same page, and then find one that works.
//
// Only pages that nobody has ever opened are refused, and never the first
// request of a visitor, so a wrong guess costs somebody a "not found" page.
const (
	swarmPages    = 20 // different unknown pages...
	swarmVisitors = 4  // ...asked for by this many newcomers without success...
	swarmWindow   = 6 * time.Hour
	swarmMemory   = 20000
)

type swarm struct {
	missing map[string]time.Time // route that does not exist -> first request
	strays  map[string]time.Time // newcomer without success -> last request
	swept   time.Time            // when old entries were last removed
}

// PortMethod stands for a connection to a closed port that a firewall reported.
const PortMethod = "PORT"

// stray tells that a visitor mostly asked for pages that do not exist.
func (a *actor) stray() bool { return a.novel > a.hits }

func (s *swarm) active(now time.Time) bool {
	return len(s.missing) >= swarmPages && recent(s.missing, now, swarmPages) && recent(s.strays, now, swarmVisitors)
}

func recent(m map[string]time.Time, now time.Time, want int) bool {
	for _, at := range m {
		if now.Sub(at) < swarmWindow {
			if want--; want <= 0 {
				return true
			}
		}
	}
	return false
}

// swarmSignal judges a request for a page that nobody has opened yet.
func (t *Tracker) swarmSignal(a *actor, route string, now time.Time, add func(core.Signal)) {
	if a.novel == 0 || !a.stray() || t.routes[route] != nil || !t.swarm.active(now) {
		return
	}
	if _, asked := t.swarm.missing[route]; asked {
		return // others looked for it too: a dead link
	}
	add(bsig("scan.swarm", "content-discovery", core.FamBehaviour, .78, "actor",
		fmt.Sprintf("%d newcomers look for pages that do not exist, each for different ones", len(t.swarm.strays))))
}

// missed records a page that does not exist.
func (t *Tracker) missed(a *actor, v *Visit, route string, now time.Time) {
	s := &t.swarm
	if _, asked := s.missing[route]; asked || t.routes[route] != nil || v.Req.Method == PortMethod {
		return
	}
	if now.Sub(s.swept) >= time.Hour {
		expire(s.missing, now)
		expire(s.strays, now)
		s.swept = now
	}
	if len(s.missing) >= swarmMemory || len(s.strays) >= swarmMemory {
		return
	}
	s.missing[route] = now
	if a.novel++; a.stray() {
		s.strays[v.Client] = now
	}
}

func expire(m map[string]time.Time, now time.Time) {
	for k, at := range m {
		if now.Sub(at) >= swarmWindow {
			delete(m, k)
		}
	}
}
