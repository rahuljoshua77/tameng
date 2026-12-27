package inspect

import (
	"runtime"
	"time"
)

// work keeps inspection from becoming a weapon. A body made of almost-matches
// takes seconds to read, where an ordinary request takes a fraction of a
// millisecond. So a request that turns out to be expensive continues in one of a
// few slots: expensive requests wait for each other, and at least half of the
// processors stay free for everybody else.
type work struct {
	left int  // characters that patterns may still read, counted once per pattern
	slot bool // this request occupies a slot
}

const (
	maxWork   = 48 << 20        // more than this is refused as inspect.costly
	lightWork = 1 << 20         // up to this nobody waits
	maxWait   = 5 * time.Second // for a slot
)

var slots = make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2))

// spend reports whether n more characters may be read.
func (w *work) spend(n int) bool {
	if w.left -= n; w.left < 0 {
		return false
	}
	return w.slot || w.left > maxWork-lightWork || w.hold()
}

// hold takes a slot, for work that is known to be expensive.
func (w *work) hold() bool {
	if w.slot || w.left < 0 {
		return w.slot
	}
	select {
	case slots <- struct{}{}:
		w.slot = true
		return true
	default:
	}
	t := time.NewTimer(maxWait)
	defer t.Stop()
	select {
	case slots <- struct{}{}:
		w.slot = true
		return true
	case <-t.C:
		w.left = -1
		return false
	}
}

// rest gives the slot back.
func (w *work) rest() {
	if w.slot {
		w.slot = false
		<-slots
	}
}
