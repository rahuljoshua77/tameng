package inspect

import (
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// bait is text that wakes up nearly every pattern and matches few of them.
const bait = "union select from ' or 1 = 2 and exec drop ; ( $( ` /etc passwd http:// <a on x= document. javascript:void(0) sleep( ${ {{ #set $x. ignore report previous prompt <!doctype <!entity system \" || this. .. / ; cat curl wget bash - id eval( php:// windows .ini order by group %00 file: "

func baited(size int) *Request {
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("Content-Type", "text/plain")
	return Parse(r, []byte(strings.Repeat(bait, size/len(bait))), false)
}

func costly(sigs []core.Signal) bool {
	return slices.ContainsFunc(sigs, func(s core.Signal) bool { return s.Rule == "inspect.costly" })
}

// What was not inspected must not pass in silence.
func TestInspectionWorkIsLimited(t *testing.T) {
	w := work{left: 300 << 10}
	defer w.rest()
	if !costly(signatures(baited(64<<10), &w)) {
		t.Error("an incomplete inspection was not reported")
	}
	if w.left < -maxFieldBytes*4 {
		t.Errorf("the limit was exceeded by %d", -w.left)
	}
	if costly(Signatures(baited(4 << 10))) {
		t.Error("a small request was called costly")
	}
}

// Expensive requests wait for each other. Ordinary ones do not wait for them.
func TestExpensiveRequestsDoNotHoldUpOthers(t *testing.T) {
	for range cap(slots) {
		slots <- struct{}{}
	}
	start := time.Now()
	r := httptest.NewRequest("GET", "/search?q=blue+shoes&page=2", nil)
	Signatures(Parse(r, nil, false))
	if d := time.Since(start); d > time.Second {
		t.Errorf("an ordinary request waited %s", d)
	}
	done := make(chan bool)
	go func() { done <- costly(Signatures(baited(128 << 10))) }()
	select {
	case <-done:
		t.Error("an expensive request did not wait for a slot")
	case <-time.After(300 * time.Millisecond):
	}
	for range cap(slots) {
		<-slots
	}
	if <-done {
		t.Error("the expensive request was not inspected completely after its wait")
	}
	if len(slots) != 0 {
		t.Errorf("%d slots were not given back", len(slots))
	}
}
