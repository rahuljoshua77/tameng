package brain

import (
	"fmt"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/decide"
)

// The incident that was just opened is never the one that is forgotten to make
// room, or a flood would hide whatever comes after it.
func TestANewIncidentSurvivesAFullHouse(t *testing.T) {
	b := New(Config{}, time.Now, nil, nil, nil, nil)
	for i := range 3100 {
		id := b.Record(Report{Who: decide.Who{Client: fmt.Sprintf("c_%d", i)}})
		if b.byID[id] == nil {
			t.Fatalf("incident %d was forgotten at once", i)
		}
	}
	if n := len(b.byID); n > 3000 {
		t.Errorf("%d incidents kept", n)
	}
}
