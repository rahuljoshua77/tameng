package incident

import (
	"testing"

	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

func TestExposedMachine(t *testing.T) {
	if i := exposed(store.Incident{Risk: 50}, 0); i.Risk != 50 || len(i.Why) != 0 {
		t.Errorf("%+v", i)
	}
	if i := exposed(store.Incident{Risk: 95}, 2); i.Risk != 100 || len(i.Why) != 1 {
		t.Errorf("%+v", i)
	}
}
