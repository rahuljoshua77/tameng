package server

import "testing"

func TestScarceDisk(t *testing.T) {
	t.Parallel()
	const mb, gb = uint64(1) << 20, uint64(1) << 30
	for _, c := range []struct {
		free, total uint64
		want        string
	}{
		{300 * mb, 2 * gb, "critical"},
		{1 * gb, 100 * gb, "critical"},
		{1 * gb, 10 * gb, "warning"},
		{4 * gb, 228 * gb, "warning"},
		{30 * gb, 2000 * gb, "warning"},
		{20 * gb, 100 * gb, ""},
	} {
		if got := scarce(c.free, c.total, ""); got != c.want {
			t.Errorf("%d MB of %d MB: %q instead of %q", c.free/mb, c.total/mb, got, c.want)
		}
	}
	// A disk that moves around a limit is one problem and not many.
	level, changes := "", 0
	for i := range 40 {
		next := scarce(100*gb/20+uint64(i%2*100)*mb-50*mb, 100*gb, level)
		if next != level {
			changes++
		}
		level = next
	}
	if changes != 1 || level != "warning" {
		t.Errorf("%d changes, at last %q", changes, level)
	}
	for _, c := range []struct {
		free         uint64
		before, want string
	}{{6 * gb, "warning", "warning"}, {7 * gb, "warning", ""}, {1 * gb, "warning", "critical"}, {2300 * mb, "critical", "critical"}, {4 * gb, "critical", "warning"}} {
		if got := scarce(c.free, 100*gb, c.before); got != c.want {
			t.Errorf("%d MB after %q: %q instead of %q", c.free/mb, c.before, got, c.want)
		}
	}
}
