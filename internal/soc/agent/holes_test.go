package agent

import (
	"slices"
	"testing"
)

func TestHolesOfAnAdvisory(t *testing.T) {
	for _, x := range []struct {
		in   advisory
		want []string
	}{
		{advisory{ID: "DSA-1", Upstream: []string{"CVE-2099-0001", "CVE-2099-0002"}, Related: []string{"CVE-2099-0009"}}, []string{"CVE-2099-0001", "CVE-2099-0002"}},
		{advisory{ID: "DSA-2", Related: []string{"CVE-2099-0003"}}, []string{"CVE-2099-0003"}},
		{advisory{ID: "ALSA-3"}, []string{"ALSA-3"}},
	} {
		if got := x.in.holes(); !slices.Equal(got, x.want) {
			t.Errorf("%s: %v, want %v", x.in.ID, got, x.want)
		}
	}
	if r := reportOf(nil); r.Packages == nil || r.Partial {
		t.Errorf("an empty scan is a report as well: %+v", r)
	}
	if r := reportOf(make([]Weak, reportPackages+1)); len(r.Packages) != reportPackages || !r.Partial {
		t.Errorf("%d packages, partial %v", len(r.Packages), r.Partial)
	}
}
