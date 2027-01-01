package store

import (
	"testing"
	"time"
)

func TestVulnerabilityLifecycle(t *testing.T) {
	s := fresh(t)
	now := time.Now()
	hole := func(cve string, urgency int) Vulnerability {
		return Vulnerability{Package: "openssl", Version: "1.0", Fixed: "1.1", CVE: cve, Urgency: urgency}
	}
	report := func(partial bool, l ...Vulnerability) {
		t.Helper()
		must(t, s.ReportVulnerabilities(ctx, "a1", "web-1", l, partial, now))
	}
	count := func(status string, want int) []Vulnerability {
		t.Helper()
		l, n, err := s.Vulnerabilities(ctx, VulnerabilityFilter{Status: status}, Page{})
		must(t, err)
		if n != want {
			t.Fatalf("%s: %d, want %d", status, n, want)
		}
		return l
	}
	report(false, hole("CVE-2099-0002", 2), hole("CVE-2099-0001", 4))
	if l := count("open", 2); l[0].CVE != "CVE-2099-0001" || l[0].Priority != "now" || l[0].Criticality != 2 {
		t.Errorf("the most urgent comes first: %+v", l)
	}
	report(false, hole("CVE-2099-0001", 4)) // in the same millisecond
	count("open", 1)
	count("resolved", 1)
	report(true) // a cut list closes nothing
	count("open", 1)
	report(false, hole("CVE-2099-0001", 4), hole("CVE-2099-0002", 2))
	id := count("open", 2)[0].ID
	must(t, s.AcceptVulnerability(ctx, id, "ana", "not reachable", now.Add(time.Hour)))
	count("open", 1)
	count("accepted", 1)
	must(t, s.UnacceptVulnerability(ctx, id))
	count("open", 2)
	n, err := s.VulnerabilitySummary(ctx)
	must(t, err)
	if n.Now != 1 || n.Planned != 1 || n.Hosts != 1 || len(n.Top) != 1 || n.Top[0].Total != 2 {
		t.Errorf("%+v", n)
	}
}
