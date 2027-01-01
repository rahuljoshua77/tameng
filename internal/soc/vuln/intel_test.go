package vuln

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func TestLists(t *testing.T) {
	kev, date, err := readKEV(strings.NewReader(`{"catalogVersion":"2099.01.01","vulnerabilities":[{"cveID":"CVE-2099-0001","knownRansomwareCampaignUse":"Known"},{"cveID":"CVE-2099-0002","knownRansomwareCampaignUse":"Unknown"}]}`))
	if err != nil || date != "2099.01.01" || len(kev) != 2 {
		t.Fatalf("%v %s %d", err, date, len(kev))
	}
	text := "#model_version:v0,score_date:2099-01-01T00:00:00Z\ncve,epss,percentile\nCVE-2099-0001,0.9,0.99\nCVE-2099-0002,2.0,1\n"
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	_, _ = z.Write([]byte(text))
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	for _, in := range [][]byte{[]byte(text), packed.Bytes()} {
		epss, day, err := readEPSS(bytes.NewReader(in))
		if err != nil || day != "2099-01-01" || len(epss) != 1 { // a score above 1 is no score
			t.Fatalf("%v %s %d", err, day, len(epss))
		}
		i := &Intel{kev: kev, epss: epss}
		if e := i.Look("CVE-2099-0001"); !e.Exploited || !e.Ransomware || e.EPSS < .89 || e.EPSS > .91 {
			t.Errorf("%+v", e)
		}
		if e := i.Look("CVE-2099-0002"); !e.Exploited || e.Ransomware || e.EPSS != 0 {
			t.Errorf("%+v", e)
		}
	}
	var none *Intel
	if e := none.Look("CVE-2099-0001"); e != (Entry{}) {
		t.Errorf("%+v", e)
	}
	for _, x := range []string{"", "{}", "<html>"} {
		if _, _, err := readKEV(strings.NewReader(x)); err == nil {
			t.Errorf("%q was taken for a catalogue", x)
		}
		if _, _, err := readEPSS(strings.NewReader(x)); err == nil {
			t.Errorf("%q was taken for scores", x)
		}
	}
}

func TestRank(t *testing.T) {
	for _, x := range []struct {
		score float64
		known Entry
		want  Urgency
	}{
		{0, Entry{}, Planned},
		{3.1, Entry{}, Low},
		{5, Entry{}, Planned},
		{9.8, Entry{}, Soon},
		{5, Entry{EPSS: .2}, Soon},
		{5, Entry{EPSS: .6}, Soon},
		{7.5, Entry{EPSS: .6}, Now},
		{0, Entry{EPSS: .6}, Now},
		{2, Entry{Exploited: true}, Now},
	} {
		if got := Rank(x.score, x.known); got != x.want {
			t.Errorf("%v %+v: %d, want %d", x.score, x.known, got, x.want)
		}
	}
}
