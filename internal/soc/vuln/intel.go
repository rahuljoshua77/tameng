// Package vuln knows which published holes are used for attacks, and how likely
// it is that the others will be. It reads two public lists: the Known Exploited
// Vulnerabilities of CISA and the Exploit Prediction Scoring System of FIRST.
// Both are whole files, so that nobody learns which holes this installation has.
package vuln

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Entry is what the lists say about one hole.
type Entry struct {
	Exploited  bool    // attacks that use it have been seen
	Ransomware bool    // among them ransomware
	EPSS       float64 // probability of attacks within 30 days, 0 when not known
}

// Intel holds both lists. It does not change after it is made.
type Intel struct {
	kev               map[uint64]bool // whether ransomware uses it
	epss              map[uint64]float32
	KEVDate, EPSSDate string
}

// key turns CVE-2026-12345 into a number, which needs much less memory than the
// text of some hundred thousand of them.
func key(cve string) (uint64, bool) {
	rest, ok := strings.CutPrefix(cve, "CVE-")
	year, num, ok2 := strings.Cut(rest, "-")
	if !ok || !ok2 || len(year) != 4 || len(num) < 4 || len(num) > 9 {
		return 0, false
	}
	y, err := strconv.ParseUint(year, 10, 64)
	n, err2 := strconv.ParseUint(num, 10, 64)
	if err != nil || err2 != nil {
		return 0, false
	}
	return y*1_000_000_000 + n, true
}

// Look says what is known about a hole. It works on a nil Intel too.
func (i *Intel) Look(cve string) Entry {
	k, ok := key(cve)
	if i == nil || !ok {
		return Entry{}
	}
	ransom, exploited := i.kev[k]
	return Entry{Exploited: exploited, Ransomware: ransom, EPSS: float64(i.epss[k])}
}

// Size returns how many holes the lists name.
func (i *Intel) Size() (kev, epss int) {
	if i == nil {
		return 0, 0
	}
	return len(i.kev), len(i.epss)
}

// readKEV reads the catalogue of CISA.
func readKEV(r io.Reader) (map[uint64]bool, string, error) {
	var in struct {
		Version string `json:"catalogVersion"`
		List    []struct {
			CVE    string `json:"cveID"`
			Ransom string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(r).Decode(&in); err != nil {
		return nil, "", fmt.Errorf("the list of exploited holes: %w", err)
	}
	out := make(map[uint64]bool, len(in.List))
	for _, x := range in.List {
		if k, ok := key(x.CVE); ok {
			out[k] = x.Ransom == "Known"
		}
	}
	if len(out) == 0 {
		return nil, "", errors.New("the list of exploited holes names none")
	}
	return out, in.Version, nil
}

const maxUnpacked = 256 << 20

// readEPSS reads the scores of FIRST: a comment with the date, a header, and one
// hole on each line. The file may be compressed with gzip.
func readEPSS(r io.Reader) (map[uint64]float32, string, error) {
	br := bufio.NewReader(r)
	if magic, err := br.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		z, err := gzip.NewReader(br)
		if err != nil {
			return nil, "", fmt.Errorf("the scores of exploitation: %w", err)
		}
		defer z.Close()
		br = bufio.NewReader(io.LimitReader(z, maxUnpacked))
	}
	out := map[uint64]float32{}
	date := ""
	sc := bufio.NewScanner(br)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") {
			if _, v, ok := strings.Cut(line, "score_date:"); ok && len(v) >= 10 {
				date = v[:10]
			}
			continue
		}
		cve, rest, ok := strings.Cut(line, ",")
		k, is := key(cve)
		if !ok || !is {
			continue // the header
		}
		v, _, _ := strings.Cut(rest, ",")
		p, err := strconv.ParseFloat(v, 32)
		if err != nil || p < 0 || p > 1 {
			continue
		}
		out[k] = float32(p)
	}
	if err := sc.Err(); err != nil {
		return nil, "", fmt.Errorf("the scores of exploitation: %w", err)
	}
	if len(out) == 0 {
		return nil, "", errors.New("the scores of exploitation name no hole")
	}
	return out, date, nil
}

// Urgency says how soon a hole should be closed.
type Urgency int

// From the most patient to the most urgent.
const (
	Low Urgency = iota + 1
	Planned
	Soon
	Now
)

// Rank decides it from what is known. score is the CVSS base score, 0 when
// nobody has given one; that is common for distributions, and no reason to wait.
func Rank(score float64, e Entry) Urgency {
	switch {
	case e.Exploited || e.EPSS >= 0.5 && (score == 0 || score >= 7):
		return Now
	case e.EPSS >= 0.1 || score >= 9:
		return Soon
	case score == 0 || score >= 4:
		return Planned
	}
	return Low
}
