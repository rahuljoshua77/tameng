package enrich

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Geo knows the country of addresses, from a file that the operator provides.
// Tameng brings none along, because the good ones have a licence of their own.
type Geo struct{ list []zone }

type zone struct {
	from, to netip.Addr
	country  string
}

var reCountry = regexp.MustCompile(`^[A-Z]{2}$`)

// ReadGeo reads CSV lines "first address,last address,country", as DB-IP
// publishes them, or "network,country". Other columns are ignored.
func ReadGeo(in io.Reader) (*Geo, error) {
	r := csv.NewReader(in)
	r.FieldsPerRecord, r.Comment, r.ReuseRecord = -1, '#', true
	g := &Geo{}
	for line := 1; ; line++ {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(rec) < 2 {
			return nil, fmt.Errorf("line %d has only one column", line)
		}
		var z zone
		rest := rec[1:]
		if p, err := netip.ParsePrefix(strings.TrimSpace(rec[0])); err == nil {
			z.from, z.to = p.Masked().Addr(), last(p)
		} else if z.from, err = netip.ParseAddr(strings.TrimSpace(rec[0])); err == nil {
			if z.to, err = netip.ParseAddr(strings.TrimSpace(rec[1])); err != nil {
				return nil, fmt.Errorf("line %d: %w", line, err)
			}
			rest = rec[2:]
		} else if line == 1 {
			continue // names of the columns
		} else {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		for _, c := range rest {
			if c = strings.ToUpper(strings.TrimSpace(c)); reCountry.MatchString(c) {
				z.country = c
				break
			}
		}
		if z.country != "" && z.country != "ZZ" {
			g.list = append(g.list, z)
		}
	}
	if len(g.list) == 0 {
		return nil, errors.New("the file contains no countries")
	}
	slices.SortFunc(g.list, func(a, b zone) int { return a.from.Compare(b.from) })
	return g, nil
}

func last(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// Size is the number of ranges.
func (g *Geo) Size() int { return len(g.list) }

// Country returns the two letters of the country of an address, or nothing.
func (g *Geo) Country(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	i, found := slices.BinarySearchFunc(g.list, a, func(z zone, a netip.Addr) int { return z.from.Compare(a) })
	if !found {
		i--
	}
	if i < 0 || g.list[i].to.Less(a) || g.list[i].to.Is4() != a.Is4() {
		return ""
	}
	return g.list[i].country
}
