package intel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Opinion is what a reputation service says about one address, domain or file.
type Opinion struct {
	Provider string    `json:"provider"`
	Value    string    `json:"value"`
	Known    bool      `json:"known"`
	Score    int       `json:"score"`   // 0 harmless to 100 malicious, as the service sees it
	Summary  string    `json:"summary"` // in words
	Labels   []string  `json:"labels,omitempty"`
	Link     string    `json:"link,omitempty"`
	At       time.Time `json:"at"`
	Cached   bool      `json:"cached"`
	Error    string    `json:"error,omitempty"`
}

// Provider is a reputation service.
type Provider struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	About string   `json:"about"`
	URL   string   `json:"url"`
	Types []string `json:"types"`
	// PerMinute and PerDay keep to what the free plans allow.
	PerMinute int `json:"per_minute"`
	PerDay    int `json:"per_day"`
	ask       func(ctx context.Context, c *http.Client, base, key, kind, value string) (Opinion, error)
}

// Providers lists the reputation services.
var Providers = []Provider{
	{"crowdsec", "CrowdSec CTI", "What the members of the CrowdSec network have seen of an address.", "https://cti.api.crowdsec.net", []string{"ip"}, 5, 40, askCrowdSec},
	{"abuseipdb", "AbuseIPDB", "Reports about an address from the last 90 days.", "https://api.abuseipdb.com", []string{"ip"}, 30, 900, askAbuseIPDB},
	{"virustotal", "VirusTotal", "How many security products call something malicious.", "https://www.virustotal.com", []string{"ip", "domain", "hash"}, 4, 450, askVirusTotal},
}

// ProviderByID finds a service.
func ProviderByID(id string) *Provider {
	for i := range Providers {
		if Providers[i].ID == id {
			return &Providers[i]
		}
	}
	return nil
}

func (p *Provider) knows(kind string) bool {
	for _, t := range p.Types {
		if t == kind {
			return true
		}
	}
	return false
}

// budget keeps to the limits of a service, and to a pause that it asked for.
type budget struct {
	mu     sync.Mutex
	recent []time.Time
	pause  time.Time
}

var errBudget = errors.New("the limit of requests to this service is used up for now")

func (b *budget) take(now time.Time, perMinute, perDay int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Before(b.pause) {
		return fmt.Errorf("the service wanted a pause until %s", b.pause.UTC().Format("15:04 MST"))
	}
	for len(b.recent) > 0 && now.Sub(b.recent[0]) > 24*time.Hour {
		b.recent = b.recent[1:]
	}
	minute := 0
	for i := len(b.recent) - 1; i >= 0 && now.Sub(b.recent[i]) < time.Minute; i-- {
		minute++
	}
	if minute >= perMinute || len(b.recent) >= perDay {
		return errBudget
	}
	b.recent = append(b.recent, now)
	return nil
}

func (b *budget) failed(err error) {
	var l *Later
	if errors.As(err, &l) {
		b.mu.Lock()
		b.pause = time.Now().Add(l.Wait)
		b.mu.Unlock()
	}
}

// https://docs.crowdsec.net/u/cti_api/intro
func askCrowdSec(ctx context.Context, c *http.Client, base, key, _, value string) (o Opinion, err error) {
	r, err := request("GET", base+"/v2/smoke/"+url.PathEscape(value), nil)
	if err != nil {
		return o, err
	}
	r.Header.Set("x-api-key", key)
	var a struct {
		Reputation string `json:"reputation"`
		Confidence string `json:"confidence"`
		Noise      string `json:"background_noise"`
		Behaviors  []struct {
			Label string `json:"label"`
		} `json:"behaviors"`
		Class struct {
			Classifications []struct {
				Label string `json:"label"`
			} `json:"classifications"`
			FalsePositives []struct {
				Label string `json:"label"`
			} `json:"false_positives"`
		} `json:"classifications"`
		Scores struct {
			Overall struct {
				Total int `json:"total"`
			} `json:"overall"`
		} `json:"scores"`
	}
	o.Link = "https://app.crowdsec.net/cti/" + url.PathEscape(value)
	if err := answer(ctx, c, r, &a); errors.Is(err, errNotFound) {
		o.Summary = "not known to the network"
		return o, nil
	} else if err != nil {
		return o, err
	}
	o.Known, o.Score = true, a.Scores.Overall.Total*20 // 0 to 5
	for _, b := range a.Behaviors {
		o.Labels = append(o.Labels, clip(b.Label, 60))
	}
	for _, b := range a.Class.Classifications {
		o.Labels = append(o.Labels, clip(b.Label, 60))
	}
	o.Summary = strings.TrimSpace("reputation: " + clip(a.Reputation, 40) + ", confidence: " + clip(a.Confidence, 40))
	if len(a.Class.FalsePositives) > 0 {
		o.Score = 0
		o.Summary = "known as harmless: " + clip(a.Class.FalsePositives[0].Label, 80)
	}
	return o, nil
}

// https://docs.abuseipdb.com/#check-endpoint
func askAbuseIPDB(ctx context.Context, c *http.Client, base, key, _, value string) (o Opinion, err error) {
	r, err := request("GET", base+"/api/v2/check?maxAgeInDays=90&ipAddress="+url.QueryEscape(value), nil)
	if err != nil {
		return o, err
	}
	r.Header.Set("Key", key)
	var a struct {
		Data struct {
			Score    int    `json:"abuseConfidenceScore"`
			Reports  int    `json:"totalReports"`
			Reporter int    `json:"numDistinctUsers"`
			Usage    string `json:"usageType"`
			ISP      string `json:"isp"`
			Country  string `json:"countryCode"`
			White    *bool  `json:"isWhitelisted"`
			Tor      bool   `json:"isTor"`
		} `json:"data"`
	}
	if err := answer(ctx, c, r, &a); err != nil {
		return o, err
	}
	d := a.Data
	o.Known, o.Score, o.Link = d.Reports > 0, d.Score, "https://www.abuseipdb.com/check/"+url.PathEscape(value)
	o.Summary = fmt.Sprintf("%d reports from %d people in 90 days", d.Reports, d.Reporter)
	for _, l := range []string{d.Usage, d.ISP, d.Country} {
		if l != "" {
			o.Labels = append(o.Labels, clip(l, 60))
		}
	}
	if d.Tor {
		o.Labels = append(o.Labels, "Tor exit")
	}
	if d.White != nil && *d.White {
		o.Score, o.Summary = 0, "on the list of harmless addresses; "+o.Summary
	}
	return o, nil
}

// https://docs.virustotal.com/reference/overview
func askVirusTotal(ctx context.Context, c *http.Client, base, key, kind, value string) (o Opinion, err error) {
	path := map[string]string{"ip": "ip_addresses", "domain": "domains", "hash": "files"}[kind]
	r, err := request("GET", base+"/api/v3/"+path+"/"+url.PathEscape(value), nil)
	if err != nil {
		return o, err
	}
	r.Header.Set("x-apikey", key)
	o.Link = "https://www.virustotal.com/gui/" + map[string]string{"ip": "ip-address", "domain": "domain", "hash": "file"}[kind] + "/" + url.PathEscape(value)
	var a struct {
		Data struct {
			Attributes struct {
				Stats map[string]int `json:"last_analysis_stats"`
				Name  string         `json:"meaningful_name"`
				Tags  []string       `json:"tags"`
				Owner string         `json:"as_owner"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := answer(ctx, c, r, &a); errors.Is(err, errNotFound) {
		o.Summary = "never seen"
		return o, nil
	} else if err != nil {
		return o, err
	}
	s, total := a.Data.Attributes.Stats, 0
	for _, n := range s {
		total += n
	}
	bad := s["malicious"] + s["suspicious"]
	o.Known = total > 0
	o.Summary = fmt.Sprintf("%d of %d products call it malicious or suspicious", bad, total)
	// A handful of products is already a lot; one alone is often a mistake.
	o.Score = min(100, max(0, bad-1)*12)
	for _, l := range append([]string{a.Data.Attributes.Name, a.Data.Attributes.Owner}, a.Data.Attributes.Tags...) {
		if l != "" && len(o.Labels) < 8 {
			o.Labels = append(o.Labels, clip(l, 60))
		}
	}
	return o, nil
}

func pack(o Opinion) string {
	b, _ := json.Marshal(o)
	return string(b)
}
