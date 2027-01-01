package intel

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// Kind describes a type of feed for the dashboard and the documentation.
type Kind struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	URL    string `json:"url"`    // what to suggest
	Secret string `json:"secret"` // what the secret is, or empty
	About  string `json:"about"`
	read   func(context.Context, *http.Client, store.Feed, string) ([]found, string, error)
}

// found is an indicator before it is checked.
type found struct {
	value, about, link string
	confidence         int
	first, last, ends  time.Time
	pattern            bool // of STIX, that cannot be looked up
}

// Kinds lists the types of feeds.
var Kinds = []Kind{
	{"plain", "List of lines", "", "Authorization header, if needed", "One address, network, domain, URL or hash in each line. Text after # or ; is ignored. The format of most public blocklists.", plainFeed},
	{"csv", "CSV file", "", "Authorization header, if needed", "The first column that contains an indicator is used.", csvFeed},
	{"urlhaus", "URLhaus by abuse.ch", "https://urlhaus-api.abuse.ch/v1/urls/recent/", "Auth-Key", "Addresses that distribute malware.", urlhausFeed},
	{"threatfox", "ThreatFox by abuse.ch", "https://threatfox-api.abuse.ch/api/v1/", "Auth-Key", "Command servers and files of malware from the last seven days.", threatfoxFeed},
	{"abuseipdb", "AbuseIPDB blacklist", "https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=90", "API key", "Addresses that many people have reported.", abuseipdbFeed},
	{"otx", "AlienVault OTX", "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50", "OTX API key", "Indicators of the pulses that the account has subscribed to.", otxFeed},
	{"misp", "MISP", "https://misp.example.com", "Automation key", "Attributes that are marked for detection, from the last 30 days.", mispFeed},
	{"taxii", "TAXII 2.1 collection", "https://taxii.example.com/api1/collections/ID/", "user:password, or Bearer token", "STIX indicators, also from OpenCTI.", taxiiFeed},
	{"stix", "STIX 2.1 bundle", "", "Authorization header, if needed", "A JSON file with STIX indicators.", stixFeed},
}

func kindOf(id string) *Kind {
	for i := range Kinds {
		if Kinds[i].ID == id {
			return &Kinds[i]
		}
	}
	return nil
}

// Check refuses a feed that cannot work.
func Check(f store.Feed) error {
	if kindOf(f.Kind) == nil {
		return fmt.Errorf("there is no type of feed called %q", f.Kind)
	}
	if strings.TrimSpace(f.Name) == "" || len(f.Name) > 80 {
		return errors.New("a feed needs a name of up to 80 characters")
	}
	if f.Every < 300 || f.Every > 30*86400 {
		return errors.New("a feed is fetched every 5 minutes at most and every 30 days at least")
	}
	if f.Confidence < 1 || f.Confidence > 100 {
		return errors.New("the confidence is a number from 1 to 100")
	}
	if f.Lifetime < f.Every || f.Lifetime > 365*86400 {
		return errors.New("indicators must stay valid until the next synchronisation, and a year at most")
	}
	return CheckURL(f.URL)
}

// Answer is what a feed has delivered.
type Answer struct {
	List []store.Indicator
	ETag string
	Full bool   // everything, and not only what is new
	Note string // what was left out because it cannot be compared with anything
	Cut  error  // the feed has more than was read
}

// These feeds can say what is new since a time.
var incremental = map[string]bool{"otx": true, "taxii": true}

// cut says that a feed is longer than what was read. What was read counts.
type cut struct{ message string }

func (c *cut) Error() string { return c.message }

// maxFound is the number of indicators of one feed. Only a test changes it.
var maxFound = 1_000_000

// maxPages ends a server that offers one page after the other without end,
// also when the pages are empty.
const maxPages = 10_000

func tooMany(n int) error {
	return &cut{fmt.Sprintf("the feed is too long; only the first %d indicators were read. Choose a smaller collection, or fetch it more often", n)}
}

// Fetch reads a feed. The result is checked, brought into one form and free of
// duplicates. It returns errUnchanged when the server says so.
//
// Feeds that deliver what is new are read completely from time to time, before
// what they have said once gets too old: they do not repeat what is still valid.
func Fetch(ctx context.Context, c *http.Client, f store.Feed, secret string) (out Answer, err error) {
	k := kindOf(f.Kind)
	if k == nil {
		return out, fmt.Errorf("unknown type %q", f.Kind)
	}
	now := time.Now()
	life := time.Duration(f.Lifetime) * time.Second
	if out.Full = !incremental[f.Kind] || now.Sub(f.LastFull) > life/2; out.Full {
		f.LastOK = time.Time{}
	}
	raw, etag, err := k.read(ctx, c, f, secret)
	var part *cut
	if errors.As(err, &part) {
		out.Cut, out.Full = part, false
	} else if err != nil {
		return out, err
	}
	out.ETag = etag
	expires := now.Add(life)
	seen := map[string]bool{}
	refused, patterns := 0, 0
	for _, x := range raw {
		if x.pattern {
			patterns++
			continue
		}
		kind, value, ok := Classify(x.value)
		if !ok {
			refused++
			continue
		}
		if key := kind + "|" + value; seen[key] {
			continue
		} else {
			seen[key] = true
		}
		i := store.Indicator{Type: kind, Value: value, FeedID: f.ID, Confidence: f.Confidence, FirstSeen: x.first, LastSeen: x.last, Expires: expires, Ends: x.ends, About: clip(x.about, 200), Link: clip(x.link, 300)}
		if !x.ends.IsZero() && x.ends.Before(expires) {
			i.Expires = x.ends
		}
		if x.confidence > 0 {
			i.Confidence = min(x.confidence, 100)
		}
		if i.FirstSeen.IsZero() {
			i.FirstSeen = now
		}
		if i.LastSeen.IsZero() {
			i.LastSeen = now
		}
		if !strings.HasPrefix(i.Link, "https://") && !strings.HasPrefix(i.Link, "http://") {
			i.Link = ""
		}
		out.List = append(out.List, i)
	}
	if len(out.List) == 0 && refused > 0 {
		return out, fmt.Errorf("none of the %d entries is an indicator; is the type of the feed right?", refused)
	}
	var notes []string
	if refused > 0 {
		notes = append(notes, fmt.Sprintf("%d entries are not addresses, domains, URLs or checksums", refused))
	}
	if patterns > 0 {
		notes = append(notes, fmt.Sprintf("%d patterns compare more than one value, or other things than addresses, domains, URLs and files", patterns))
	}
	out.Note = strings.Join(notes, "; ")
	return out, nil
}

func clip(s string, n int) string {
	if s = strings.ToValidUTF8(strings.Join(strings.Fields(s), " "), "?"); len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}

func request(method, u string, body io.Reader) (*http.Request, error) {
	r, err := http.NewRequest(method, u, body)
	if err != nil {
		return nil, errors.New("the address is not valid")
	}
	return r, nil
}

func simple(ctx context.Context, c *http.Client, f store.Feed, secret string) ([]byte, string, error) {
	r, err := request("GET", f.URL, nil)
	if err != nil {
		return nil, "", err
	}
	if secret != "" {
		r.Header.Set("Authorization", secret)
	}
	if f.ETag != "" {
		r.Header.Set("If-None-Match", f.ETag)
	}
	b, h, err := get(ctx, c, r)
	return b, h.Get("ETag"), err
}

func plainFeed(ctx context.Context, c *http.Client, f store.Feed, secret string) ([]found, string, error) {
	b, etag, err := simple(ctx, c, f, secret)
	if err != nil {
		return nil, "", err
	}
	var out []found
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		line, about, _ := strings.Cut(sc.Text(), "#")
		if v, note, ok := strings.Cut(line, ";"); ok {
			line, about = v, note
		}
		if fs := strings.Fields(line); len(fs) > 0 {
			v := fs[0]
			if len(fs) > 1 && (v == "0.0.0.0" || v == "127.0.0.1") {
				v = fs[1] // the format of a hosts file
			}
			out = append(out, found{value: v, about: strings.TrimSpace(about)})
		}
	}
	return out, etag, sc.Err()
}

func csvFeed(ctx context.Context, c *http.Client, f store.Feed, secret string) ([]found, string, error) {
	b, etag, err := simple(ctx, c, f, secret)
	if err != nil {
		return nil, "", err
	}
	r := csv.NewReader(bytes.NewReader(b))
	r.Comment, r.FieldsPerRecord, r.LazyQuotes, r.TrimLeadingSpace = '#', -1, true, true
	var out []found
	for {
		rec, err := r.Read()
		if err == io.EOF {
			return out, etag, nil
		}
		if err != nil {
			return nil, "", err
		}
		for _, v := range rec {
			if _, _, ok := Classify(v); ok {
				out = append(out, found{value: v})
				break
			}
		}
	}
}

func answer(ctx context.Context, c *http.Client, r *http.Request, into any) error {
	r.Header.Set("Accept", "application/json")
	b, _, err := get(ctx, c, r)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, into); err != nil {
		return errors.New("the answer is not the expected JSON")
	}
	return nil
}

func day(s string) time.Time {
	for _, l := range []string{time.RFC3339Nano, "2006-01-02 15:04:05 UTC", "2006-01-02 15:04:05", "2006-01-02T15:04:05.999999", "2006-01-02"} {
		if t, err := time.Parse(l, strings.TrimSpace(s)); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// https://urlhaus.abuse.ch/api/
func urlhausFeed(ctx context.Context, c *http.Client, f store.Feed, secret string) ([]found, string, error) {
	r, err := request("GET", f.URL, nil)
	if err != nil {
		return nil, "", err
	}
	r.Header.Set("Auth-Key", secret)
	var a struct {
		Status string `json:"query_status"`
		URLs   []struct {
			URL       string   `json:"url"`
			Status    string   `json:"url_status"`
			Added     string   `json:"date_added"`
			Threat    string   `json:"threat"`
			Tags      []string `json:"tags"`
			Reference string   `json:"urlhaus_reference"`
		} `json:"urls"`
	}
	if err := answer(ctx, c, r, &a); err != nil {
		return nil, "", err
	}
	if a.Status != "ok" {
		return nil, "", fmt.Errorf("the service says %q", clip(a.Status, 80))
	}
	var out []found
	for _, u := range a.URLs {
		out = append(out, found{value: u.URL, about: strings.TrimSpace(u.Threat + " " + strings.Join(u.Tags, " ")), link: u.Reference, first: day(u.Added)})
	}
	return out, "", nil
}

// https://threatfox.abuse.ch/api/
func threatfoxFeed(ctx context.Context, c *http.Client, f store.Feed, secret string) ([]found, string, error) {
	r, err := request("POST", f.URL, strings.NewReader(`{"query":"get_iocs","days":7}`))
	if err != nil {
		return nil, "", err
	}
	r.Header.Set("Auth-Key", secret)
	r.Header.Set("Content-Type", "application/json")
	var a struct {
		Status string          `json:"query_status"`
		Data   json.RawMessage `json:"data"`
	}
	if err := answer(ctx, c, r, &a); err != nil {
		return nil, "", err
	}
	if a.Status == "no_result" {
		return nil, "", nil
	}
	if a.Status != "ok" {
		return nil, "", fmt.Errorf("the service says %q", clip(a.Status, 80))
	}
	var list []struct {
		ID         json.Number `json:"id"`
		IOC        string      `json:"ioc"`
		Threat     string      `json:"threat_type"`
		Malware    string      `json:"malware_printable"`
		Confidence int         `json:"confidence_level"`
		First      string      `json:"first_seen"`
		Last       string      `json:"last_seen"`
	}
	if err := json.Unmarshal(a.Data, &list); err != nil {
		return nil, "", errors.New("the answer is not the expected JSON")
	}
	var out []found
	for _, x := range list {
		out = append(out, found{value: x.IOC, about: strings.TrimSpace(x.Malware + " " + x.Threat), link: "https://threatfox.abuse.ch/ioc/" + url.PathEscape(x.ID.String()) + "/", confidence: x.Confidence, first: day(x.First), last: day(x.Last)})
	}
	return out, "", nil
}

// https://docs.abuseipdb.com/#blacklist-endpoint
func abuseipdbFeed(ctx context.Context, c *http.Client, f store.Feed, secret string) ([]found, string, error) {
	r, err := request("GET", f.URL, nil)
	if err != nil {
		return nil, "", err
	}
	r.Header.Set("Key", secret)
	var a struct {
		Data []struct {
			IP    string `json:"ipAddress"`
			Score int    `json:"abuseConfidenceScore"`
			Last  string `json:"lastReportedAt"`
		} `json:"data"`
	}
	if err := answer(ctx, c, r, &a); err != nil {
		return nil, "", err
	}
	var out []found
	for _, x := range a.Data {
		out = append(out, found{value: x.IP, about: "reported to AbuseIPDB", link: "https://www.abuseipdb.com/check/" + url.PathEscape(x.IP), confidence: x.Score, last: day(x.Last)})
	}
	return out, "", nil
}

// https://otx.alienvault.com/api
func otxFeed(ctx context.Context, c *http.Client, f store.Feed, secret string) ([]found, string, error) {
	base, err := url.Parse(f.URL)
	if err != nil {
		return nil, "", errors.New("the address is not valid")
	}
	q := base.Query()
	if !f.LastOK.IsZero() {
		// Changes since the last time, with a day of overlap.
		q.Set("modified_since", f.LastOK.Add(-24*time.Hour).UTC().Format("2006-01-02T15:04:05"))
	}
	base.RawQuery = q.Encode()
	next := base.String()
	var out []found
	for page := 0; next != ""; page++ {
		if len(out) > maxFound || page >= maxPages {
			return out, "", tooMany(len(out))
		}
		r, err := request("GET", next, nil)
		if err != nil {
			return nil, "", err
		}
		r.Header.Set("X-OTX-API-KEY", secret)
		var a struct {
			Next    string `json:"next"`
			Results []struct {
				ID         string `json:"id"`
				Name       string `json:"name"`
				Indicators []struct {
					Indicator string `json:"indicator"`
					Created   string `json:"created"`
					Active    any    `json:"is_active"`
				} `json:"indicators"`
			} `json:"results"`
		}
		if err := answer(ctx, c, r, &a); err != nil {
			return nil, "", err
		}
		for _, p := range a.Results {
			for _, i := range p.Indicators {
				if n, ok := i.Active.(float64); ok && n == 0 {
					continue
				}
				out = append(out, found{value: i.Indicator, about: p.Name, link: "https://otx.alienvault.com/pulse/" + url.PathEscape(p.ID), first: day(i.Created)})
			}
		}
		if next = a.Next; next != "" {
			if u, err := url.Parse(next); err != nil || u.Host != base.Host || u.Scheme != base.Scheme {
				return nil, "", errors.New("the next page is on another host")
			}
		}
	}
	return out, "", nil
}

// https://www.misp-project.org/openapi/ (restSearch for attributes)
func mispFeed(ctx context.Context, c *http.Client, f store.Feed, secret string) ([]found, string, error) {
	var out []found
	const size = 5000
	for page := 1; ; page++ {
		if len(out) > maxFound {
			return out, "", tooMany(len(out))
		}
		body, _ := json.Marshal(map[string]any{"returnFormat": "json", "to_ids": true, "published": true, "deleted": false, "last": "30d", "enforceWarninglist": true, "limit": size, "page": page,
			"type": []string{"ip-src", "ip-dst", "ip-dst|port", "ip-src|port", "domain", "hostname", "domain|ip", "url", "md5", "sha1", "sha256", "filename|sha256", "filename|md5", "filename|sha1"}})
		r, err := request("POST", strings.TrimRight(f.URL, "/")+"/attributes/restSearch", bytes.NewReader(body))
		if err != nil {
			return nil, "", err
		}
		r.Header.Set("Authorization", secret)
		r.Header.Set("Content-Type", "application/json")
		var a struct {
			Response struct {
				Attribute []struct {
					Type    string `json:"type"`
					Value   string `json:"value"`
					Comment string `json:"comment"`
					Time    string `json:"timestamp"`
					Event   struct {
						ID   string `json:"id"`
						Info string `json:"info"`
					} `json:"Event"`
				} `json:"Attribute"`
			} `json:"response"`
		}
		if err := answer(ctx, c, r, &a); err != nil {
			return nil, "", err
		}
		for _, x := range a.Response.Attribute {
			v := x.Value
			if l, r, ok := strings.Cut(v, "|"); ok { // two values in one
				if v = l; strings.HasPrefix(x.Type, "filename|") {
					v = r
				}
			}
			o := found{value: v, about: x.Event.Info}
			if x.Event.ID != "" {
				o.link = strings.TrimRight(f.URL, "/") + "/events/view/" + url.PathEscape(x.Event.ID)
			}
			if n, err := time.ParseDuration(x.Time + "s"); err == nil {
				o.last = time.Unix(0, 0).Add(n).UTC()
			}
			out = append(out, o)
		}
		if len(a.Response.Attribute) < size {
			break
		}
	}
	return out, "", nil
}

type stixObject struct {
	Type        string   `json:"type"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Pattern     string   `json:"pattern"`
	PatternType string   `json:"pattern_type"`
	ValidFrom   string   `json:"valid_from"`
	ValidUntil  string   `json:"valid_until"`
	Confidence  int      `json:"confidence"`
	Revoked     bool     `json:"revoked"`
	Labels      []string `json:"labels"`
}

// Only comparisons with one value can be looked up. A pattern that joins
// several with AND, or that excludes something, says something else than each of
// them alone. Those words count only outside of the quoted values.
var (
	reStix       = regexp.MustCompile(`(?:ipv4-addr|ipv6-addr|domain-name|url):value\s*=\s*'((?:[^'\\]|\\.)*)'|file:hashes\.(?:'[\w-]+'|"[\w-]+"|\w+)\s*=\s*'([0-9A-Fa-f]+)'`)
	reStixText   = regexp.MustCompile(`'(?:[^'\\]|\\.)*'`)
	reStixJoin   = regexp.MustCompile(`(?i)\b(?:AND|FOLLOWEDBY|NOT|REPEATS)\b|!=|<>`)
	stixUnescape = strings.NewReplacer(`\\`, `\`, `\'`, `'`)
)

func fromStix(objects []stixObject) (out []found) {
	for _, o := range objects {
		if o.Type != "indicator" || o.Revoked {
			continue
		}
		until := day(o.ValidUntil)
		if !until.IsZero() && until.Before(time.Now()) {
			continue
		}
		var values [][]string
		if (o.PatternType == "" || o.PatternType == "stix") && !reStixJoin.MatchString(reStixText.ReplaceAllString(o.Pattern, "''")) {
			values = reStix.FindAllStringSubmatch(o.Pattern, 50)
		}
		if len(values) == 0 {
			out = append(out, found{pattern: true})
		}
		for _, m := range values {
			out = append(out, found{value: stixUnescape.Replace(m[1] + m[2]), about: o.Name, confidence: o.Confidence, first: day(o.ValidFrom), ends: until})
		}
	}
	return out
}

func stixFeed(ctx context.Context, c *http.Client, f store.Feed, secret string) ([]found, string, error) {
	b, etag, err := simple(ctx, c, f, secret)
	if err != nil {
		return nil, "", err
	}
	var a struct {
		Type    string       `json:"type"`
		Objects []stixObject `json:"objects"`
	}
	if err := json.Unmarshal(b, &a); err != nil || a.Type != "bundle" {
		return nil, "", errors.New("the answer is not a STIX bundle")
	}
	return fromStix(a.Objects), etag, nil
}

// https://docs.oasis-open.org/cti/taxii/v2.1/
func taxiiFeed(ctx context.Context, c *http.Client, f store.Feed, secret string) ([]found, string, error) {
	base := strings.TrimRight(f.URL, "/") + "/objects/"
	q := url.Values{"match[type]": {"indicator"}, "limit": {"1000"}}
	if !f.LastOK.IsZero() {
		q.Set("added_after", f.LastOK.Add(-24*time.Hour).UTC().Format("2006-01-02T15:04:05.000Z"))
	}
	var out []found
	for page := 0; ; page++ {
		if len(out) > maxFound || page >= maxPages {
			return out, "", tooMany(len(out))
		}
		r, err := request("GET", base+"?"+q.Encode(), nil)
		if err != nil {
			return nil, "", err
		}
		if user, pass, ok := strings.Cut(secret, ":"); ok {
			r.SetBasicAuth(user, pass)
		} else if secret != "" {
			r.Header.Set("Authorization", "Bearer "+strings.TrimPrefix(secret, "Bearer "))
		}
		r.Header.Set("Accept", "application/taxii+json;version=2.1")
		b, _, err := get(ctx, c, r)
		if err != nil {
			return nil, "", err
		}
		var a struct {
			More    bool         `json:"more"`
			Next    string       `json:"next"`
			Objects []stixObject `json:"objects"`
		}
		if err := json.Unmarshal(b, &a); err != nil {
			return nil, "", errors.New("the answer is not a TAXII envelope")
		}
		out = append(out, fromStix(a.Objects)...)
		if !a.More || a.Next == "" {
			break
		}
		q.Set("next", a.Next)
	}
	return out, "", nil
}
