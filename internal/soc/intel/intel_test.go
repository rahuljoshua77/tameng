package intel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

var (
	ctx  = context.Background()
	here = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
)

func TestClassify(t *testing.T) {
	for in, want := range map[string]string{
		"8.8.4.4": "ip 8.8.4.4", " 8.8.4[.]4 ": "ip 8.8.4.4", "::ffff:8.8.4.4": "ip 8.8.4.4", "8.8.4.4:443": "ip 8.8.4.4", "8.8.4.0/24": "network 8.8.4.0/24", "8.8.4.9/24": "network 8.8.4.0/24", "8.8.4.9/32": "ip 8.8.4.9",
		"2001:4860::1": "ip 2001:4860::1", "Bad.Example.COM.": "domain bad.example.com", "hxxp://Bad.example.com/a?b=1#c": "url http://bad.example.com/a?b=1",
		"D41D8CD98F00B204E9800998ECF8427E": "hash d41d8cd98f00b204e9800998ecf8427e",
		"10.0.0.1":                         "", "10.0.0.0/8": "", "0.0.0.0/0": "", "127.0.0.1": "", "100.64.0.1": "", "1.0.0.0/4": "", "fe80::1": "", "hello world": "", "": "", "localhost": "", "::/0": "",
	} {
		k, v, ok := Classify(in)
		got := strings.TrimSpace(k + " " + v)
		if !ok {
			got = ""
		}
		if got != want {
			t.Errorf("%q: %q instead of %q", in, got, want)
		}
	}
}

func TestIndex(t *testing.T) {
	x, err := NewIndex(func(do func(store.Indicator)) error {
		for _, v := range []string{"8.8.4.4", "8.8.0.0/16", "8.8.4.0/24", "2001:4860::/32", "bad.example.com", "http://bad.example.net/x", "d41d8cd98f00b204e9800998ecf8427e"} {
			k, v, _ := Classify(v)
			do(store.Indicator{Type: k, Value: v, Feed: "f", Confidence: 50})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(x.IP("8.8.4.4")); n != 3 {
		t.Errorf("%d matches instead of 3", n)
	}
	if len(x.IP("8.9.4.4")) != 0 || len(x.IP("2001:4860::5")) != 1 || len(x.IP("nonsense")) != 0 {
		t.Error("networks")
	}
	if len(x.Domain("a.b.Bad.Example.com:443")) != 1 || len(x.Domain("notbad.example.com")) != 0 || len(x.Domain("com")) != 0 {
		t.Error("domains")
	}
	if len(x.URL("http://BAD.example.net/x#y")) != 1 || len(x.Hash("D41D8CD98F00B204E9800998ECF8427E")) != 1 {
		t.Error("URLs and hashes")
	}
	var none *Index
	if none.IP("8.8.4.4") != nil || none.Size() != 0 {
		t.Error("an empty index must answer")
	}
}

// Answers in the shape that the services document.
var answers = map[string]struct {
	path, body string
	check      func(*http.Request, string) bool
	want       int
}{
	"plain":   {"/list", "# comment\n8.8.4.4 # seen today\n8.8.8.0/24 ; SBL1\n0.0.0.0 bad.example.com\n10.0.0.1\n\n", nil, 3},
	"csv":     {"/list.csv", "# first,ip\n\"2026-12-01\",\"8.8.4.4\",\"443\"\n\"2026-12-01\",\"8.8.4.5\",\"443\"\n", nil, 2},
	"urlhaus": {"/v1/urls/recent/", `{"query_status":"ok","urls":[{"id":"1","urlhaus_reference":"https://urlhaus.abuse.ch/url/1/","url":"http://bad.example.com/a.exe","url_status":"online","date_added":"2026-12-01 10:00:00 UTC","threat":"malware_download","tags":["elf"]}]}`, func(r *http.Request, _ string) bool { return r.Header.Get("Auth-Key") == "secret" }, 1},
	"threatfox": {"/api/v1/", `{"query_status":"ok","data":[{"id":"41","ioc":"8.8.4.4:443","threat_type":"botnet_cc","ioc_type":"ip:port","malware_printable":"Example","confidence_level":75,"first_seen":"2026-12-01 10:00:00 UTC","last_seen":null},{"id":"42","ioc":"d41d8cd98f00b204e9800998ecf8427e","confidence_level":100}]}`, func(r *http.Request, b string) bool {
		return r.Method == "POST" && r.Header.Get("Auth-Key") == "secret" && strings.Contains(b, "get_iocs")
	}, 2},
	"abuseipdb": {"/api/v2/blacklist", `{"meta":{"generatedAt":"2026-12-01T00:00:00+00:00"},"data":[{"ipAddress":"8.8.4.4","countryCode":"US","abuseConfidenceScore":100,"lastReportedAt":"2026-12-01T00:00:00+00:00"}]}`, func(r *http.Request, _ string) bool { return r.Header.Get("Key") == "secret" }, 1},
	"otx":       {"/api/v1/pulses/subscribed", `{"count":1,"next":null,"results":[{"id":"5f","name":"Campaign","indicators":[{"id":1,"indicator":"bad.example.com","type":"domain","created":"2026-12-01T00:00:00","is_active":1},{"id":2,"indicator":"8.8.4.4","type":"IPv4","is_active":0}]}]}`, func(r *http.Request, _ string) bool { return r.Header.Get("X-OTX-API-KEY") == "secret" }, 1},
	"misp": {"/attributes/restSearch", `{"response":{"Attribute":[{"id":"1","type":"ip-dst|port","value":"8.8.4.4|443","timestamp":"1764547200","Event":{"id":"7","info":"Case"}},{"type":"filename|sha256","value":"a.exe|e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","timestamp":"1764547200","Event":{"id":"7","info":"Case"}}]}}`, func(r *http.Request, b string) bool {
		return r.Header.Get("Authorization") == "secret" && strings.Contains(b, `"to_ids":true`)
	}, 2},
	"taxii": {"/objects/", `{"more":false,"objects":[{"type":"indicator","name":"x","pattern_type":"stix","pattern":"[ipv4-addr:value = '8.8.4.4']","valid_from":"2026-01-01T00:00:00Z","confidence":80},{"type":"indicator","pattern_type":"stix","pattern":"[ipv4-addr:value = '8.8.4.5' AND url:value = 'http://a.example.com/']"},{"type":"malware","name":"y"}]}`, func(r *http.Request, _ string) bool {
		return strings.HasPrefix(r.Header.Get("Accept"), "application/taxii+json") && r.Header.Get("Authorization") == "Bearer secret"
	}, 1},
	"stix": {"/bundle.json", `{"type":"bundle","id":"bundle--1","objects":[{"type":"indicator","name":"x","pattern_type":"stix","pattern":"[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'] OR [domain-name:value = 'bad.example.com']"},{"type":"indicator","pattern_type":"stix","revoked":true,"pattern":"[ipv4-addr:value = '8.8.4.4']"}]}`, nil, 2},
}

func TestFeeds(t *testing.T) {
	for _, k := range Kinds {
		a, ok := answers[k.ID]
		if !ok {
			t.Errorf("%s has no test", k.ID)
			continue
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			if r.URL.Path != a.path || (a.check != nil && !a.check(r, string(b))) {
				w.WriteHeader(401)
				return
			}
			_, _ = io.WriteString(w, a.body)
		}))
		u := srv.URL + a.path
		if k.ID == "misp" || k.ID == "taxii" {
			u = srv.URL
		}
		got, err := Fetch(ctx, Client(here, 5*time.Second), store.Feed{Kind: k.ID, URL: u, Confidence: 60, Lifetime: 3600}, "secret")
		list := got.List
		if err != nil || len(list) != a.want {
			t.Errorf("%s: %d indicators instead of %d, %v", k.ID, len(list), a.want, err)
		}
		for _, i := range list {
			if i.Confidence < 1 || i.Expires.Before(time.Now()) || i.FirstSeen.IsZero() {
				t.Errorf("%s: %+v", k.ID, i)
			}
		}
		if a.check != nil {
			if _, err := Fetch(ctx, Client(here, 5*time.Second), store.Feed{Kind: k.ID, URL: u, Confidence: 60}, "wrong"); err == nil || strings.Contains(err.Error(), "wrong") {
				t.Errorf("%s: with a wrong key: %v", k.ID, err)
			}
		}
		srv.Close()
	}
}

func TestOwnNetworkIsRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "8.8.4.4") }))
	defer srv.Close()
	for _, u := range []string{srv.URL, strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), "http://169.254.169.254/latest/meta-data/", "http://[::1]:80/", "http://10.0.0.1/", "http://0.0.0.0/"} {
		if _, err := Fetch(ctx, Client(nil, 2*time.Second), store.Feed{Kind: "plain", URL: u, Confidence: 50}, ""); !errors.Is(err, ErrPrivate) {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{"file:///etc/passwd", "gopher://a.example.com/", "https://user:pass@a.example.com/", "/x"} {
		if CheckURL(u) == nil {
			t.Errorf("%s was accepted", u)
		}
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "http://localhost:1/", 302) }))
	defer other.Close()
	if _, err := Fetch(ctx, Client(here, 2*time.Second), store.Feed{Kind: "plain", URL: other.URL, Confidence: 50}, "secret"); err == nil {
		t.Error("the redirect would have handed over the secret")
	}
}

func manager(t *testing.T, keys func(string) (string, string)) (*Manager, *store.Store) {
	st, err := store.Open(t.TempDir(), bytes.Repeat([]byte("k"), 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return NewManager(st, here, keys), st
}

func TestSync(t *testing.T) {
	body, status, asked := "8.8.4.4\n8.8.4.5\n", 200, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if r.Header.Get("If-None-Match") == `"1"` {
			w.WriteHeader(304)
			return
		}
		w.Header().Set("ETag", `"1"`)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	m, st := manager(t, nil)
	id, err := st.SaveFeed(ctx, store.Feed{Name: "a", Kind: "plain", URL: srv.URL, Enabled: true, Every: 3600, Confidence: 50, Lifetime: 7200})
	if err != nil {
		t.Fatal(err)
	}
	m.round(ctx)
	if m.Index().Size() != 2 {
		t.Fatalf("%d indicators", m.Index().Size())
	}
	m.round(ctx)
	if asked != 1 {
		t.Errorf("asked %d times within the interval", asked)
	}
	if n, err := m.SyncNow(ctx, id); err != nil || n != 2 || asked != 2 {
		t.Errorf("unchanged feed: %d %v", n, err)
	}
	f, _ := st.Feed(ctx, id)
	f.ETag, f.Enabled = "", true
	if _, err := st.SaveFeed(ctx, f); err != nil { // forgets the ETag
		t.Fatal(err)
	}
	status = 500
	if _, err := m.SyncNow(ctx, id); err == nil {
		t.Error("a failure must be reported")
	}
	if f, _ = st.Feed(ctx, id); f.Failures != 1 || f.Error == "" || m.Index().Size() != 2 {
		t.Errorf("a failure must not lose what is known: %+v", f)
	}
	if due(f, time.Now()) || !due(f, time.Now().Add(3*time.Minute)) {
		t.Error("after a failure it is tried again soon")
	}
}

func TestLookups(t *testing.T) {
	asked := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/v2/smoke/") && r.Header.Get("x-api-key") == "k":
			asked["crowdsec"]++
			_, _ = io.WriteString(w, `{"ip":"8.8.4.4","reputation":"malicious","confidence":"high","behaviors":[{"name":"ssh:bruteforce","label":"SSH Bruteforce"}],"scores":{"overall":{"total":4}},"classifications":{"false_positives":[],"classifications":[]}}`)
		case strings.HasPrefix(r.URL.Path, "/api/v2/check") && r.Header.Get("Key") == "k":
			asked["abuseipdb"]++
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(429)
		case strings.HasPrefix(r.URL.Path, "/api/v3/ip_addresses/") && r.Header.Get("x-apikey") == "k":
			asked["virustotal"]++
			_, _ = io.WriteString(w, `{"data":{"attributes":{"last_analysis_stats":{"malicious":5,"suspicious":1,"harmless":60,"undetected":20},"as_owner":"EXAMPLE"}}}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	m, _ := manager(t, func(string) (string, string) { return "k", srv.URL })
	for range 2 {
		list, err := m.Ask(ctx, "8.8.4.4")
		if err != nil || len(list) != 3 {
			t.Fatalf("%+v %v", list, err)
		}
		b, _ := json.Marshal(list)
		if list[0].Score != 80 || list[1].Error == "" || list[2].Score != 60 {
			t.Errorf("%s", b)
		}
	}
	if asked["crowdsec"] != 1 || asked["virustotal"] != 1 || asked["abuseipdb"] != 1 {
		t.Errorf("answers must be remembered, and a pause must be kept: %v", asked)
	}
	if _, err := m.Ask(ctx, "10.0.0.1"); err == nil {
		t.Error("a private address was given away")
	}
	var b budget
	n := 0
	for i := range 100 {
		if b.take(time.Unix(int64(i), 0), 4, 6) == nil {
			n++
		}
	}
	if n != 6 {
		t.Errorf("%d requests were allowed", n)
	}
}
