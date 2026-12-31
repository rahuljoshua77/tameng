package intel

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

func stix(patterns ...string) string {
	var l []map[string]any
	for _, p := range patterns {
		l = append(l, map[string]any{"type": "indicator", "pattern_type": "stix", "pattern": p, "valid_from": "2026-01-01T00:00:00Z"})
	}
	b, _ := json.Marshal(map[string]any{"type": "bundle", "objects": l})
	return string(b)
}

func TestWhatAPatternSays(t *testing.T) {
	for pattern, want := range map[string]string{
		`[ipv4-addr:value = '203.0.113.9']`:                                                            "203.0.113.9",
		`[domain-name:value = 'a.example.com' OR domain-name:value = 'b.example.com']`:                 "a.example.com b.example.com",
		`[domain-name:value = 'a.example.com'] OR [ipv4-addr:value = '203.0.113.9']`:                   "a.example.com 203.0.113.9",
		`[url:value = 'http://a.example.com/?q=salt and pepper']`:                                      "http://a.example.com/?q=salt and pepper",
		`[url:value = 'http://a.example.com/it\'s?not=1']`:                                             "http://a.example.com/it's?not=1",
		`[ipv4-addr:value = '203.0.113.9' AND domain-name:value = 'a.example.com']`:                    "",
		`[ipv4-addr:value = '203.0.113.9'] FOLLOWEDBY [domain-name:value = 'a.example.com']`:           "",
		`[(ipv4-addr:value = '203.0.113.9') AND (network-traffic:dst_port = 443)]`:                     "",
		`[network-traffic:dst_port = 443 AND ipv4-addr:value = '203.0.113.9']`:                         "",
		`[NOT ipv4-addr:value = '203.0.113.9']`:                                                        "",
		`[ipv4-addr:value NOT = '203.0.113.9']`:                                                        "",
		`[ipv4-addr:value != '203.0.113.9' OR domain-name:value = 'a.example.com']`:                    "",
		`[email-message:subject = 'ipv4-addr:value']`:                                                  "",
		`[file:hashes.'SHA-256' = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef']`: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		`[file:hashes.MD5 = '0123456789abcdef0123456789abcdef' AND file:name = 'x']`:                   "",
	} {
		var a struct{ Objects []stixObject }
		_ = json.Unmarshal([]byte(stix(pattern)), &a)
		var got []string
		skipped := false
		for _, x := range fromStix(a.Objects) {
			if x.pattern {
				skipped = true
			} else {
				got = append(got, x.value)
			}
		}
		if strings.Join(got, " ") != want || skipped != (want == "") {
			t.Errorf("%s: %q, left out %v", pattern, got, skipped)
		}
	}
}

// What the feed says about the end of an indicator counts, also when nothing
// changes for a long time. What was left out is said.
func TestWhenAnIndicatorEnds(t *testing.T) {
	soon := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	b, _ := json.Marshal(map[string]any{"type": "bundle", "objects": []map[string]any{
		{"type": "indicator", "pattern": "[ipv4-addr:value = '8.8.4.4']", "valid_until": soon.Format(time.RFC3339)},
		{"type": "indicator", "pattern": "[ipv4-addr:value = '8.8.4.5']"},
		{"type": "indicator", "pattern": "[ipv4-addr:value = '8.8.4.6' AND ipv4-addr:value = '8.8.4.7']"},
	}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") != "" {
			w.WriteHeader(304)
			return
		}
		w.Header().Set("ETag", `"1"`)
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	m, st := manager(t, nil)
	id, err := st.SaveFeed(ctx, store.Feed{Name: "a", Kind: "stix", URL: srv.URL, Enabled: true, Every: 3600, Confidence: 50, Lifetime: 7 * 86400})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 { // the second time nothing has changed
		if _, err := m.SyncNow(ctx, id); err != nil {
			t.Fatal(err)
		}
		l, _, err := st.Indicators(ctx, "", "", id, store.Page{})
		if err != nil || len(l) != 2 {
			t.Fatalf("%+v %v", l, err)
		}
		for _, x := range l {
			if want := time.Until(x.Expires) < 2*time.Hour; want != (x.Value == "8.8.4.4") {
				t.Errorf("round %d: %s ends %s", i+1, x.Value, x.Expires)
			}
		}
	}
	if f, _ := st.Feed(ctx, id); !strings.HasPrefix(f.Note, "1 patterns compare more than one value") {
		t.Errorf("%q", f.Note)
	}
}

// An address that is gone from a list ends after its lifetime, also if the list
// does not change after that.
func TestWhatIsGoneFromAListEnds(t *testing.T) {
	body, etag := "8.8.4.4\n8.8.4.5\n", `"1"`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(304)
			return
		}
		w.Header().Set("ETag", etag)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	m, st := manager(t, nil)
	id, err := st.SaveFeed(ctx, store.Feed{Name: "a", Kind: "plain", URL: srv.URL, Enabled: true, Every: 3600, Confidence: 50, Lifetime: 7200})
	if err != nil {
		t.Fatal(err)
	}
	ends := map[string]time.Time{}
	sync := func() {
		t.Helper()
		if _, err := m.SyncNow(ctx, id); err != nil {
			t.Fatal(err)
		}
		l, _, _ := st.Indicators(ctx, "", "", id, store.Page{})
		for _, x := range l {
			ends[x.Value] = x.Expires
		}
		time.Sleep(5 * time.Millisecond)
	}
	sync()
	body, etag = "8.8.4.4\n", `"2"`
	sync()
	gone, there := ends["8.8.4.5"], ends["8.8.4.4"]
	sync() // 304
	if !ends["8.8.4.5"].Equal(gone) || !ends["8.8.4.4"].After(there) {
		t.Errorf("gone: %s, then %s; there: %s, then %s", gone, ends["8.8.4.5"], there, ends["8.8.4.4"])
	}
}

// Services that only say what is new never repeat what is still valid. It would
// end after its lifetime if everything was not read again from time to time.
func TestFeedsWithNewsAreReadCompletelySometimes(t *testing.T) {
	for _, kind := range []string{"otx", "taxii"} {
		var asked []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			since := r.URL.Query().Get("modified_since") + r.URL.Query().Get("added_after")
			asked = append(asked, since)
			old := since == ""
			switch {
			case kind == "otx" && old:
				_, _ = io.WriteString(w, `{"results":[{"id":"1","name":"p","indicators":[{"indicator":"8.8.4.4"}]}]}`)
			case kind == "otx":
				_, _ = io.WriteString(w, `{"results":[]}`)
			case old:
				_, _ = io.WriteString(w, stix("[ipv4-addr:value = '8.8.4.4']"))
			default:
				_, _ = io.WriteString(w, `{}`)
			}
		}))
		f := store.Feed{Kind: kind, URL: srv.URL + "/?limit=5", Confidence: 50, Lifetime: 14 * 86400}
		if kind == "taxii" {
			f.URL = srv.URL
		}
		for _, c := range []struct {
			ok, full time.Duration
			want     int
			complete bool
		}{{0, 0, 1, true}, {time.Hour, 6 * 24 * time.Hour, 0, false}, {time.Hour, 8 * 24 * time.Hour, 1, true}} {
			if f.LastOK, f.LastFull = (time.Time{}), (time.Time{}); c.ok > 0 {
				f.LastOK, f.LastFull = time.Now().Add(-c.ok), time.Now().Add(-c.full)
			}
			got, err := Fetch(ctx, Client(here, 5*time.Second), f, "k")
			if err != nil || len(got.List) != c.want || got.Full != c.complete {
				t.Errorf("%s, last complete answer %s ago: %d indicators, complete %v, %v (asked %q)", kind, c.full, len(got.List), got.Full, err, asked)
			}
		}
		srv.Close()
	}
}

// A feed that is too long is not taken for complete.
func TestAFeedThatIsTooLong(t *testing.T) {
	// A million indicators take a minute under the race detector, and the
	// check is the same with fewer: three pages of 20,000 pass the limit.
	const each = 20_000
	was := maxFound
	maxFound = 50_000
	t.Cleanup(func() { maxFound = was })
	page := 0
	srv := httptest.NewServer(nil)
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		page++
		var b strings.Builder
		for i := range each {
			fmt.Fprintf(&b, `{"indicator":"8.%d.%d.%d"},`, i>>16, i>>8&255, i&255)
		}
		fmt.Fprintf(w, `{"next":"%s/?page=%d","results":[{"id":"1","name":"p","indicators":[%s]}]}`, srv.URL, page, strings.TrimSuffix(b.String(), ","))
	})
	defer srv.Close()
	m, st := manager(t, nil)
	id, err := st.SaveFeed(ctx, store.Feed{Name: "a", Kind: "otx", URL: srv.URL + "/", Enabled: true, Every: 3600, Confidence: 50, Lifetime: 86400})
	if err != nil {
		t.Fatal(err)
	}
	n, err := m.SyncNow(ctx, id)
	f, _ := st.Feed(ctx, id)
	if err == nil || n != each || m.Index().Size() != each || !f.LastOK.IsZero() || !strings.Contains(f.Error, "too long") || page > 4 {
		t.Errorf("%d %v, index %d, %d pages, %+v", n, err, m.Index().Size(), page, f)
	}
}
