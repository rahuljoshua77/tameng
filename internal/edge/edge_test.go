package edge

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/config"
)

// The example that AWS publishes for its signature.
func TestSignature(t *testing.T) {
	r, _ := http.NewRequest("GET", "https://example.amazonaws.com/", nil)
	sign(r, nil, "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "service", time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	const want = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := r.Header.Get("Authorization"); got != want {
		t.Errorf("\n%s\n%s", got, want)
	}
}

var list = []netip.Prefix{netip.MustParsePrefix("198.51.100.7/32"), netip.MustParsePrefix("2001:db8:1:2::/64")}

func TestCloudflare(t *testing.T) {
	t.Setenv("TAMENG_CLOUDFLARE_TOKEN", "fake-token")
	var got []map[string]string
	calls, fail := 0, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if fail {
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":1,"message":"no permission"}]}`))
			return
		}
		if r.Method != "PUT" || r.Header.Get("Authorization") != "Bearer fake-token" || !strings.HasSuffix(r.URL.Path, "/rules/lists/"+strings.Repeat("b", 32)+"/items") {
			t.Errorf("%s %s", r.Method, r.URL)
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"success":true,"result":{"operation_id":"x"}}`))
	}))
	defer srv.Close()
	h := New([]config.Connector{{Type: "cloudflare", Account: strings.Repeat("a", 32), List: strings.Repeat("b", 32), URL: srv.URL}})
	h.Send(context.Background(), list)
	h.Send(context.Background(), list) // unchanged
	if calls != 1 || len(got) != 2 || got[0]["ip"] != "198.51.100.7" || got[1]["ip"] != "2001:db8:1:2::/64" {
		t.Errorf("%d calls, %v", calls, got)
	}
	fail = true
	h.Send(context.Background(), nil)
	if s := h.States()[0]; !strings.Contains(s.Problem, "no permission") || s.Entries != 2 {
		t.Errorf("a refusal: %+v", s)
	}
	fail = false
	h.Send(context.Background(), nil) // tried again until it works, also with an empty list
	if s := h.States()[0]; s.Problem != "" || s.Entries != 0 || len(got) != 0 {
		t.Errorf("after the refusal: %+v %v", s, got)
	}
}

func TestAWS(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "fake")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "fake")
	sets := map[string][]string{"four": {"203.0.113.1/32"}, "six": {}}
	updates := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var in struct {
			Id, LockToken string
			Addresses     []string
		}
		_ = json.Unmarshal(b, &in)
		switch r.Header.Get("X-Amz-Target") {
		case "AWSWAF_20190729.GetIPSet":
			_ = json.NewEncoder(w).Encode(map[string]any{"LockToken": "lock-" + in.Id, "IPSet": map[string]any{"Addresses": sets[in.Id]}})
		case "AWSWAF_20190729.UpdateIPSet":
			updates++
			if in.LockToken != "lock-"+in.Id {
				t.Errorf("lock %q", in.LockToken)
			}
			sets[in.Id] = in.Addresses
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	h := New([]config.Connector{{Type: "aws-waf", Region: "eu-west-1", Scope: "REGIONAL", IPv4: config.IPSet{Name: "a", ID: "four"}, IPv6: config.IPSet{Name: "b", ID: "six"}, URL: srv.URL}})
	h.Send(context.Background(), list)
	if !slices.Equal(sets["four"], []string{"198.51.100.7/32"}) || !slices.Equal(sets["six"], []string{"2001:db8:1:2::/64"}) || updates != 2 {
		t.Errorf("%v after %d updates, %+v", sets, updates, h.States())
	}
	h.list[0].have = false // as after a restart
	h.Send(context.Background(), list)
	if updates != 2 {
		t.Error("a set that is right was written again")
	}
}
