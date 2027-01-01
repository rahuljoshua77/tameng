// Package edge hands the blocked addresses to a service in front of Tameng, so
// that whoever is blocked does not even reach the machine.
package edge

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/config"
)

const (
	pause   = 30 * time.Second // both services limit how often they are asked
	maxList = 10_000           // entries of one list, for both of them
)

// Hub feeds all connectors. A nil one does nothing.
type Hub struct {
	list   []connector
	client *http.Client
	now    func() time.Time

	mu      sync.Mutex
	trouble []string
	count   int
	when    time.Time
}

type connector struct {
	config.Connector
	sent string // what the service has, as one text
	have bool
}

// New returns nil when there is no connector.
func New(list []config.Connector) *Hub {
	if len(list) == 0 {
		return nil
	}
	h := &Hub{client: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("the service must not redirect") }}, now: time.Now, trouble: make([]string, len(list))}
	for _, c := range list {
		h.list = append(h.list, connector{Connector: c})
	}
	return h
}

// Run sends the addresses whenever they have changed.
func (h *Hub) Run(ctx context.Context, blocked func() []netip.Prefix) {
	if h == nil {
		return
	}
	t := time.NewTicker(pause)
	defer t.Stop()
	for {
		h.Send(ctx, blocked())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Send brings every service up to date once.
func (h *Hub) Send(ctx context.Context, list []netip.Prefix) {
	if len(list) > maxList {
		list = list[:maxList]
	}
	text := make([]string, len(list))
	for i, p := range list {
		text[i] = p.String()
	}
	all := strings.Join(text, "\n")
	for i := range h.list {
		c := &h.list[i]
		if c.have && c.sent == all {
			continue
		}
		var err error
		if c.Type == "cloudflare" {
			err = h.cloudflare(ctx, c, list)
		} else {
			err = h.aws(ctx, c, list)
		}
		h.mu.Lock()
		if err == nil {
			c.sent, c.have = all, true
			h.trouble[i], h.count, h.when = "", len(list), h.now()
		} else if ctx.Err() == nil {
			c.have = false // part of it may have arrived, so the old text says nothing
			if h.trouble[i] != err.Error() {
				slog.Error("the blocked addresses could not be handed over", "to", c.Type, "error", err)
			}
			h.trouble[i] = err.Error()
		}
		h.mu.Unlock()
	}
}

// State describes one connector for the dashboard.
type State struct {
	Name    string
	Entries int
	Changed time.Time
	Problem string
}

// States lists the connectors.
func (h *Hub) States() (out []State) {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.list {
		out = append(out, State{h.list[i].Type, h.count, h.when, h.trouble[i]})
	}
	return out
}

func (h *Hub) do(r *http.Request) ([]byte, error) {
	res, err := h.client.Do(r)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err
		}
		return nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return b, fmt.Errorf("the service answered %d: %s", res.StatusCode, why(b))
	}
	return b, nil
}

// why finds the reason in the error of either service.
func why(b []byte) string {
	var x struct {
		Errors  []struct{ Message string }
		Message string `json:"message"`
		Type    string `json:"__type"`
	}
	_ = json.Unmarshal(b, &x)
	if len(x.Errors) > 0 {
		return x.Errors[0].Message
	}
	return strings.TrimSpace(x.Type + " " + x.Message)
}

// cloudflare replaces the content of an account list. Rules that use the list are
// made once by hand.
func (h *Hub) cloudflare(ctx context.Context, c *connector, list []netip.Prefix) error {
	type item struct {
		IP      string `json:"ip"`
		Comment string `json:"comment"`
	}
	items := make([]item, len(list))
	for i, p := range list {
		items[i] = item{p.String(), "tameng"}
		if p.IsSingleIP() {
			items[i].IP = p.Addr().String()
		}
	}
	body, err := json.Marshal(items)
	if err != nil {
		return err
	}
	base := c.URL
	if base == "" {
		base = "https://api.cloudflare.com/client/v4"
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPut, base+"/accounts/"+c.Account+"/rules/lists/"+c.List+"/items", bytes.NewReader(body))
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+os.Getenv("TAMENG_CLOUDFLARE_TOKEN"))
	r.Header.Set("Content-Type", "application/json")
	b, err := h.do(r)
	if err != nil {
		return err
	}
	var x struct{ Success bool }
	if json.Unmarshal(b, &x) != nil || !x.Success {
		return errors.New("the service did not accept the list: " + why(b))
	}
	return nil
}

// aws updates one IP set for each family. The lock token makes sure that nobody
// else has changed the set since it was read.
func (h *Hub) aws(ctx context.Context, c *connector, list []netip.Prefix) error {
	for _, x := range []struct {
		set config.IPSet
		six bool
	}{{c.IPv4, false}, {c.IPv6, true}} {
		if x.set.ID == "" {
			continue
		}
		addresses := []string{}
		for _, p := range list {
			if p.Addr().Is6() == x.six {
				addresses = append(addresses, p.String())
			}
		}
		id := map[string]any{"Name": x.set.Name, "Id": x.set.ID, "Scope": c.Scope}
		b, err := h.waf(ctx, c, "GetIPSet", id)
		if err != nil {
			return err
		}
		var got struct {
			LockToken string
			IPSet     struct{ Addresses []string }
		}
		if json.Unmarshal(b, &got) != nil || got.LockToken == "" {
			return errors.New("the service did not describe the set")
		}
		slices.Sort(got.IPSet.Addresses)
		want := slices.Sorted(slices.Values(addresses))
		if slices.Equal(got.IPSet.Addresses, want) {
			continue
		}
		id["Addresses"], id["LockToken"] = addresses, got.LockToken
		if _, err := h.waf(ctx, c, "UpdateIPSet", id); err != nil {
			return err
		}
	}
	return nil
}

func (h *Hub) waf(ctx context.Context, c *connector, action string, in any) ([]byte, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	base := c.URL
	if base == "" {
		base = "https://wafv2." + c.Region + ".amazonaws.com"
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/x-amz-json-1.1")
	r.Header.Set("X-Amz-Target", "AWSWAF_20190729."+action)
	if t := os.Getenv("AWS_SESSION_TOKEN"); t != "" {
		r.Header.Set("X-Amz-Security-Token", t)
	}
	sign(r, body, os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"), c.Region, "wafv2", h.now())
	return h.do(r)
}

// sign adds an AWS Signature Version 4.
func sign(r *http.Request, body []byte, key, secret, region, service string, now time.Time) {
	stamp := now.UTC().Format("20060102T150405Z")
	r.Header.Set("X-Amz-Date", stamp)
	names := []string{"host"}
	values := map[string]string{"host": r.URL.Host}
	for k := range r.Header {
		n := strings.ToLower(k)
		names, values[n] = append(names, n), strings.TrimSpace(r.Header.Get(k))
	}
	slices.Sort(names)
	var heads strings.Builder
	for _, n := range names {
		heads.WriteString(n + ":" + values[n] + "\n")
	}
	hash := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	signed := strings.Join(names, ";")
	canonical := strings.Join([]string{r.Method, path, r.URL.Query().Encode(), heads.String(), signed, hash(body)}, "\n")
	scope := strings.Join([]string{stamp[:8], region, service, "aws4_request"}, "/")
	mac := func(k []byte, s string) []byte { m := hmac.New(sha256.New, k); m.Write([]byte(s)); return m.Sum(nil) }
	k := mac(mac(mac(mac([]byte("AWS4"+secret), stamp[:8]), region), service), "aws4_request")
	text := strings.Join([]string{"AWS4-HMAC-SHA256", stamp, scope, hash([]byte(canonical))}, "\n")
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+key+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(mac(k, text)))
}
