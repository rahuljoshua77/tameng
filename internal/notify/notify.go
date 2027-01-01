// Package notify tells other systems about incidents through a webhook. A
// message holds counts, templated routes and reasons, never evidence, addresses
// or anything else a visitor typed.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// Config of the webhook. URL and Secret come from the environment, because a
// chat webhook address is a credential in itself.
type Config struct {
	MinLevel     string `json:"min_level"`     // P1 to P4
	Format       string `json:"format"`        // json | slack
	DashboardURL string `json:"dashboard_url"` // linked from messages when set
	URL          string `json:"-"`
	Secret       string `json:"-"`
}

// Validate reports settings that would fail later.
func (c Config) Validate() error {
	if len(c.MinLevel) != 2 || c.MinLevel < "P1" || c.MinLevel > "P4" {
		return fmt.Errorf("notify.min_level must be P1, P2, P3 or P4, not %q", c.MinLevel)
	}
	if c.Format != "json" && c.Format != "slack" {
		return fmt.Errorf("notify.format must be json or slack, not %q", c.Format)
	}
	if c.URL != "" {
		if u, err := url.Parse(c.URL); err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
			return fmt.Errorf("TAMENG_WEBHOOK_URL is not a valid http(s) URL") // the value is secret
		}
	}
	return nil
}

// Event is one message.
type Event struct {
	Event      string    `json:"event"` // incident | rule_limited | test
	Time       time.Time `json:"time"`
	Text       string    `json:"text"`
	Incident   string    `json:"incident,omitempty"`
	Level      string    `json:"level,omitempty"`
	Priority   int       `json:"priority,omitempty"`
	Method     string    `json:"method,omitempty"`
	Succeeded  bool      `json:"succeeded,omitempty"`
	Requests   int       `json:"requests,omitempty"`
	Refused    int       `json:"refused,omitempty"`
	Routes     []string  `json:"routes,omitempty"`
	Why        []string  `json:"why,omitempty"`
	Rule       string    `json:"rule,omitempty"`
	URL        string    `json:"url,omitempty"`
	Suppressed int64     `json:"suppressed,omitempty"` // messages left out before this one
}

// Notifier sends in the background. A slow or dead receiver never delays a
// request; what cannot be sent is counted.
type Notifier struct {
	cfg     Config
	ch      chan Event
	client  *http.Client
	pause   time.Duration
	Sent    atomic.Int64
	Lost    atomic.Int64
	skipped atomic.Int64
}

// New returns nil when no URL is set; a nil Notifier ignores everything.
func New(cfg Config) *Notifier {
	if cfg.URL == "" {
		return nil
	}
	return &Notifier{cfg: cfg, ch: make(chan Event, 64), pause: time.Second,
		client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// Wants reports whether incidents of this level should be sent.
func (n *Notifier) Wants(level string) bool {
	return n != nil && level != "" && level <= n.cfg.MinLevel
}

// Add queues an event without waiting. When too many wait, the most urgent ones
// take the place of the oldest.
func (n *Notifier) Add(e Event) {
	if n == nil {
		return
	}
	select {
	case n.ch <- e:
		return
	default:
	}
	n.skipped.Add(1)
	n.Lost.Add(1)
	if e.Level != "P1" {
		return
	}
	select {
	case <-n.ch:
	default:
	}
	select {
	case n.ch <- e:
	default:
	}
}

// Run sends queued events until ctx ends, at most one every two seconds so that
// an attack does not flood a chat channel.
func (n *Notifier) Run(ctx context.Context) {
	if n == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-n.ch:
			e.Suppressed = n.skipped.Swap(0)
			if err := n.Send(ctx, e); err != nil {
				n.Lost.Add(1)
				slog.Warn("the webhook did not accept a message", "error", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * n.pause):
			}
		}
	}
}

var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// Send delivers one event, with two more attempts when the receiver has a
// temporary problem.
func (n *Notifier) Send(ctx context.Context, e Event) error {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if e.URL == "" {
		e.URL = n.cfg.DashboardURL
	}
	var body []byte
	if n.cfg.Format == "slack" {
		text := e.Text
		if len(e.Why) > 0 {
			text += "\n• " + strings.Join(e.Why, "\n• ")
		}
		// A text may name a route, which a visitor chose. Slack would read <!channel>
		// or <http://...|a link> in it.
		text = slackEscape.Replace(text)
		if e.URL != "" {
			text += "\n" + e.URL
		}
		if e.Suppressed > 0 {
			text += fmt.Sprintf("\n%d earlier messages were left out.", e.Suppressed)
		}
		body, _ = json.Marshal(map[string]string{"text": text})
	} else {
		body, _ = json.Marshal(e)
	}
	var err error
	for i := range 3 {
		if i > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(i*i) * n.pause):
			}
		}
		var again bool
		if again, err = n.post(ctx, body); err == nil {
			n.Sent.Add(1)
			return nil
		} else if !again {
			return err
		}
	}
	return err
}

func (n *Notifier) post(ctx context.Context, body []byte) (again bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("invalid webhook URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "tameng")
	if n.cfg.Secret != "" {
		stamp := fmt.Sprint(time.Now().Unix())
		m := hmac.New(sha256.New, []byte(n.cfg.Secret))
		m.Write([]byte(stamp + "."))
		m.Write(body)
		req.Header.Set("X-Tameng-Timestamp", stamp)
		req.Header.Set("X-Tameng-Signature", "sha256="+hex.EncodeToString(m.Sum(nil)))
	}
	resp, err := n.client.Do(req)
	if err != nil {
		// The error text of net/http repeats the URL, which is a secret.
		if ue, ok := err.(*url.Error); ok {
			err = ue.Err
		}
		return true, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode/100 == 2 {
		return false, nil
	}
	return resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests, fmt.Errorf("HTTP %d", resp.StatusCode)
}
