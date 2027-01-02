// Package ai talks to OpenRouter. Models give opinions about evidence; they are
// never given tools, never see raw traffic, and never act.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/heal"
)

// Config selects models and limits. Each role is a list: the first model is
// preferred and OpenRouter falls through to the next when it is unavailable.
type Config struct {
	Enabled        bool     `json:"enabled"`
	BaseURL        string   `json:"base_url"`
	Triage         []string `json:"triage"`
	Skeptic        []string `json:"skeptic"` // must be other vendors than triage
	Author         []string `json:"author"`
	DailyBudgetUSD float64  `json:"daily_budget_usd"` // 0 = spend nothing, so make no calls
	CallsPerMinute int      `json:"calls_per_minute"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	AuditMinutes   int      `json:"audit_minutes"` // how often quiet actors are reviewed; 0 = off
	AllowRetention bool     `json:"allow_retention"`
	APIKey         string   `json:"-"` // environment only
}

// Defaults fills empty settings.
func (c *Config) Defaults() {
	if c.BaseURL == "" {
		c.BaseURL = "https://openrouter.ai/api/v1"
	}
	if len(c.Triage) == 0 {
		c.Triage = []string{"anthropic/claude-haiku-5.5", "deepseek/deepseek-v4.1-flash-1214", "mistralai/mistral-5-flash"}
	}
	if len(c.Skeptic) == 0 {
		c.Skeptic = []string{"google/gemini-4-hydrogen", "qwen/qwen4-35b-a3b"}
	}
	if len(c.Author) == 0 {
		c.Author = []string{"anthropic/claude-sonnet-5.6", "openai/gpt-6.2-sol"}
	}
	if c.CallsPerMinute <= 0 {
		c.CallsPerMinute = 20
	}
	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = 45
	}
}

// Validate rejects a panel that is not independent: two models of one vendor
// tend to make the same mistake, and then agreement means nothing.
func (c *Config) Validate() error {
	// The key goes to this address with every call.
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Host == "" || u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname())) {
		return fmt.Errorf("ai.base_url %q must use https, except on this machine", c.BaseURL)
	}
	if c.DailyBudgetUSD < 0 {
		return errors.New("ai.daily_budget_usd must not be negative; 0 makes no calls")
	}
	if c.AuditMinutes < 0 {
		return errors.New("ai.audit_minutes must not be negative; 0 turns the audit off")
	}
	vendors := map[string]bool{}
	for _, m := range c.Triage {
		vendors[vendor(m)] = true
	}
	for _, m := range c.Skeptic {
		if vendors[vendor(m)] {
			return fmt.Errorf("ai.skeptic uses the same vendor as ai.triage: %s", m)
		}
	}
	return nil
}

func loopback(host string) bool {
	ip, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && ip.IsLoopback()
}

func vendor(model string) string {
	v, _, _ := strings.Cut(strings.TrimPrefix(model, "~"), "/")
	return v
}

// Client is an OpenRouter client with a circuit breaker and a spending cap.
type Client struct {
	cfg     Config
	http    *http.Client
	now     core.Clock
	Breaker *heal.Breaker

	mu     sync.Mutex
	day    string
	spent  float64
	calls  int
	recent []time.Time
}

// NewClient returns a client; it makes no request until used.
func NewClient(cfg Config, now core.Clock) *Client {
	return &Client{cfg: cfg, now: now,
		http:    &http.Client{Timeout: time.Duration(cfg.TimeoutSeconds) * time.Second},
		Breaker: heal.NewBreaker(now, 3, time.Minute, 5*time.Minute, 30*time.Minute)}
}

// Ready reports whether calls can be made at all.
func (c *Client) Ready() bool {
	return c != nil && c.cfg.Enabled && c.cfg.APIKey != "" && c.cfg.DailyBudgetUSD > 0
}

// What a token costs when the provider does not say so. These are the prices of
// a large model, so the budget ends too early rather than never.
const (
	priceIn  = 3.0 / 1e6
	priceOut = 15.0 / 1e6
)

// usage is what a provider reports about one call.
type usage struct {
	Cost *float64 `json:"cost"`
	In   int      `json:"prompt_tokens"`
	Out  int      `json:"completion_tokens"`
}

func (u usage) price(sent, received int) float64 {
	if u.Cost != nil {
		return max(0, *u.Cost)
	}
	if u.In <= 0 && u.Out <= 0 {
		u.In, u.Out = sent/3, received/3 // a token is three to four letters
	}
	return float64(max(0, u.In))*priceIn + float64(max(0, u.Out))*priceOut
}

func (c *Client) charge(usd float64) {
	c.mu.Lock()
	c.spent += usd
	c.mu.Unlock()
}

// Usage is shown on the dashboard.
type Usage struct {
	Ready  bool      `json:"ready"`
	State  string    `json:"state"`
	Last   string    `json:"last_error,omitempty"`
	Until  time.Time `json:"until,omitzero"`
	Spent  float64   `json:"spent_usd_today"`
	Budget float64   `json:"budget_usd"`
	Calls  int       `json:"calls_today"`
	Models []string  `json:"models"`
}

// Usage returns today's spending and health.
func (c *Client) Usage() Usage {
	if c == nil {
		return Usage{State: "off", Models: []string{}}
	}
	st, last, until := c.Breaker.State()
	if !c.Ready() {
		st = "off"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roll()
	return Usage{Ready: c.Ready(), State: st, Last: last, Until: until, Spent: c.spent, Budget: c.cfg.DailyBudgetUSD, Calls: c.calls,
		Models: []string{c.cfg.Triage[0], c.cfg.Skeptic[0], c.cfg.Author[0]}}
}

func (c *Client) roll() {
	if d := c.now().Format("2006-01-02"); d != c.day {
		c.day, c.spent, c.calls = d, 0, 0
	}
}

// Errors a caller may want to tell apart.
var (
	ErrOff    = errors.New("the AI is off")
	ErrBudget = errors.New("today's AI budget is used up")
	ErrRate   = errors.New("the limit of AI calls per minute was reached")
	ErrOpen   = errors.New("the AI provider has problems, trying again later")
)

func (c *Client) admit() error {
	if !c.Ready() {
		return ErrOff
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roll()
	if c.spent >= c.cfg.DailyBudgetUSD {
		return ErrBudget
	}
	now := c.now()
	keep := c.recent[:0]
	for _, t := range c.recent {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	c.recent = keep
	if len(c.recent) >= c.cfg.CallsPerMinute {
		return ErrRate
	}
	if !c.Breaker.Allow() {
		return ErrOpen
	}
	c.recent = append(c.recent, now)
	c.calls++
	return nil
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ask sends one structured request and decodes the answer into out. It returns
// the model that actually answered.
func (c *Client) ask(ctx context.Context, models []string, system, user, name string, schema map[string]any, maxTokens int, out any) (string, error) {
	if err := c.admit(); err != nil {
		return "", err
	}
	provider := map[string]any{"require_parameters": true, "data_collection": "deny"}
	if !c.cfg.AllowRetention {
		provider["zdr"] = true
	}
	// No temperature: several of these models do not accept it, and with
	// require_parameters OpenRouter would then find no endpoint at all.
	payload, err := json.Marshal(map[string]any{
		"model":      models[0],
		"models":     models,
		"messages":   []message{{"system", system}, {"user", user}},
		"max_tokens": maxTokens,
		"provider":   provider,
		"response_format": map[string]any{"type": "json_schema", "json_schema": map[string]any{
			"name": name, "strict": true, "schema": schema}},
	})
	if err != nil {
		c.Breaker.Cancel()
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.cfg.BaseURL, "/")+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		c.Breaker.Cancel()
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			c.Breaker.Cancel()
			return "", ctx.Err()
		}
		var late net.Error
		if errors.As(err, &late) && late.Timeout() {
			c.charge(usage{}.price(len(payload), 3*maxTokens)) // it may have been answered, and billed
		}
		c.Breaker.Fail("network", false, 0)
		return "", fmt.Errorf("openrouter: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		c.Breaker.Fail("response cut off", false, 0)
		return "", err
	}
	var r struct {
		Model string `json:"model"`
		Error *struct {
			Code    any    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content string `json:"content"`
			} `json:"message"`
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
		} `json:"choices"`
		Usage usage `json:"usage"`
	}
	decErr := json.Unmarshal(body, &r)
	if resp.StatusCode == http.StatusOK || r.Usage.Cost != nil {
		c.charge(r.Usage.price(len(payload), len(body)))
	}
	if resp.StatusCode != http.StatusOK || r.Error != nil {
		msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
		if r.Error != nil && r.Error.Message != "" {
			msg += ": " + clip(r.Error.Message, 160)
		}
		wait, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		// 401 key, 402 credit, 403 budget or guardrail: retrying cannot help.
		hard := resp.StatusCode == 401 || resp.StatusCode == 402 || resp.StatusCode == 403
		c.Breaker.Fail(msg, hard, time.Duration(min(wait, 3600))*time.Second)
		return "", errors.New("openrouter: " + msg)
	}
	if decErr != nil || len(r.Choices) == 0 || r.Choices[0].Error != nil {
		c.Breaker.Fail("unreadable response", false, 0)
		return "", errors.New("openrouter: unreadable response")
	}
	c.Breaker.OK()
	dec := json.NewDecoder(strings.NewReader(extractJSON(r.Choices[0].Message.Content)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return r.Model, fmt.Errorf("the answer of %s does not fit the schema (%s): %w", r.Model, r.Choices[0].FinishReason, err)
	}
	return r.Model, nil
}

// extractJSON tolerates a provider that wraps the object in a code fence.
func extractJSON(s string) string {
	i, j := strings.IndexByte(s, '{'), strings.LastIndexByte(s, '}')
	if i < 0 || j < i {
		return s
	}
	return s[i : j+1]
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
