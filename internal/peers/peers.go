// Package peers lets several Tamengs in front of the same application share
// their blocks. Only pseudonyms travel, never an address or an account.
package peers

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
)

// Config names the other instances.
type Config struct {
	Listen string   `json:"listen"` // address for the others, for example 0.0.0.0:9798; "" = alone
	URLs   []string `json:"urls"`   // http://host:port of the others; a name with several addresses means all of them
	Key    string   `json:"-"`      // TAMENG_PEER_KEY
}

// Validate checks the configuration.
func (c Config) Validate() error {
	if c.Listen == "" && len(c.URLs) == 0 {
		return nil
	}
	if c.Listen == "" {
		return errors.New("peers.listen is needed, or the others cannot answer")
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("peers.listen %q: %w", c.Listen, err)
	}
	for _, s := range c.URLs {
		if u, err := url.Parse(s); err != nil || u.Host == "" || u.Port() == "" || u.Scheme != "http" && u.Scheme != "https" || strings.Trim(u.Path, "/") != "" {
			return fmt.Errorf("peers.urls: %q is not like http://10.0.0.2:9798", s)
		}
	}
	if len(c.Key) < 32 {
		return errors.New("TAMENG_PEER_KEY needs at least 32 characters, the same on every instance")
	}
	return nil
}

const (
	path     = "/v2/exchange"
	header   = "Tameng-Peer"
	maxBody  = 48 << 20 // as many blocks as one Tameng keeps
	maxDrift = 2 * time.Minute
	fullSync = 5 * time.Minute
	maxSeen  = 200_000 // tickets remembered; ten instances use 5,000 in the time that one is valid
)

// message is what both sides send. It is encrypted and authenticated with the
// key they share.
type message struct {
	From   string              `json:"from"`
	At     time.Time           `json:"at"`
	Check  string              `json:"check"` // equal when both make the same pseudonyms
	Full   bool                `json:"full"`
	Blocks []decide.BlockEntry `json:"blocks"`
	Lifted []decide.Lifted     `json:"lifted"`
}

// Status describes one other instance for the dashboard.
type Status struct {
	Peer     string    `json:"peer"`
	Last     time.Time `json:"last"` // last successful exchange
	Received int       `json:"received"`
	Problem  string    `json:"problem,omitempty"`
}

type remote struct {
	Status
	sent, full, named time.Time
}

// Peers exchanges blocks with the other instances.
type Peers struct {
	cfg     Config
	id      string
	check   string
	seal    cipher.AEAD
	enforce *decide.Enforcer
	now     core.Clock
	client  *http.Client
	lookup  func(ctx context.Context, host string) ([]string, error)

	mu      sync.Mutex
	remotes map[string]*remote
	used    map[string]time.Time // tickets that were presented
	swept   time.Time
}

// New returns nil when the configuration names no other instance; every method
// of a nil *Peers does nothing.
func New(cfg Config, priv *core.Privacy, e *decide.Enforcer, now core.Clock) *Peers {
	if cfg.Listen == "" {
		return nil
	}
	key := sha256.Sum256([]byte("tameng peers 1\n" + cfg.Key))
	block, _ := aes.NewCipher(key[:])
	seal, _ := cipher.NewGCM(block)
	id := make([]byte, 6)
	_, _ = rand.Read(id)
	return &Peers{cfg: cfg, id: hex.EncodeToString(id), check: priv.Pseudonym("p", "peers"), seal: seal, enforce: e, now: now,
		client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 2, IdleConnTimeout: time.Minute}},
		lookup: net.DefaultResolver.LookupHost, remotes: map[string]*remote{}, used: map[string]time.Time{}}
}

func (p *Peers) pack(m message) []byte {
	raw, _ := json.Marshal(m)
	return p.sealed(raw, path)
}

func (p *Peers) sealed(raw []byte, purpose string) []byte {
	nonce := make([]byte, p.seal.NonceSize())
	_, _ = rand.Read(nonce)
	return p.seal.Seal(nonce, nonce, raw, []byte(purpose))
}

// ticket goes ahead of a message, in a header. Only who has the key can make
// one, so nobody else gets this instance to read anything. It names the message
// it belongs to and is good for one use.
func (p *Peers) ticket(body []byte) string {
	sum := sha256.Sum256(body)
	raw := binary.BigEndian.AppendUint64(nil, uint64(p.now().UnixMilli()))
	return base64.RawURLEncoding.EncodeToString(p.sealed(append(raw, sum[:]...), "ticket"))
}

// admit checks a ticket and returns the sum of the message that it is for.
func (p *Peers) admit(ticket string) (sum []byte, err error) {
	n := p.seal.NonceSize()
	raw, err := base64.RawURLEncoding.DecodeString(ticket)
	if err != nil || len(raw) < n {
		return nil, errKey
	}
	plain, err := p.seal.Open(nil, raw[:n], raw[n:], []byte("ticket"))
	if err != nil || len(plain) != 8+sha256.Size {
		return nil, errKey
	}
	now := p.now()
	if err := near(now, time.UnixMilli(int64(binary.BigEndian.Uint64(plain)))); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if now.Sub(p.swept) > maxDrift {
		for k, at := range p.used {
			if now.Sub(at) > 2*maxDrift {
				delete(p.used, k)
			}
		}
		p.swept = now
	}
	if _, again := p.used[ticket]; again || len(p.used) >= maxSeen {
		return nil, errors.New("the message was sent before")
	}
	p.used[ticket] = now
	return plain[8:], nil
}

func near(now, at time.Time) error {
	if d := now.Sub(at); d > maxDrift || d < -maxDrift {
		return fmt.Errorf("the clocks differ by %s, or the message is old", d.Abs().Round(time.Second))
	}
	return nil
}

var errKey = errors.New("the message cannot be read: TAMENG_PEER_KEY differs, or it does not come from a Tameng")

func (p *Peers) unpack(raw []byte) (m message, err error) {
	n := p.seal.NonceSize()
	if len(raw) < n {
		return m, errKey
	}
	plain, err := p.seal.Open(nil, raw[:n], raw[n:], []byte(path))
	if err != nil {
		return m, errKey
	}
	if err := json.Unmarshal(plain, &m); err != nil {
		return m, err
	}
	if err := near(p.now(), m.At); err != nil {
		return m, err
	}
	if m.Check != p.check {
		return m, errors.New("TAMENG_SECRET differs, so both know visitors by different names; set the same one everywhere")
	}
	return m, nil
}

func (p *Peers) message(since time.Time) message {
	m := message{From: p.id, At: p.now(), Check: p.check, Full: since.IsZero()}
	m.Blocks, m.Lifted = p.enforce.Export(since)
	return m
}

// Handler answers the other instances. It serves nothing else, and it tells
// nobody without the key what went wrong.
func (p *Peers) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
		refuse := func(err error) {
			slog.Warn("a message from another Tameng was refused", "error", err)
			w.Header().Set("Connection", "close") // or the rest of the message would be read
			http.Error(w, "refused", http.StatusForbidden)
		}
		sum, err := p.admit(r.Header.Get(header))
		if err != nil {
			refuse(err)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			http.Error(w, "refused", http.StatusBadRequest)
			return
		}
		if got := sha256.Sum256(raw); !bytes.Equal(got[:], sum) {
			refuse(errKey)
			return
		}
		m, err := p.unpack(raw)
		if err != nil {
			refuse(err)
			return
		}
		if m.From != p.id {
			p.enforce.Import(m.From, m.Blocks, m.Lifted)
		}
		since := time.Time{}
		if !m.Full {
			since = p.now().Add(-time.Minute)
		}
		_, _ = w.Write(p.pack(p.message(since)))
	})
	return mux
}

// Run exchanges changes about once a second until ctx ends.
func (p *Peers) Run(ctx context.Context) {
	if p == nil {
		return
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		p.Step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Step talks once to every other instance that is due.
func (p *Peers) Step(ctx context.Context) {
	var wg sync.WaitGroup
	for _, s := range p.cfg.URLs {
		u, err := url.Parse(s)
		if err != nil {
			continue
		}
		hosts := []string{u.Hostname()}
		if u.Scheme == "http" && net.ParseIP(u.Hostname()) == nil {
			// The service of a cluster has one name for all instances.
			found, err := p.lookup(ctx, u.Hostname())
			if err != nil {
				p.note(u.Host, func(r *remote) { r.Problem = "the name cannot be resolved" })
				continue
			}
			p.note(u.Host, nil)
			hosts = found
		}
		for _, h := range hosts {
			addr := net.JoinHostPort(h, u.Port())
			if due, since := p.due(addr); due {
				wg.Add(1)
				go func() {
					defer wg.Done()
					p.exchange(ctx, u.Scheme+"://"+addr+path, addr, since)
				}()
			}
		}
	}
	wg.Wait()
	p.forget()
}

// forget drops addresses that no name has led to for ten minutes, such as those
// of containers that were replaced.
func (p *Peers) forget() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for addr, r := range p.remotes {
		if p.now().Sub(r.named) > 10*time.Minute {
			delete(p.remotes, addr)
		}
	}
}

// note changes what is known about a peer; without a change it is forgotten.
func (p *Peers) note(addr string, f func(*remote)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if f == nil {
		delete(p.remotes, addr)
		return
	}
	r := p.remotes[addr]
	if r == nil {
		r = &remote{Status: Status{Peer: addr}}
		p.remotes[addr] = r
	}
	f(r)
	r.named = p.now()
}

func (p *Peers) due(addr string) (due bool, since time.Time) {
	now := p.now()
	p.note(addr, func(r *remote) {
		switch {
		case r.Problem != "" && now.Sub(r.sent) < 10*time.Second:
			// Not there: ask again a little later.
		case r.Last.IsZero() || r.Problem != "" || now.Sub(r.full) > fullSync:
			due = true
		default:
			due, since = true, r.sent.Add(-10*time.Second)
		}
	})
	return due, since
}

func (p *Peers) exchange(ctx context.Context, target, addr string, since time.Time) {
	begin := p.now()
	m, err := p.post(ctx, target, p.pack(p.message(since)))
	if err == nil && m.From == p.id {
		// The common name of all instances includes this one.
		p.note(addr, func(r *remote) {
			r.Last, r.sent, r.full, r.Received = time.Time{}, begin.Add(time.Hour), begin, -1
			r.Problem = "itself"
		})
		return
	}
	added := 0
	if err == nil {
		added = p.enforce.Import(m.From, m.Blocks, m.Lifted)
	}
	p.note(addr, func(r *remote) {
		r.sent = begin
		if err != nil {
			if r.Problem == "" {
				slog.Warn("another Tameng cannot be reached, its blocks are missing here", "peer", addr, "error", err)
			}
			r.Problem = err.Error()
			return
		}
		r.Problem, r.Last = "", begin
		r.Received += added
		if since.IsZero() {
			r.full = begin
		}
	})
}

func (p *Peers) post(ctx context.Context, target string, body []byte) (m message, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return m, err
	}
	req.Header.Set(header, p.ticket(body))
	resp, err := p.client.Do(req)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err
		}
		return m, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return m, err
	}
	if resp.StatusCode == http.StatusForbidden {
		return m, errors.New("the other one refuses this one: TAMENG_PEER_KEY, TAMENG_SECRET or the clock differs, see its log")
	}
	if resp.StatusCode != http.StatusOK {
		return m, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return p.unpack(raw)
}

// Status lists the other instances.
func (p *Peers) Status() []Status {
	out := []Status{}
	if p == nil {
		return out
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, r := range p.remotes {
		if r.Received >= 0 {
			out = append(out, r.Status)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Peer < out[j].Peer })
	return out
}
