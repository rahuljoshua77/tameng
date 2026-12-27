package intel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"encoding/json"

	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// Manager keeps the feeds fresh and answers questions about single values.
type Manager struct {
	st     *store.Store
	client *http.Client
	index  atomic.Pointer[Index]
	keys   func(provider string) (key, base string) // configured credentials of a service
	memory time.Duration                            // how long an answer is used again

	mu      sync.Mutex
	busy    map[int64]bool
	budgets map[string]*budget
	wake    chan struct{}
}

// ErrBusy says that somebody else is fetching the same feed.
var ErrBusy = errors.New("the feed is being fetched already")

// NewManager prepares the feeds. allowed names private networks in which feeds
// may live, for example an own MISP server.
func NewManager(st *store.Store, allowed []netip.Prefix, keys func(string) (string, string)) *Manager {
	return &Manager{st: st, client: Client(allowed, 5*time.Minute), keys: keys, memory: 24 * time.Hour, busy: map[int64]bool{}, budgets: map[string]*budget{}, wake: make(chan struct{}, 1)}
}

// Index returns what is known at the moment.
func (m *Manager) Index() *Index { return m.index.Load() }

// Reload builds the index again.
func (m *Manager) Reload(ctx context.Context) error {
	x, err := NewIndex(func(do func(store.Indicator)) error { return m.st.EachIndicator(ctx, do) })
	if err != nil {
		return err
	}
	m.index.Store(x)
	return nil
}

// Wake lets Run look at the feeds now, for example after one was added.
func (m *Manager) Wake() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Run synchronises feeds until the context ends.
func (m *Manager) Run(ctx context.Context) {
	if err := m.Reload(ctx); err != nil {
		slog.Error("the indicators could not be read", "error", err)
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		m.round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.wake:
		}
	}
}

func due(f store.Feed, now time.Time) bool {
	if !f.Enabled {
		return false
	}
	wait := time.Duration(f.Every) * time.Second
	if f.Failures > 0 { // soon again, but less and less often
		wait = min(wait, time.Minute<<min(f.Failures, 8))
	}
	return f.LastTry.IsZero() || now.Sub(f.LastTry) >= wait
}

func (m *Manager) round(ctx context.Context) {
	fs, err := m.st.Feeds(ctx)
	if err != nil {
		slog.Error("the feeds could not be read", "error", err)
		return
	}
	changed := false
	for _, f := range fs {
		if ctx.Err() == nil && due(f, time.Now()) {
			if n, err := m.Sync(ctx, f.ID); err != nil {
				slog.Warn("a feed could not be fetched, or not completely", "feed", f.Name, "error", err)
				changed = changed || n > 0
			} else {
				slog.Info("feed synchronised", "feed", f.Name, "indicators", n)
				changed = true
			}
		}
	}
	if n, err := m.st.ExpireIndicators(ctx); err != nil {
		slog.Error("old indicators could not be removed", "error", err)
	} else if n > 0 {
		changed = true
	}
	if changed {
		if err := m.Reload(ctx); err != nil {
			slog.Error("the indicators could not be read", "error", err)
		}
	}
}

// Sync fetches one feed now. The caller reloads the index.
func (m *Manager) Sync(ctx context.Context, id int64) (n int, err error) {
	m.mu.Lock()
	if m.busy[id] {
		m.mu.Unlock()
		return 0, ErrBusy
	}
	m.busy[id] = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.busy, id)
		m.mu.Unlock()
	}()
	f, err := m.st.Feed(ctx, id)
	if err != nil {
		return 0, err
	}
	secret, err := m.st.Unseal(f.Secret)
	if err != nil {
		return 0, err
	}
	got, err := Fetch(ctx, m.client, f, secret)
	if errors.Is(err, errUnchanged) {
		// Nothing new, but what is there is confirmed.
		if err = m.st.ProlongFeed(ctx, id, time.Now().Add(time.Duration(f.Lifetime)*time.Second)); err == nil {
			err = m.st.FeedRead(ctx, id, f.ETag, f.Note, true)
		}
		return f.Count, err
	}
	if err == nil {
		err = m.st.PutIndicators(ctx, id, got.List)
	}
	if err == nil && got.Cut != nil {
		// What was read counts, but the next time begins where this one began.
		return len(got.List), errors.Join(got.Cut, m.st.FeedFailed(ctx, id, got.Cut.Error()))
	}
	if err != nil {
		return 0, errors.Join(err, m.st.FeedFailed(context.WithoutCancel(ctx), id, clip(err.Error(), 300)))
	}
	return len(got.List), m.st.FeedRead(ctx, id, got.ETag, got.Note, got.Full)
}

// SyncNow fetches a feed and makes its indicators effective.
func (m *Manager) SyncNow(ctx context.Context, id int64) (int, error) {
	n, err := m.Sync(ctx, id)
	if err != nil && n == 0 {
		return 0, err
	}
	return n, errors.Join(err, m.Reload(context.WithoutCancel(ctx)))
}

// Ask collects the opinions of all configured services about a value. Answers
// are remembered for a day. Asking tells the service which value somebody is
// interested in, so this happens only when a person or a policy wants it.
func (m *Manager) Ask(ctx context.Context, value string) ([]Opinion, error) {
	kind, value, ok := Classify(value)
	if !ok {
		return nil, errors.New("this is neither a public address, nor a domain, nor the checksum of a file")
	}
	out := []Opinion{}
	for i := range Providers {
		p := &Providers[i]
		key, base := m.keys(p.ID)
		if key == "" || !p.knows(kind) {
			continue
		}
		if base == "" {
			base = p.URL
		}
		if have, at, err := m.st.Lookup(ctx, p.ID, value, m.memory); err == nil {
			var o Opinion
			if json.Unmarshal([]byte(have), &o) == nil {
				o.Cached, o.At = true, at
				out = append(out, o)
				continue
			}
		}
		m.mu.Lock()
		b := m.budgets[p.ID]
		if b == nil {
			b = &budget{}
			m.budgets[p.ID] = b
		}
		m.mu.Unlock()
		err := b.take(time.Now(), p.PerMinute, p.PerDay)
		var o Opinion
		if err == nil {
			o, err = p.ask(ctx, m.client, base, key, kind, value)
			b.failed(err)
		}
		o.Provider, o.Value, o.At = p.ID, value, time.Now().UTC()
		if err != nil {
			o.Error = clip(err.Error(), 200)
		} else if err := m.st.SaveLookup(ctx, p.ID, value, pack(o)); err != nil {
			return out, fmt.Errorf("the answer could not be stored: %w", err)
		}
		out = append(out, o)
	}
	return out, nil
}

// Ready names the reputation services that have a key.
func (m *Manager) Ready() []string {
	out := []string{}
	for i := range Providers {
		if key, _ := m.keys(Providers[i].ID); key != "" {
			out = append(out, Providers[i].ID)
		}
	}
	return out
}

// Configured names the services that can be asked about a kind of value.
func (m *Manager) Configured(kind string) (out []string) {
	for i := range Providers {
		if key, _ := m.keys(Providers[i].ID); key != "" && Providers[i].knows(kind) {
			out = append(out, Providers[i].Name)
		}
	}
	return out
}
