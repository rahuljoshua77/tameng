// Package remote keeps local copies of what others publish: lists of addresses
// and rules. The rest of Tameng reads the copies, so it starts and goes on
// working without the network, and with the last good version when a source is
// down or sends nonsense.
package remote

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// A Source is one address and the file that holds its last good content.
type Source struct {
	Name   string // for people, without anything secret
	URL    string
	File   string
	Every  time.Duration
	Header http.Header
	// Check turns an answer into the content of the file, or refuses it.
	Check func(answer []byte) ([]byte, error)
}

const maxAnswer = 64 << 20

// Fetcher downloads the sources. A nil one does nothing.
type Fetcher struct {
	sources []Source
	client  *http.Client

	mu      sync.Mutex
	trouble map[string]string // by file
	tags    map[string]string
}

// New returns nil when there is nothing to fetch.
func New(sources []Source) *Fetcher {
	if len(sources) == 0 {
		return nil
	}
	return &Fetcher{sources: sources, trouble: map[string]string{}, tags: map[string]string{}, client: &http.Client{Timeout: 2 * time.Minute,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 5 || via[0].URL.Scheme == "https" && r.URL.Scheme != "https" {
				return errors.New("the redirect is not followed")
			}
			if r.URL.Host != via[0].URL.Host {
				r.Header = http.Header{"User-Agent": {"Tameng"}} // no key for another host
			}
			return nil
		}}}
}

// Run fetches every source at once and then whenever its time has come.
func (f *Fetcher) Run(ctx context.Context) {
	if f == nil {
		return
	}
	var all sync.WaitGroup
	for _, s := range f.sources {
		all.Add(1)
		go func() {
			defer all.Done()
			for wait := time.Minute; ; {
				next := s.Every
				if err := f.Fetch(ctx, s); err != nil {
					// Capped: doubled without end, the pause overflows after some hours
					// without the source and the loop asks it without any pause.
					next, wait = min(wait, s.Every), min(2*wait, s.Every)
				} else {
					wait = time.Minute
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(next):
				}
			}
		}()
	}
	all.Wait()
}

// Fetch gets one source now.
func (f *Fetcher) Fetch(ctx context.Context, s Source) error {
	err := f.fetch(ctx, s)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		delete(f.trouble, s.File)
		return nil
	}
	if f.trouble[s.File] != err.Error() {
		slog.Warn("a source could not be fetched, the last copy stays in use", "source", s.Name, "error", err)
	}
	f.trouble[s.File] = err.Error()
	return err
}

func (f *Fetcher) fetch(ctx context.Context, s Source) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return err
	}
	for k, v := range s.Header {
		r.Header[k] = v
	}
	r.Header.Set("User-Agent", "Tameng")
	f.mu.Lock()
	if tag := f.tags[s.File]; tag != "" {
		r.Header.Set("If-None-Match", tag)
	}
	f.mu.Unlock()
	res, err := f.client.Do(r)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err // the address may hold a key
		}
		return err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotModified {
		return nil
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("the source answered %d", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err != nil {
		return err
	}
	if len(b) > maxAnswer {
		return errors.New("the answer is larger than 64 MiB")
	}
	if s.Check != nil {
		if b, err = s.Check(b); err != nil {
			return err
		}
	}
	if old, err := os.ReadFile(s.File); err != nil || string(old) != string(b) {
		if err := os.MkdirAll(filepath.Dir(s.File), 0o700); err != nil {
			return err
		}
		if err := core.WriteFile(s.File, b); err != nil {
			return err
		}
	}
	f.mu.Lock()
	f.tags[s.File] = res.Header.Get("Etag")
	f.mu.Unlock()
	return nil
}

// Trouble says why the copy in a file is not up to date, or "".
func (f *Fetcher) Trouble(file string) string {
	if f == nil {
		return ""
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.trouble[file]
}
