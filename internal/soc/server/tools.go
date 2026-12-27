package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/api"
	"github.com/rahuljoshua77/tameng/internal/soc/detect"
	"github.com/rahuljoshua77/tameng/internal/soc/enrich"
	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/parse"
	"github.com/rahuljoshua77/tameng/internal/soc/rules"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
	"github.com/rahuljoshua77/tameng/internal/system"
)

// Things that are done on the command line, without a running server.

// ResetPassword gives a user a new first password.
func ResetPassword(conf Config, name string) (string, error) {
	db := filepath.Join(conf.DataDir, "db")
	if _, err := os.Stat(db); err != nil {
		return "", fmt.Errorf("there is no database in %s", conf.DataDir)
	}
	unlock, err := system.Lock(filepath.Join(conf.DataDir, "lock"))
	if err != nil {
		return "", fmt.Errorf("stop the server first: %w", err)
	}
	defer unlock()
	key, err := masterKey(conf.DataDir)
	if err != nil {
		return "", err
	}
	st, err := store.Open(db, key)
	if err != nil {
		return "", err
	}
	defer st.Close()
	ctx := context.Background()
	u, err := st.UserByName(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return "", fmt.Errorf("there is no user called %q", name)
	} else if err != nil {
		return "", err
	}
	p := randomText(20)
	h, err := api.HashPassword(p)
	if err != nil {
		return "", err
	}
	return p, errors.Join(st.SetPassword(ctx, u.ID, h, true), st.SetTOTP(ctx, u.ID, nil), st.Audit(ctx, store.Entry{Actor: "command line", Action: "password.reset", Object: u.Name}))
}

// CertificateFingerprint returns what agents recognise the server by.
func CertificateFingerprint(conf Config) (string, error) {
	if conf.TLS.Off {
		return "", errors.New("the configuration switches TLS off")
	}
	if err := os.MkdirAll(conf.DataDir, 0o700); err != nil {
		return "", err
	}
	c, err := loadCertificate(&conf)
	if err != nil {
		return "", err
	}
	return c.fingerprint(), nil
}

// TestRules checks rules and runs their tests together with the built-in ones.
func TestRules(ctx context.Context, src string) (rules.Report, error) {
	dir, err := os.MkdirTemp("", "tameng-rules-")
	if err != nil {
		return rules.Report{}, err
	}
	defer os.RemoveAll(dir)
	st, err := store.Open(dir, bytes.Repeat([]byte{1}, 32)) // nothing secret gets into it
	if err != nil {
		return rules.Report{}, err
	}
	defer st.Close()
	c := rules.NewCatalog(st, enrich.New())
	if err := c.Load(ctx, "test"); err != nil {
		return rules.Report{}, err
	}
	return c.Check(ctx, src)
}

// Trial runs lines through the rules and stores nothing.
type Trial struct {
	set    *detect.Set
	en     *detect.Engine
	dec    *parse.Set
	x      *enrich.Enricher
	began  time.Time
	byID   map[string]int
	result TrialResult
}

// TrialResult is what came out.
type TrialResult struct {
	Lines, Unknown int
	Datasets       map[string]int
	Alerts         []detect.Finding
	Took           time.Duration
}

// NewTrial prepares it with the built-in rules and, if there are any, own ones.
func NewTrial(_ context.Context, own string) (*Trial, error) {
	l, err := rules.Builtin()
	if err != nil {
		return nil, err
	}
	if own != "" {
		more, err := sigma.Parse([]byte(own))
		if err != nil {
			return nil, err
		}
		l = append(l, more...)
	}
	set, err := detect.NewSet(l)
	if err != nil {
		return nil, err
	}
	return &Trial{set: set, en: detect.NewEngine(set), dec: parse.NewSet(nil), x: enrich.New(), began: time.Now(), byID: map[string]int{}, result: TrialResult{Datasets: map[string]int{}}}, nil
}

// Line takes the next line.
func (t *Trial) Line(text, format string) {
	if strings.TrimSpace(text) == "" {
		return
	}
	t.result.Lines++
	now := time.Now().UTC()
	e, err := t.dec.Decode(parse.Input{Format: format, Data: text, Received: now})
	if err == nil && e.Time.IsZero() {
		e.Time = now
	}
	if err != nil {
		t.result.Unknown++
		return
	}
	if at := e.Time; e.Finish(now) != nil {
		t.result.Unknown++
		return
	} else if !at.IsZero() {
		e.Time, e.Received = at, at // old logs keep their old times
	}
	e.ID = event.Key(e.Time, fmt.Sprint(t.result.Lines))
	t.result.Datasets[e.Dataset]++
	t.x.Do(e)
	t.see(t.en.Advance(e, t.set.Match(sigma.Look(e))))
}

func (t *Trial) see(l []detect.Finding) {
	for _, f := range l {
		if i, ok := t.byID[f.ID]; ok {
			t.result.Alerts[i] = f
			continue
		}
		t.byID[f.ID] = len(t.result.Alerts)
		t.result.Alerts = append(t.result.Alerts, f)
	}
}

// End returns the result.
func (t *Trial) End() TrialResult {
	t.see(t.en.Flush())
	t.result.Took = time.Since(t.began)
	return t.result
}
