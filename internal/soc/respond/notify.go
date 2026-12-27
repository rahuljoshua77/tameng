package respond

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
	"net/url"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/intel"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// Message is what leaves the platform. It says what happened and where to read
// more, but names no address and no user, because chat services are not the
// place for personal data.
type Message struct {
	Event      string    `json:"event"`
	Incident   int64     `json:"incident"`
	Rule       string    `json:"title"`
	Severity   string    `json:"severity"`
	Confidence float64   `json:"confidence"`
	Risk       int       `json:"risk"`
	Tactics    []string  `json:"tactics"`
	Techniques []string  `json:"techniques"`
	First      time.Time `json:"first"`
	Last       time.Time `json:"last"`
	Link       string    `json:"link,omitempty"`
}

func (m *Manager) message(ctx context.Context, what string, i store.Incident) (Message, error) {
	alerts, _, err := m.st.Alerts(ctx, store.AlertFilter{Incident: i.ID}, store.Page{Limit: 500})
	if err != nil {
		return Message{}, err
	}
	name, best := "Incident", -1
	for _, a := range alerts {
		if a.Level > best {
			name, best = a.Title, a.Level
		}
	}
	msg := Message{Event: what, Incident: i.ID, Rule: name, Severity: sigma.Level(i.Level).String(), Confidence: i.Confidence, Risk: i.Risk, Tactics: i.Tactics, Techniques: i.Techniques, First: i.First, Last: i.Last}
	if m.link != "" {
		msg.Link = fmt.Sprintf("%s/#/incidents/%d", m.link, i.ID)
	}
	return msg, nil
}

// Announce tells the channels about a new or more serious incident, or one that
// goes on although it was closed. Each of them is sent once.
func (m *Manager) Announce(ctx context.Context, what string, i store.Incident) error {
	cs, err := m.st.Channels(ctx)
	if err != nil {
		return err
	}
	for _, c := range cs {
		if !c.Enabled || i.Level < c.MinLevel {
			continue
		}
		msg, err := m.message(ctx, what, i)
		if err != nil {
			return err
		}
		b, _ := json.Marshal(msg)
		subject := fmt.Sprintf("incident %d at level %d", i.ID, i.Level)
		if what == "reopened" {
			subject = fmt.Sprintf("incident %d goes on at %d", i.ID, i.Last.UnixMilli())
		}
		if err := m.st.Notify(ctx, c.ID, subject, string(b)); err != nil {
			return err
		}
	}
	return nil
}

// Know keeps the channels in memory, for Urgent.
func (m *Manager) Know(cs []store.Channel) { m.known.Store(&cs) }

// Urgent tells all channels at once that the platform itself has stopped
// working. It uses neither the queue nor the database, because one of them is
// what has failed.
func (m *Manager) Urgent(ctx context.Context, text string) {
	cs := m.known.Load()
	if cs == nil {
		return
	}
	b, _ := json.Marshal(map[string]string{"event": "system", "severity": "critical", "title": "Tameng itself needs help: " + text, "link": m.link})
	for _, c := range *cs {
		if !c.Enabled {
			continue
		}
		go func() {
			for try := range 6 {
				err := m.send(ctx, c, b)
				if err == nil {
					return
				}
				slog.Error("an urgent message could not be delivered", "channel", c.Name, "attempt", try+1, "error", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(5 * time.Second << (2 * try)): // up to an hour and a half
				}
			}
		}()
	}
}

// Deliver sends waiting messages, with longer and longer pauses after failures.
func (m *Manager) Deliver(ctx context.Context) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		list, err := m.st.Messages(ctx, time.Now())
		if err != nil {
			if ctx.Err() == nil {
				slog.Error("the messages could not be read", "error", err)
			}
			continue
		}
		for _, x := range list {
			c, err := m.st.Channel(ctx, x.ChannelID)
			if err == nil {
				err = m.send(ctx, c, []byte(x.Body))
			}
			failure, next := "", time.Time{}
			if err != nil {
				failure = event.Clip(err.Error(), 200)
				if x.Attempts < 8 {
					next = time.Now().Add(10 * time.Second << x.Attempts)
				}
				slog.Warn("a message could not be delivered", "channel", c.Name, "attempt", x.Attempts+1, "error", failure)
			}
			if err := m.st.Delivered(ctx, x, failure, next); err != nil && ctx.Err() == nil {
				slog.Error("the state of a message could not be stored", "error", err)
			}
		}
	}
}

// Test sends an example to a channel now.
func (m *Manager) Test(ctx context.Context, c store.Channel) error {
	b, _ := json.Marshal(map[string]string{"event": "test", "title": "This is a test message of Tameng.", "link": m.link})
	return m.send(ctx, c, b)
}

func (m *Manager) send(ctx context.Context, c store.Channel, body []byte) error {
	target, err := m.st.Unseal(c.URL)
	if err != nil {
		return err
	}
	secret, err := m.st.Unseal(c.Secret)
	if err != nil {
		return err
	}
	if c.Kind == "slack" { // also what Mattermost and Discord (with /slack) understand
		var x struct {
			Event, Title, Severity, Link string
			Incident                     int64
			Risk                         int
		}
		if err := json.Unmarshal(body, &x); err != nil {
			return err
		}
		text := x.Title
		if x.Incident != 0 {
			text = fmt.Sprintf("[%s] %s (incident %d, risk %d)", x.Severity, x.Title, x.Incident, x.Risk)
		}
		if x.Link != "" {
			text += "\n" + x.Link
		}
		body, _ = json.Marshal(map[string]string{"text": text})
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return errors.New("the address of the channel is not valid")
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "Tameng")
	if secret != "" {
		at := fmt.Sprint(time.Now().Unix())
		h := hmac.New(sha256.New, []byte(secret))
		h.Write([]byte(at + "."))
		h.Write(body)
		r.Header.Set("X-Tameng-Timestamp", at)
		r.Header.Set("X-Tameng-Signature", "sha256="+hex.EncodeToString(h.Sum(nil)))
	}
	res, err := m.hooks.Do(r)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) { // the address is a secret
			err = u.Err
		}
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("the channel answered %d", res.StatusCode)
	}
	return nil
}

func (m *Manager) webhook(ctx context.Context, a store.Action, now time.Time) error {
	var p struct {
		Channel int64 `json:"channel"`
	}
	fail := func(why string) error {
		if a.Attempts >= 4 {
			_, err := m.st.MoveAction(ctx, a.ID, []string{"queued"}, "failed", "tameng", why, nil)
			return err
		}
		_, err := m.st.MoveAction(ctx, a.ID, []string{"queued"}, "queued", a.DecidedBy, why, func(a *store.Action) {
			a.Attempts++
			a.NextTry = now.Add(10 * time.Second << a.Attempts)
		})
		return err
	}
	if err := json.Unmarshal(a.Params, &p); err != nil {
		return fail("the parameters are not valid")
	}
	c, err := m.st.Channel(ctx, p.Channel)
	if errors.Is(err, store.ErrNotFound) {
		_, err := m.st.MoveAction(ctx, a.ID, []string{"queued"}, "failed", "tameng", "the channel does not exist any more", nil)
		return err
	} else if err != nil {
		return err
	}
	var body []byte
	if a.IncidentID != 0 {
		i, err := m.st.Incident(ctx, a.IncidentID)
		if err != nil {
			return err
		}
		msg, err := m.message(ctx, "action", i)
		if err != nil {
			return err
		}
		by := "person" // the name of a colleague is not for a chat service
		if a.PolicyID != 0 {
			by = "policy"
		}
		body, _ = json.Marshal(struct {
			Message
			Action int64  `json:"action"`
			By     string `json:"requested_by"`
		}{msg, a.ID, by})
	} else {
		body, _ = json.Marshal(map[string]any{"event": "action", "title": a.Reason, "action": a.ID, "target": a.Target})
	}
	if err := m.send(ctx, c, body); err != nil {
		return fail(event.Clip(err.Error(), 200))
	}
	_, err = m.st.MoveAction(ctx, a.ID, []string{"queued"}, "done", "tameng", "the webhook has accepted it", nil)
	return err
}

// HookClient makes the client for webhooks, with the same protection of the own
// network as for feeds.
var HookClient = intel.Client
