// Package event defines the one shape that everything Tameng receives is
// brought into before rules look at it.
//
// Field names follow the Elastic Common Schema, because analysts know them and
// most products can be mapped to them. Log says where an event comes from in the
// words of the Sigma taxonomy, so that Sigma rules find their events without a
// translation step.
package event

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits protect the queue, the database and every rule from a single source
// that sends nonsense.
const (
	MaxFields = 256
	MaxName   = 128
	MaxValue  = 16 << 10
	MaxBytes  = 256 << 10
)

// Categories of an event, a subset of the Elastic Common Schema.
const (
	Authentication = "authentication"
	Process        = "process"
	File           = "file"
	Network        = "network"
	Web            = "web"
	Identity       = "iam"
	Configuration  = "configuration"
	Container      = "container"
	Database       = "database"
	Intrusion      = "intrusion_detection"
	Host           = "host"
	Other          = "other"
)

// Log names the origin in the words of the Sigma taxonomy.
type Log struct {
	Category string `json:"category,omitempty"`
	Product  string `json:"product,omitempty"`
	Service  string `json:"service,omitempty"`
}

// Event is one normalised observation.
type Event struct {
	ID       string            `json:"id"`
	Time     time.Time         `json:"time"`     // when it happened
	Received time.Time         `json:"received"` // when Tameng got it
	Source   string            `json:"source"`   // the configured source or agent that delivered it
	Agent    string            `json:"agent,omitempty"`
	Host     string            `json:"host,omitempty"`
	Dataset  string            `json:"dataset"` // for example linux.auth or nginx.access
	Log      Log               `json:"log"`
	Category string            `json:"category"`
	Action   string            `json:"action,omitempty"`
	Outcome  string            `json:"outcome,omitempty"` // success, failure or empty
	Message  string            `json:"message,omitempty"` // the original line, or a summary for structured events
	Fields   map[string]string `json:"fields,omitempty"`
}

// Get returns a field, also those that live outside the map.
func (e *Event) Get(name string) string {
	if v, ok := e.Fields[name]; ok {
		return v
	}
	switch name {
	case "event.category":
		return e.Category
	case "event.action":
		return e.Action
	case "event.outcome":
		return e.Outcome
	case "event.dataset":
		return e.Dataset
	case "host.name":
		return e.Host
	case "message":
		return e.Message
	case "agent.id":
		return e.Agent
	case "event.source":
		return e.Source
	}
	return ""
}

// Has says whether the event carries a field at all, even an empty one.
func (e *Event) Has(name string) bool {
	if _, ok := e.Fields[name]; ok {
		return true
	}
	return e.Get(name) != ""
}

// Set stores a value unless it is empty or a placeholder such as "-".
func (e *Event) Set(name, value string) {
	if value == "" || value == "-" {
		return
	}
	if e.Fields == nil {
		e.Fields = make(map[string]string, 16)
	}
	e.Fields[name] = value
}

// Int reads a number, or 0.
func (e *Event) Int(name string) int64 {
	n, _ := strconv.ParseInt(e.Get(name), 10, 64)
	return n
}

// Key makes an identifier that sorts by time and is the same for the same
// observation, so that something delivered twice is stored and counted once.
func Key(at time.Time, parts ...string) string {
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(max(at.UnixMilli(), 0)))
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s", len(p), p)
	}
	return hex.EncodeToString(ms[2:]) + hex.EncodeToString(h.Sum(nil)[:10])
}

// ValidKey reports whether a client may use s as an identifier.
func ValidKey(s string) bool {
	if len(s) < 8 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// How far a clock may be off before the time of arrival counts instead. Nothing
// can happen after it was reported, so there is little room ahead: rules compare
// the times of several machines with each other, and look back a few minutes.
const (
	maxAhead  = time.Minute
	maxBehind = 30 * 24 * time.Hour
)

// Shift corrects the time of an event from a machine whose clock is known to be
// so much behind.
func (e *Event) Shift(behind time.Duration) {
	if behind == 0 || e.Time.IsZero() {
		return
	}
	e.Set("event.original_time", e.Time.UTC().Format(time.RFC3339Nano))
	e.Set("event.time_corrected", "true")
	e.Time = e.Time.Add(behind)
}

// Finish checks an event, cuts what is too long and repairs its time. An error
// means that the event cannot be used and belongs to the dead letters.
func (e *Event) Finish(received time.Time) error {
	e.Received = received.UTC()
	if e.Dataset == "" {
		return errors.New("the event has no dataset")
	}
	switch {
	case e.Time.IsZero():
		e.Time = e.Received
	case e.Time.After(received.Add(maxAhead)), e.Time.Before(received.Add(-maxBehind)):
		if e.Fields["event.original_time"] == "" {
			e.Set("event.original_time", e.Time.UTC().Format(time.RFC3339Nano))
		}
		e.Set("event.time_corrected", "true")
		e.Time = e.Received
	}
	e.Time = e.Time.UTC()
	if e.Category == "" {
		e.Category = Other
	}
	if len(e.Fields) > MaxFields {
		return fmt.Errorf("the event has %d fields, more than %d", len(e.Fields), MaxFields)
	}
	total := min(len(e.Message), MaxValue) // what is left of it below
	for k, v := range e.Fields {
		if k == "" || len(k) > MaxName || !utf8.ValidString(k) {
			return fmt.Errorf("the event has a field with an impossible name of %d bytes", len(k))
		}
		if clean := Clip(v, MaxValue); clean != v {
			e.Fields[k] = clean
			v = clean
		}
		total += len(k) + len(v)
	}
	if total > MaxBytes {
		return fmt.Errorf("the event has %d bytes, more than %d", total, MaxBytes)
	}
	e.Message = Clip(e.Message, MaxValue)
	for _, f := range [...]string{"source.ip", "destination.ip", "host.ip", "client.ip"} {
		if v, ok := e.Fields[f]; ok {
			if ip := Address(v); ip != "" {
				e.Fields[f] = ip
			} else {
				delete(e.Fields, f)
				e.Set(strings.TrimSuffix(f, ".ip")+".address", v)
			}
		}
	}
	return nil
}

// Address brings an address into its usual form: without port, zone or the
// IPv6 prefix of an IPv4 address. Anything else becomes the empty string.
func Address(s string) string {
	s = strings.TrimSpace(s)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().WithZone("").String()
	}
	ip, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return ""
	}
	return ip.Unmap().WithZone("").String()
}

// Internal reports whether an address belongs to the own side: private,
// loopback, link-local or not routed on the internet.
func Internal(s string) bool {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() || carrier.Contains(ip)
}

var carrier = netip.MustParsePrefix("100.64.0.0/10")

// Clip shortens a text to n bytes without breaking a character, and replaces
// bytes that are not UTF-8.
func Clip(s string, n int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// KeyTime returns the time that is part of an identifier made by Key.
func KeyTime(id string) (time.Time, bool) {
	if len(id) < 12 {
		return time.Time{}, false
	}
	n, err := strconv.ParseInt(id[:12], 16, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.UnixMilli(n).UTC(), true
}
