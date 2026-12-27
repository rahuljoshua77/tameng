package api

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/ingest"
	"github.com/rahuljoshua77/tameng/internal/soc/parse"
	"github.com/rahuljoshua77/tameng/internal/soc/respond"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
	"github.com/rahuljoshua77/tameng/internal/soc/wire"
)

// --- machines

// AgentGone is the time without a sign after which an agent counts as lost.
const AgentGone = 3 * time.Minute

type agentOut struct {
	store.Agent
	Online bool `json:"online"`
}

func (c *call) agents() (any, error) {
	l, err := c.a.Store.Agents(c.ctx)
	out := make([]agentOut, 0, len(l))
	for _, a := range l {
		out = append(out, agentOut{a, !a.Disabled && time.Since(a.LastSeen) < AgentGone})
	}
	return all(out, err)
}

func (c *call) enableAgent() (any, error) {
	on, err := c.on()
	if err != nil {
		return nil, err
	}
	id := c.r.PathValue("id")
	a, err := c.a.Store.Agent(c.ctx, id)
	if err != nil {
		return nil, err
	}
	if err := c.a.Store.DisableAgent(c.ctx, id, !on); err != nil {
		return nil, err
	}
	return nil, c.audit("agent.enabled", a.Name, strconv.FormatBool(on))
}

func (c *call) dropAgent() (any, error) {
	id := c.r.PathValue("id")
	a, err := c.a.Store.Agent(c.ctx, id)
	if err != nil {
		return nil, err
	}
	if err := c.a.Store.DropAgent(c.ctx, id); err != nil {
		return nil, err
	}
	return nil, c.audit("agent.removed", a.Name, id)
}

type enrollmentIn struct {
	Name  string `json:"name"`
	Hours int    `json:"hours"`
	Uses  int    `json:"uses"`
}

func (c *call) enrollments() (any, error) { return all(c.a.Store.Enrollments(c.ctx)) }

func (c *call) addEnrollment() (any, error) {
	in, err := read[enrollmentIn](c)
	if err != nil {
		return nil, err
	}
	if in.Name = strings.TrimSpace(in.Name); in.Name == "" || len(in.Name) > 80 || in.Hours < 1 || in.Hours > 24*30 || in.Uses < 1 || in.Uses > 10_000 {
		return nil, invalid("a token needs a name, 1 to 720 hours and 1 to 10,000 uses")
	}
	t := store.Token("tme_")
	if err := c.a.Store.AddEnrollment(c.ctx, in.Name, store.Hash(t), c.who.Name, time.Now().Add(time.Duration(in.Hours)*time.Hour), in.Uses); err != nil {
		return nil, err
	}
	return tokenOut{Token: t}, c.audit("enrollment.created", in.Name, fmt.Sprintf("%d uses, %d hours", in.Uses, in.Hours))
}

func (c *call) dropEnrollment() (any, error) {
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	if err := c.a.Store.DropEnrollment(c.ctx, id); err != nil {
		return nil, err
	}
	return nil, c.audit("enrollment.removed", strconv.FormatInt(id, 10), "")
}

func (c *call) assets() (any, error) {
	l, n, err := c.a.Store.Assets(c.ctx, c.q("q"), c.page())
	for i := range l {
		l[i].Inventory = nil // long, and shown on the page of the machine
	}
	return list(l, n, err)
}

func (c *call) asset() (any, error) {
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	return c.a.Store.Asset(c.ctx, id)
}

// assetIn is what people can say about a machine. Its name, system and addresses
// are only taken for a new one; later they come from what the machine reports.
// What is not sent stays as it is.
type assetIn struct {
	ID          int64    `json:"id,omitempty"`
	Name        string   `json:"name,omitempty"`
	OS          string   `json:"os,omitempty"`
	Addresses   []string `json:"addresses,omitempty"`
	Kind        *string  `json:"kind,omitempty"`
	Criticality *int     `json:"criticality,omitempty"` // 1 low, 2 normal, 3 high, 4 vital
	Owner       *string  `json:"owner,omitempty"`
	Notes       *string  `json:"notes,omitempty"`
	Revision    string   `json:"revision,omitempty"`
}

func (c *call) saveAsset() (any, error) {
	in, err := read[assetIn](c)
	if err != nil {
		return nil, err
	}
	a := store.Asset{Name: in.Name, OS: in.OS, Addresses: in.Addresses, Kind: "host", Criticality: 2}
	if in.ID != 0 {
		if a, err = c.a.Store.Asset(c.ctx, in.ID); err != nil {
			return nil, err
		}
		if in.Name != "" && !strings.EqualFold(in.Name, a.Name) || in.OS != "" && in.OS != a.OS || in.Addresses != nil && !slices.Equal(in.Addresses, a.Addresses) {
			return nil, invalid("the name, the system and the addresses of a machine cannot be changed by hand")
		}
	}
	if in.Revision != "" { // otherwise the one that was just read, so that nothing gets lost in between
		a.Revision = in.Revision
	}
	set(&a.Kind, in.Kind)
	set(&a.Criticality, in.Criticality)
	set(&a.Owner, in.Owner)
	set(&a.Notes, in.Notes)
	if a.Name = strings.TrimSpace(a.Name); a.Name == "" || len(a.Name) > 200 || a.Criticality < 1 || a.Criticality > 4 || a.Kind == "" || len(a.Kind) > 40 || len(a.OS) > 100 || len(a.Addresses) > 32 || len(a.Owner) > 200 || len(a.Notes) > 5000 {
		return nil, invalid("a machine needs a name and an importance from 1 to 4")
	}
	for i, x := range a.Addresses {
		if a.Addresses[i] = event.Address(x); a.Addresses[i] == "" {
			return nil, invalid("%q is not an address", x)
		}
	}
	id, err := c.a.Store.SaveAsset(c.ctx, a)
	if err != nil {
		return nil, err
	}
	return idOut{id}, c.audit("asset.saved", a.Name, fmt.Sprintf("importance %d", a.Criticality))
}

func set[T any](to *T, v *T) {
	if v != nil {
		*to = *v
	}
}

func (c *call) dropAsset() (any, error) {
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	if err := c.a.Store.DropAsset(c.ctx, id); err != nil {
		return nil, err
	}
	return nil, c.audit("asset.removed", strconv.FormatInt(id, 10), "")
}

func (c *call) sources() (any, error) { return all(c.a.Store.Sources(c.ctx)) }

type silenceIn struct {
	ID      string `json:"id"`
	Minutes int64  `json:"minutes"` // 0 = do not watch it
}

func (c *call) silence() (any, error) {
	in, err := read[silenceIn](c)
	if err != nil {
		return nil, err
	}
	if in.Minutes < 0 || in.Minutes > 60*24*30 {
		return nil, invalid("the number of minutes is not valid")
	}
	seconds := in.Minutes * 60
	if seconds == 0 {
		seconds = -1
	}
	if err := c.a.Store.SetSilence(c.ctx, in.ID, seconds); err != nil {
		return nil, err
	}
	return nil, c.audit("source.silence", in.ID, fmt.Sprintf("%d minutes", in.Minutes))
}

// --- the platform

func (c *call) system() (any, error) { return c.a.Health.Describe(c.ctx) }
func (c *call) config() (any, error) { return c.a.Health.Config(), nil }

type settingsOut struct {
	Settings
	Revision string `json:"revision"`
}

func (s Settings) revision() string {
	s.AutoPaused = false // has a switch of its own
	b, _ := json.Marshal(s)
	return store.Hash(string(b))[:16]
}

func (c *call) settings() (any, error) {
	s, err := c.a.Health.Settings(c.ctx)
	return settingsOut{s, s.revision()}, err
}

// settingsIn is what can be changed together. Whether automatic measures are
// paused has a switch of its own: a form that was opened before somebody pressed
// it must not switch it back.
type settingsIn struct {
	Settings
	AutoPaused *bool  `json:"automatic_response_paused,omitempty"`
	Revision   string `json:"revision,omitempty"`
}

func (c *call) changeSettings() (any, error) {
	body, err := read[settingsIn](c)
	if err != nil {
		return nil, err
	}
	c.a.settings.Lock()
	defer c.a.settings.Unlock()
	now, err := c.a.Health.Settings(c.ctx)
	if err != nil {
		return nil, err
	}
	if body.Revision != "" && body.Revision != now.revision() {
		return nil, fail(409, "conflict", "somebody has changed the settings in the meantime; look at them again before you save")
	}
	in := body.Settings
	if in.AutoPaused = now.AutoPaused; body.AutoPaused != nil && *body.AutoPaused != now.AutoPaused {
		return nil, fail(409, "conflict", "automatic measures are paused or allowed with /system/pause; somebody may have done so in the meantime")
	}
	if in.EventDays < 1 || in.EventDays > 3650 || in.IncidentDays < in.EventDays || in.IncidentDays > 3650 || in.AuditDays < 30 || in.AuditDays > 3650 || in.SilenceMinutes < 0 || in.SilenceMinutes > 60*24*30 {
		return nil, invalid("events are kept for 1 to 3650 days, incidents at least as long, and the audit log for at least 30 days")
	}
	if err := c.a.Health.Change(c.ctx, in); err != nil {
		return nil, err
	}
	b, _ := json.Marshal(in)
	return nil, c.audit("settings.changed", "", string(b))
}

func (c *call) pause() (any, error) {
	on, err := c.on()
	if err != nil {
		return nil, err
	}
	c.a.settings.Lock()
	defer c.a.settings.Unlock()
	s, err := c.a.Health.Settings(c.ctx)
	if err != nil {
		return nil, err
	}
	s.AutoPaused = on
	if err := c.a.Health.Change(c.ctx, s); err != nil {
		return nil, err
	}
	return nil, c.audit("response.paused", "", strconv.FormatBool(on))
}

func (c *call) backup() (any, error) {
	if !c.a.backups.TryLock() {
		return nil, fail(429, "busy", "a backup is being written already")
	}
	defer c.a.backups.Unlock()
	noDeadline(c.w)
	dir, err := c.a.Health.Backup(c.ctx)
	if err != nil {
		return nil, err
	}
	return map[string]string{"path": dir}, c.audit("backup.written", dir, "")
}

func (c *call) auditLog() (any, error) {
	return list(c.a.Store.AuditLog(c.ctx, c.q("actor"), c.q("action"), c.q("q"), c.page()))
}

func (c *call) checkAudit() (any, error) { return c.a.Store.CheckAudit(c.ctx) }

func (c *call) deadLetters() (any, error) {
	return list(c.a.Store.DeadLetters(c.ctx, c.q("source"), c.q("q"), c.page()))
}

type retryIn struct {
	IDs []int64 `json:"ids"` // empty = the oldest 1000
}

func (c *call) retry() (any, error) {
	in, err := read[retryIn](c)
	if err != nil {
		return nil, err
	}
	c.a.retries.Lock() // two people at once would process them twice
	defer c.a.retries.Unlock()
	l, err := c.a.Store.OldestDeadLetters(c.ctx, in.IDs, 1000)
	if err != nil {
		return nil, err
	}
	if len(l) == 0 {
		return map[string]int{"retried": 0}, nil
	}
	recs := make([]ingest.Record, 0, len(l))
	for _, d := range l {
		recs = append(recs, ingest.Record{Source: d.Source, Agent: d.Agent, Host: d.Host, Format: d.Format, Data: d.Data, Received: d.At, Retried: d.Retried + 1})
	}
	// They are safe in the queue before they are removed here.
	if err := c.a.Intake.Add(recs...); err != nil {
		return nil, err
	}
	if err := c.a.Store.ForgetDeadLetters(c.ctx, l); err != nil {
		return nil, err
	}
	return map[string]int{"retried": len(recs)}, c.audit("dead_letters.retried", "", strconv.Itoa(len(recs)))
}

func (c *call) dropDead() (any, error) {
	n, err := c.a.Store.DropDeadLetters(c.ctx)
	if err != nil {
		return nil, err
	}
	return map[string]int64{"removed": n}, c.audit("dead_letters.removed", "", strconv.FormatInt(n, 10))
}

// --- programs that deliver events

const maxRecords = 100_000 // in one delivery

func (c *call) ingest() (any, error) {
	q := c.r.URL.Query()
	format, host := q.Get("format"), event.Clip(q.Get("host"), 200)
	if format = strings.TrimPrefix(format, parse.Own); format != "" && !parse.Known(format) && !slices.ContainsFunc(c.ownDecoders(), func(n string) bool { return n == format }) {
		return nil, invalid("there is no decoder called %q", format)
	}
	// What a gateway or an agent says about its machine is believed, and measures
	// are proposed because of it. So nobody else may speak in their name.
	if format == "tameng-agent" || format == "tameng-gateway" && c.who.Role&Enforcer == 0 {
		return nil, fail(403, "forbidden", "records in the format %s only come from an agent, or from a gateway with a key for gateways", format)
	}
	name := strings.TrimPrefix(c.who.Name, "key:")
	if s := q.Get("source"); s != "" {
		name += "/" + s
	}
	zone := q.Get("zone")
	if _, err := parse.Zone(zone); err != nil {
		return nil, invalid("%v", err)
	}
	key := c.r.Header.Get("Idempotency-Key")
	if key != "" && !event.ValidKey(key) {
		return nil, invalid("an Idempotency-Key has 8 to 64 letters, digits, dashes or underscores")
	}
	return c.deliver(func(i int, data []byte) (ingest.Record, error) {
		r := ingest.Record{Source: "http:" + event.Clip(name, 100), Host: host, Format: format, Zone: zone, Data: string(data)}
		if key != "" {
			r.Key = key + "-" + strconv.Itoa(i)
		}
		return r, nil
	})
}

func (c *call) ownDecoders() (out []string) {
	l, err := c.a.Store.Decoders(c.ctx)
	if err != nil {
		return nil
	}
	for _, d := range l {
		out = append(out, d.Name)
	}
	return out
}

// deliver splits a body into records and puts them into the queue in one piece.
func (c *call) deliver(make func(i int, data []byte) (ingest.Record, error)) (any, error) {
	body, err := c.body()
	if err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(body, 64<<10)
	now := time.Now().UTC()
	var recs []ingest.Record
	add := func(data []byte) error {
		if data = bytes.TrimSpace(data); len(data) == 0 {
			return nil
		}
		if len(data) > ingest.MaxRecord {
			return fail(413, "too_large", "record %d has more than %d bytes", len(recs)+1, ingest.MaxRecord)
		}
		if len(recs) >= maxRecords {
			return fail(413, "too_large", "a delivery has %d records at most", maxRecords)
		}
		r, err := make(len(recs), data)
		if err != nil {
			return err
		}
		if r.Received.IsZero() {
			r.Received = now
		}
		recs = append(recs, r)
		return nil
	}
	first, _ := br.Peek(1)
	for len(first) == 1 && (first[0] == ' ' || first[0] == '\n' || first[0] == '\r' || first[0] == '\t') {
		_, _ = br.Discard(1)
		first, _ = br.Peek(1)
	}
	if len(first) == 1 && first[0] == '[' && c.who.agent == nil {
		d := json.NewDecoder(br)
		if _, err := d.Token(); err != nil {
			return nil, fail(400, "json", "the array is not valid: %v", err)
		}
		for d.More() {
			var m json.RawMessage
			if err := d.Decode(&m); err != nil {
				return nil, fail(400, "json", "record %d is not valid: %v", len(recs)+1, err)
			}
			if err := add(m); err != nil {
				return nil, err
			}
		}
	} else {
		for {
			line, err := readLine(br, ingest.MaxRecord+2)
			if err != nil && err != io.EOF {
				return nil, err
			}
			if e := add(line); e != nil {
				return nil, e
			}
			if err == io.EOF {
				break
			}
		}
	}
	if len(recs) > 0 {
		if err := c.a.Intake.Add(recs...); err != nil {
			return nil, err
		}
	}
	return ingestOut{len(recs)}, nil
}

// readLine returns a line, and an error for one that is much too long.
func readLine(br *bufio.Reader, most int) ([]byte, error) {
	var out []byte
	for {
		part, err := br.ReadSlice('\n')
		if out = append(out, part...); len(out) > most+1 {
			return nil, fail(413, "too_large", "a record has more than %d bytes", most)
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return out, err
		}
	}
}

// --- programs that refuse

func (c *call) enforce() (any, error) {
	since, _ := strconv.ParseInt(c.q("since"), 10, 64) // 0 = everything
	l, last, full, err := c.a.Store.DecisionsSince(c.ctx, since)
	if err != nil {
		return nil, err
	}
	// An enforcer has no use for the reasons and the people.
	out := wire.Decisions{Items: []wire.Decision{}, Last: last, Full: full}
	for _, d := range l {
		out.Items = append(out.Items, wire.Decision{Seq: d.Seq, Kind: d.Kind, Value: d.Value, Active: d.Active, Until: d.Until})
	}
	return out, nil
}

func (c *call) blocklist() (any, error) {
	l, _, _, err := c.a.Store.DecisionsSince(c.ctx, 0)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	var four, six []string
	for _, d := range l {
		if d.Kind != "ip" && d.Kind != "network" {
			continue
		}
		// Only what is surely an address gets into the configuration of others.
		p, err := netip.ParsePrefix(d.Value)
		if err != nil {
			a, err := netip.ParseAddr(d.Value)
			if err != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		v := p.String()
		if p.IsSingleIP() {
			v = p.Addr().String()
		}
		switch c.q("format") {
		case "", "plain", "haproxy":
			fmt.Fprintln(&b, v)
		case "nginx":
			fmt.Fprintf(&b, "deny %s;\n", v)
		case "nftables":
			if p.Addr().Is4() {
				four = append(four, v)
			} else {
				six = append(six, v)
			}
		default:
			return nil, invalid("the format is plain, nginx, haproxy or nftables")
		}
	}
	if c.q("format") == "nftables" {
		for i, s := range [][]string{four, six} {
			name := []string{"blocked4", "blocked6"}[i]
			fmt.Fprintf(&b, "flush set inet tameng %s\n", name)
			if len(s) > 0 {
				fmt.Fprintf(&b, "add element inet tameng %s { %s }\n", name, strings.Join(s, ", "))
			}
		}
	}
	return raw{"text/plain; charset=utf-8", "", []byte(b.String())}, nil
}

// --- agents

func (c *call) enroll() (any, error) {
	in, err := read[wire.Enroll](c)
	if err != nil {
		return nil, err
	}
	if !c.a.logins.allow("enroll "+neighbours(c.who.IP), time.Now()) {
		return nil, fail(429, "too_many_requests", "too many attempts, wait a minute")
	}
	if in.Name == "" || len(in.Name) > 200 || strings.ContainsAny(in.Name, "\x00\r\n") || len(in.OS)+len(in.Arch)+len(in.Version) > 300 {
		return nil, invalid("the name of the machine is missing or not valid")
	}
	if err := checkCapabilities(in.Capabilities); err != nil {
		return nil, err
	}
	t := store.Token("tma_")
	id := hex.EncodeToString([]byte(store.Hash(t))[:8])
	err = c.a.Store.Enroll(c.ctx, store.Hash(in.Token), store.Hash(t), store.Agent{ID: id, Name: in.Name, OS: in.OS, Arch: in.Arch, Version: in.Version, IP: c.who.IP, Capabilities: nonNil(in.Capabilities)}, AgentGone)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fail(401, "token", "the enrollment token is wrong, used up or too old")
	} else if err != nil {
		return nil, err
	}
	c.who.Name = "agent:" + in.Name
	return wire.Enrolled{ID: id, Token: t}, c.audit("agent.enrolled", in.Name, in.OS+" "+in.Arch)
}

func checkCapabilities(l []string) error {
	for _, x := range l {
		if k := respond.KindByID(x); x != "block_ip" && (k == nil || k.Where != "agent") {
			return invalid("agents cannot do %q", x)
		}
	}
	return nil
}

func (c *call) agentEvents() (any, error) {
	ag := c.who.agent
	now := time.Now().UTC()
	return c.deliver(func(i int, line []byte) (ingest.Record, error) {
		var o wire.Observation
		if err := json.Unmarshal(line, &o); err != nil {
			return ingest.Record{}, fail(400, "json", "record %d is not valid: %v", i+1, err)
		}
		if o.Key == "" || len(o.Key) > 100 || len(o.File) > 1000 || len(o.Format) > 64 {
			return ingest.Record{}, fail(400, "record", "record %d has no key or names that are too long", i+1)
		}
		if o.Format == "tameng-gateway" {
			return ingest.Record{}, fail(400, "record", "record %d is in a format that only a gateway delivers", i+1)
		}
		if o.Host == "" || o.Format == "tameng-agent" || strings.EqualFold(o.Host, ag.Name) {
			o.Host = ag.Name
		}
		if _, err := parse.Zone(o.Zone); err != nil {
			o.Zone = "" // a wrong zone is no reason to lose the record
		}
		// The agent keeps records while the server is away. The time at which it
		// has read them counts, but only within reason.
		if o.Time.IsZero() || o.Time.After(now) || now.Sub(o.Time) > 30*24*time.Hour {
			o.Time = now
		}
		shift := time.Duration(o.Shift) * time.Millisecond
		if shift.Abs() > 20*365*24*time.Hour {
			shift = 0
		}
		return ingest.Record{Source: "agent:" + ag.Name, Agent: ag.ID, Shift: shift, Host: event.Clip(o.Host, 200), Format: o.Format, File: o.File, Key: o.Key, Received: o.Time, Zone: o.Zone, Data: o.Data}, nil
	})
}

func (c *call) hello() (any, error) {
	in, err := read[wire.Hello](c)
	if err != nil {
		return nil, err
	}
	if err := checkCapabilities(in.Capabilities); err != nil {
		return nil, err
	}
	if len(in.Version) > 60 || len(in.OS) > 60 || len(in.Status) > 64<<10 || len(in.Inventory) > 512<<10 || len(in.Addresses) > 32 {
		return nil, invalid("the report is too long")
	}
	for _, x := range []json.RawMessage{in.Status, in.Inventory} {
		if x = bytes.TrimSpace(x); len(x) > 0 && x[0] != '{' {
			return nil, invalid("the status and the inventory are objects")
		}
	}
	ag := *c.who.agent
	ag.Version, ag.IP, ag.Capabilities, ag.Status = in.Version, c.who.IP, nonNil(in.Capabilities), in.Status
	if len(ag.Status) == 0 {
		ag.Status = json.RawMessage(`{}`)
	}
	if err := c.a.Store.SeenAgent(c.ctx, ag); err != nil {
		return nil, err
	}
	var addr []string
	for _, x := range in.Addresses {
		if ip, err := netip.ParseAddr(x); err == nil && !ip.IsLoopback() {
			addr = append(addr, ip.Unmap().WithZone("").String())
		}
	}
	if err := c.a.Store.SeeAsset(c.ctx, store.SeenAsset{Name: ag.Name, OS: in.OS, Agent: ag.ID, Addresses: addr, Inventory: in.Inventory, Last: time.Now()}); err != nil {
		return nil, err
	}
	work, err := c.a.Respond.ForAgent(c.ctx, ag.ID)
	if err != nil {
		return nil, err
	}
	out := wire.Orders{Actions: []wire.Order{}, Time: time.Now().UTC()}
	for _, w := range work {
		out.Actions = append(out.Actions, wire.Order{ID: w.ID, Kind: w.Kind, Target: w.Target, Params: w.Params, Status: w.Status})
	}
	return out, nil
}

func (c *call) result() (any, error) {
	in, err := read[wire.Result](c)
	if err != nil {
		return nil, err
	}
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	return nil, c.a.Respond.Done(c.ctx, c.who.agent.ID, id, in.OK, in.Result)
}

// Addresses lists those of this machine, which must never be blocked.
func Addresses() (out []netip.Addr) {
	l, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range l {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}
