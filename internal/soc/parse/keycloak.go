package parse

import (
	"cmp"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
)

// Keycloak writes two kinds of events: what users do (logins, password resets,
// changes of credentials) and what administrators change. The log listener
// writes them as one line, the Admin REST API returns them as JSON, and a
// Keycloak that logs JSON wraps the line in a record. All three end up as the same
// event, and a login is a login for every rule about guessing and spraying.

var (
	reKCAnchor   = regexp.MustCompile(`(?:^|[\s\])])((?:type|operationType)=["']?[A-Za-z_]+["']?, realmId=.*)$`)
	reKCTime     = regexp.MustCompile(`^(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?)`)
	reKCPair     = regexp.MustCompile(`^(\w+)=("[^"]*"|'[^']*'|[^,\s]*)(?:, |$)`)
	reKCType     = regexp.MustCompile(`^[A-Z][A-Z_]{2,80}$`)
	reKCPersonal = regexp.MustCompile(`(, (?:(?:previous_|updated_)?(?:email|first_name|last_name)|identity_provider_identity)=)(?:"[^"]*"|'[^']*'|[^,]*)`)
	reKCUser     = regexp.MustCompile(`(?:^|, )username=(?:"([^"]*)"|'([^']*)'|([^,]*))`)
	reKCLevel    = regexp.MustCompile(`^\d{4}-\d\d-\d\d[ T][\d:.,]+\s+([A-Z]{4,5})\s`)
)

// kcPersonal are the details of an event that name a person. A rule has no use
// for them, and the user of an event is known by username and id.
var kcPersonal = []string{"email", "first_name", "last_name", "previous_email", "updated_email", "previous_first_name", "updated_first_name", "previous_last_name", "updated_last_name", "identity_provider_identity"}

// The fields that Keycloak writes before the details, which a visitor can
// influence. Only these are read from the front of a line.
var kcFixed = map[string]bool{"type": true, "operationType": true, "realmId": true, "realmName": true, "clientId": true, "userId": true, "sessionId": true, "ipAddress": true, "error": true, "resourceType": true, "resourcePath": true}

type kcRecord struct {
	admin                                            bool
	kind, realm, client, user, ip, errText, username string
	resourceType, resourcePath                       string
	privileged, forged                               bool
}

func keycloak(in *Input) (*event.Event, bool, error) {
	e, ok, err := keycloakRead(in)
	if !ok && err == nil && in.Format == "keycloak" {
		// The whole log of Keycloak is read, and events are only a part of it.
		// What is not an event is kept as it is, as for every other format.
		return keycloakPlain(in), true, nil
	}
	return e, ok, err
}

func keycloakPlain(in *Input) *event.Event {
	e := &event.Event{Dataset: "keycloak.log", Category: event.Other, Message: in.Data, Log: event.Log{Product: "keycloak", Service: "server"}}
	at, level := reKCTime.FindString(in.Data), ""
	if m := reKCLevel.FindStringSubmatch(in.Data); m != nil {
		level = m[1]
	}
	if o, ok := in.object(); ok { // Keycloak with JSON logs
		e.Message, at, level = o.str("message"), o.str("timestamp"), o.str("level")
		if e.Message == "" {
			e.Message = in.Data
		}
	}
	e.Time = when(strings.Replace(at, ",", ".", 1), in.Zone)
	e.Set("log.level", strings.ToLower(level))
	return e
}

func keycloakRead(in *Input) (*event.Event, bool, error) {
	if o, ok := in.object(); ok {
		if strings.HasPrefix(o.str("loggerName"), "org.keycloak.events") && o.str("message") != "" { // Keycloak with JSON logs
			x, ok := in.within(o.str("message"))
			if !ok {
				return nil, false, nil
			}
			e, ok := keycloakLine(&x, when(o.str("timestamp"), in.Zone))
			if ok {
				e.Host = o.str("hostName")
			}
			return e, ok, nil
		}
		return keycloakJSON(in, o)
	}
	e, ok := keycloakLine(in, time.Time{})
	return e, ok, nil
}

func keycloakLine(in *Input, at time.Time) (*event.Event, bool) {
	// Every line of every log comes here, and the pattern is slow to say no.
	if !strings.Contains(in.Data, ", realmId=") {
		return nil, false
	}
	m := reKCAnchor.FindStringSubmatchIndex(in.Data)
	if m == nil {
		return nil, false
	}
	rest := in.Data[m[2]:]
	r := kcRecord{}
	seen := map[string]string{}
	s := rest
	for { // the fixed part, up to the first detail
		p := reKCPair.FindStringSubmatch(s)
		if p == nil || !kcFixed[p[1]] {
			break
		}
		if _, dup := seen[p[1]]; dup {
			r.forged = true // a real line has each of them once
		} else {
			seen[p[1]] = kcClean(strings.Trim(p[2], `"'`))
		}
		s = s[len(p[0]):]
	}
	if seen["ipAddress"] == "" && strings.Contains(rest, ", ipAddress=") {
		r.forged = true // the text of a visitor ended the part that Keycloak wrote
	}
	if u := reKCUser.FindStringSubmatch(s); u != nil { // the details: only the name is of interest
		r.username = strings.Trim(u[1]+u[2]+u[3], " ")
	}
	r.kind, r.admin = seen["type"], false
	if v, ok := seen["operationType"]; ok {
		r.kind, r.admin = v, true
	}
	r.realm, r.client, r.user, r.ip, r.errText = cmp.Or(seen["realmName"], seen["realmId"]), seen["clientId"], seen["userId"], seen["ipAddress"], seen["error"]
	r.resourceType, r.resourcePath = seen["resourceType"], seen["resourcePath"]
	// The e-mail address and the names of a person are of no use to a rule.
	message := reKCPersonal.ReplaceAllString(in.Data, "${1}[omitted]")
	if i := strings.Index(rest, ", representation="); i >= 0 { // what was changed may hold personal data
		r.privileged = kcPrivileged(r.realm, rest[i:])
		message = reKCPersonal.ReplaceAllString(in.Data[:m[2]+i], "${1}[omitted]") + ", representation=[omitted]"
	}
	if at.IsZero() {
		if t := reKCTime.FindString(in.Data); t != "" {
			at = when(strings.Replace(t, ",", ".", 1), in.Zone)
		}
	}
	return r.event(at, message), true
}

func keycloakJSON(in *Input, o object) (*event.Event, bool, error) {
	if !o.has("realmId") {
		return nil, false, nil
	}
	r := kcRecord{realm: cmp.Or(o.str("realmName"), o.str("realmId")), errText: o.str("error"), username: o.str("details.username")}
	switch {
	case o.has("operationType") && o.has("resourceType"):
		r.admin, r.kind = true, o.str("operationType")
		r.client, r.user, r.ip = o.str("authDetails.clientId"), o.str("authDetails.userId"), o.str("authDetails.ipAddress")
		r.resourceType, r.resourcePath = o.str("resourceType"), o.str("resourcePath")
		r.privileged = kcPrivileged(r.realm, o.str("representation"))
	case reKCType.MatchString(o.str("type")) && (o.has("ipAddress") || o.has("clientId") || o.has("userId")):
		r.kind, r.client, r.user, r.ip = o.str("type"), o.str("clientId"), o.str("userId"), o.str("ipAddress")
	default:
		return nil, false, nil
	}
	delete(o, "representation")
	if d, ok := o["details"].(map[string]any); ok {
		for _, k := range kcPersonal {
			delete(d, k)
		}
	}
	message := in.Data
	if b, err := json.Marshal(o); err == nil {
		message = string(b)
	}
	return r.event(when(o.str("time"), in.Zone), message), true, nil
}

// kcClean reads what Keycloak writes for a value that it does not have.
func kcClean(v string) string {
	if v == "null" {
		return ""
	}
	return v
}

// kcPrivileged says whether a role mapping gives the rights over a whole realm:
// realm-admin, or the role admin of the master realm, which reaches all realms.
func kcPrivileged(realm, representation string) bool {
	r := strings.ReplaceAll(representation, `\`, "")
	return strings.Contains(r, `"name":"realm-admin"`) || realm == "master" && strings.Contains(r, `"name":"admin"`) && strings.Contains(r, `"clientRole":false`)
}

func (r kcRecord) event(at time.Time, message string) *event.Event {
	e := &event.Event{Time: at, Dataset: "keycloak.events", Category: event.Configuration, Action: r.kind, Outcome: outcome(r.errText == ""), Message: message, Log: event.Log{Product: "keycloak", Service: "events"}}
	if r.admin {
		e.Dataset, e.Log.Service = "keycloak.admin", "admin"
		e.Set("keycloak.operation", r.kind)
		e.Set("keycloak.resource_type", r.resourceType)
		e.Set("keycloak.resource_path", r.resourcePath)
		if r.privileged {
			e.Set("keycloak.privileged", "true")
		}
	} else {
		e.Set("keycloak.event", r.kind)
	}
	e.Set("keycloak.realm", r.realm)
	e.Set("keycloak.client", r.client)
	e.Set("event.reason", r.errText)
	name := r.username
	if name == "" {
		name = r.user
	}
	if r.kind == "CLIENT_LOGIN_ERROR" && name == "" {
		name = r.client
	}
	if r.forged {
		// Somebody put text of their own in front of the address. Nothing that
		// follows can be trusted, and nobody may be blocked for it.
		e.Set("keycloak.forged", "true")
		return e
	}
	e.Set("user.name", name)
	e.Set("keycloak.user", r.user)
	from(e, r.ip)
	switch r.kind {
	case "LOGIN":
		signedIn(e, true, "")
	case "LOGIN_ERROR", "CLIENT_LOGIN_ERROR":
		signedIn(e, false, "")
	}
	return e
}
