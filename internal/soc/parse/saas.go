package parse

import (
	"strings"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
)

// Services where people log in and administer. Their logins become the same kind
// of event as any other, so the rules about guessing, spraying and new countries
// hold for them at once.

func signedIn(e *event.Event, ok bool, country string) {
	e.Category, e.Action, e.Outcome, e.Log.Category = event.Authentication, "login", outcome(ok), "authentication"
	if len(country) == 2 {
		e.Set("source.geo.country_iso_code", strings.ToUpper(country))
	}
}

func from(e *event.Event, address string) {
	if ip := event.Address(address); ip != "" {
		e.Set("source.ip", ip)
	}
}

// github reads the audit log of an organisation or enterprise, streamed or exported.
func github(in *Input) (*event.Event, bool, error) {
	o, ok := parseObject(in.Data)
	if !ok || !strings.Contains(o.str("action"), ".") || !o.has("actor") || !o.has("_document_id") && !o.has("operation_type") && !o.has("actor_location") {
		return nil, false, nil
	}
	at := o.str("@timestamp")
	if at == "" {
		at = o.str("created_at")
	}
	e := &event.Event{Time: when(at, in.Zone), Dataset: "github.audit", Category: event.Configuration, Action: o.str("action"), Outcome: "success", Message: in.Data, Log: event.Log{Product: "github", Service: "audit"}}
	o.copyTo(e, "user.name", "actor", "github.org", "org", "github.repo", "repo", "github.visibility", "visibility", "github.permission", "permission", "user.target.name", "user", "user_agent.original", "user_agent", "github.name", "name", "source.geo.country_iso_code", "actor_location.country_code")
	from(e, o.str("actor_ip"))
	return e, true, nil
}

// azure reads what Azure Monitor and Microsoft Entra export: sign-ins, and changes
// of resources and of the directory.
func azure(in *Input) (*event.Event, bool, error) {
	o, ok := parseObject(in.Data)
	if !ok || !o.has("category") || !o.has("operationName") || !o.has("resourceId") && !o.has("tenantId") {
		return nil, false, nil
	}
	action := o.str("operationName")
	if v := o.str("operationName.value"); v != "" {
		action = v
	}
	result := strings.ToLower(o.str("resultType"))
	e := &event.Event{Time: when(o.str("time"), in.Zone), Dataset: "azure." + strings.ToLower(o.str("category")), Category: event.Configuration, Action: action, Outcome: outcome(!strings.HasPrefix(result, "fail") && !strings.HasPrefix(result, "client") && result != "failure"), Message: in.Data, Log: event.Log{Product: "azure", Service: "activity"}}
	o.copyTo(e, "azure.operation", "operationName", "azure.resource", "resourceId", "cloud.account.id", "tenantId", "event.reason", "resultDescription", "user.name", "identity.claims.name", "user.name", "properties.initiatedBy.user.userPrincipalName", "user.target.name", "properties.targetResources.0.userPrincipalName")
	if c, ok := o.at("identity.claims").(map[string]any); ok { // names of claims contain dots
		for _, k := range []string{"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name", "appid"} {
			if v := scalar(c[k]); v != "" && e.Get("user.name") == "" {
				e.Set("user.name", v)
			}
		}
	}
	from(e, o.str("callerIpAddress"))
	if strings.HasSuffix(o.str("category"), "SignInLogs") {
		e.Log.Service = "signin"
		o.copyTo(e, "user_agent.original", "properties.userAgent", "azure.app", "properties.appDisplayName", "event.reason", "properties.status.failureReason")
		e.Set("user.name", o.str("properties.userPrincipalName"))
		from(e, o.str("properties.ipAddress"))
		code := o.str("properties.status.errorCode")
		signedIn(e, code == "0" || code == "" && result == "0", o.str("properties.location.countryOrRegion"))
	}
	return e, true, nil
}

func okta(in *Input) (*event.Event, bool, error) {
	o, ok := parseObject(in.Data)
	if !ok || !o.has("eventType") || !o.has("published") || !o.has("outcome.result") {
		return nil, false, nil
	}
	good := o.str("outcome.result") == "SUCCESS" || o.str("outcome.result") == "ALLOW"
	e := &event.Event{Time: when(o.str("published"), in.Zone), Dataset: "okta.system", Category: event.Configuration, Action: o.str("eventType"), Outcome: outcome(good), Message: in.Data, Log: event.Log{Product: "okta", Service: "system"}}
	o.copyTo(e, "okta.event", "eventType", "user.name", "actor.alternateId", "user_agent.original", "client.userAgent.rawUserAgent", "event.reason", "outcome.reason")
	from(e, o.str("client.ipAddress"))
	if l, ok := o["target"].([]any); ok && len(l) > 0 {
		if m, ok := l[0].(map[string]any); ok {
			e.Set("user.target.name", scalar(m["alternateId"]))
		}
	}
	if t := o.str("eventType"); t == "user.session.start" || t == "user.authentication.auth_via_mfa" && !good {
		signedIn(e, good, "")
	}
	return e, true, nil
}

// workspace reads the activities of Google Workspace.
func workspace(in *Input) (*event.Event, bool, error) {
	o, ok := parseObject(in.Data)
	if !ok || !strings.HasSuffix(o.str("kind"), "reports#activity") {
		return nil, false, nil
	}
	e := &event.Event{Time: when(o.str("id.time"), in.Zone), Dataset: "google_workspace." + o.str("id.applicationName"), Category: event.Configuration, Outcome: "success", Message: in.Data, Log: event.Log{Product: "google_workspace", Service: o.str("id.applicationName")}}
	o.copyTo(e, "user.name", "actor.email")
	from(e, o.str("ipAddress"))
	if l, ok := o["events"].([]any); ok && len(l) > 0 {
		if m, ok := l[0].(map[string]any); ok {
			e.Action = scalar(m["name"])
			if ps, ok := m["parameters"].([]any); ok {
				for _, p := range ps {
					if p, ok := p.(map[string]any); ok && len(e.Fields) < 60 {
						e.Set("google_workspace."+strings.ToLower(scalar(p["name"])), scalar(p["value"]))
					}
				}
			}
		}
	}
	e.Set("google_workspace.event", e.Action)
	switch e.Action {
	case "login_success":
		signedIn(e, true, "")
	case "login_failure":
		signedIn(e, false, "")
	}
	return e, true, nil
}
