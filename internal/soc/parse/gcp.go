package parse

import (
	"strings"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
)

// gcpAudit reads an entry of the audit log of Google Cloud as Cloud Logging
// exports it to a sink, a Pub/Sub topic or a bucket. Who did it, from where and
// with what is in protoPayload; the request is kept as fields so that rules can
// look at a source range or a policy.
func gcpAudit(in *Input) (*event.Event, bool, error) {
	o, ok := parseObject(in.Data)
	if !ok || !o.has("protoPayload.methodName") || !o.has("protoPayload.serviceName") {
		return nil, false, nil
	}
	code := o.str("protoPayload.status.code")
	e := &event.Event{Time: when(o.str("timestamp"), in.Zone), Dataset: "gcp.audit", Category: event.Configuration, Action: o.str("protoPayload.methodName"),
		Outcome: outcome(code == "" || code == "0"), Message: in.Data, Log: event.Log{Product: "gcp", Service: "audit"}}
	o.copyTo(e, "methodName", "protoPayload.methodName", "serviceName", "protoPayload.serviceName", "resourceName", "protoPayload.resourceName",
		"user.name", "protoPayload.authenticationInfo.principalEmail", "user_agent.original", "protoPayload.requestMetadata.callerSuppliedUserAgent",
		"status.code", "protoPayload.status.code", "event.reason", "protoPayload.status.message", "cloud.account.id", "resource.labels.project_id")
	if ip := event.Address(o.str("protoPayload.requestMetadata.callerIp")); ip != "" {
		e.Set("source.ip", ip)
	} else {
		e.Set("source.domain", o.str("protoPayload.requestMetadata.callerIp"))
	}
	e.Set("user.type", "user")
	if strings.HasSuffix(e.Get("user.name"), ".gserviceaccount.com") {
		e.Set("user.type", "service_account")
	}
	if log := o.str("logName"); log != "" {
		e.Set("gcp.log", log[strings.LastIndexAny(log, "/F")+1:]) // cloudaudit.googleapis.com%2Factivity -> activity
	}
	// Workspace sends its logins the same way.
	if e.Get("serviceName") == "login.googleapis.com" {
		switch m := e.Action[strings.LastIndexByte(e.Action, '.')+1:]; m {
		case "loginSuccess", "loginFailure":
			signedIn(e, m == "loginSuccess", "")
		}
	}
	if p, ok := o.at("protoPayload.request").(map[string]any); ok {
		flatten(e, "request", p, 80)
	}
	return e, true, nil
}
