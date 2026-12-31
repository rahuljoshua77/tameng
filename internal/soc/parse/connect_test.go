package parse

import (
	"strings"
	"testing"
)

// The guide "Connect clouds, identity services and gateways" (docs/integration.md)
// tells relays and plugins what to deliver. These are those records, written
// after the documentation of each product with invented names and addresses.
func TestRecordsOfTheConnectGuide(t *testing.T) {
	set := NewSet(nil)
	trail := `{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","userName":"demo-user","arn":"arn:aws:iam::000000000000:user/demo-user"},"eventTime":"2026-12-27T08:00:00Z","eventSource":"cloudtrail.amazonaws.com","eventName":"StopLogging","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.9","requestParameters":{"name":"main"},"recipientAccountId":"000000000000"}`

	for _, c := range []struct {
		name, format, line string
		want               []string
	}{
		{"CloudTrail, after jq -c '.Records[]'", "cloudtrail", trail,
			[]string{"dataset=aws.cloudtrail", "action=StopLogging", "user.name=demo-user", "source.ip=203.0.113.9", "cloud.account.id=000000000000"}},
		{"the http-log plugin of Kong", "web-access", `{"client_ip":"192.0.2.7","request":{"method":"GET","uri":"/a?b=1","headers":{"host":"shop.example","user-agent":"x"}},"response":{"status":404},"started_at":1798353000123}`,
			[]string{"dataset=web.access", "source.ip=192.0.2.7", "http.request.method=GET", "http.response.status_code=404", "url.path=/a", "url.query=b=1", "url.domain=shop.example", "outcome=failure"}},
		{"audit log of Google Cloud, without a format", "", `{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","status":{},"authenticationInfo":{"principalEmail":"demo-user@example.com"},"requestMetadata":{"callerIp":"203.0.113.9","callerSuppliedUserAgent":"example-agent/1.0"},"serviceName":"iam.googleapis.com","methodName":"google.iam.admin.v1.CreateServiceAccountKey","resourceName":"projects/-/serviceAccounts/ci@proj-000.iam.gserviceaccount.com"},"resource":{"type":"project","labels":{"project_id":"proj-000"}},"timestamp":"2026-12-27T08:00:00Z","logName":"projects/proj-000/logs/cloudaudit.googleapis.com%2Factivity"}`,
			[]string{"dataset=gcp.audit", "action=google.iam.admin.v1.CreateServiceAccountKey", "user.name=demo-user@example.com", "source.ip=203.0.113.9", "outcome=success"}},
		{"load balancer of Google Cloud, without a format", "", `{"httpRequest":{"requestMethod":"GET","requestUrl":"https://shop.example/a?b=1","status":200,"userAgent":"x","remoteIp":"192.0.2.7"},"timestamp":"2026-12-27T08:00:00Z"}`,
			[]string{"dataset=web.access", "source.ip=192.0.2.7", "http.request.method=GET", "http.response.status_code=200"}},
		{"a sign-in that Entra exported to a storage account", "azure", `{"time":"2026-12-27T08:00:00Z","category":"SignInLogs","operationName":"Sign-in activity","tenantId":"00000000-0000-0000-0000-000000000000","resultType":"50126","properties":{"userPrincipalName":"demo-user@example.com","ipAddress":"203.0.113.9","status":{"errorCode":50126,"failureReason":"Invalid username or password"},"appDisplayName":"Demo App","userAgent":"example-agent/1.0","location":{"countryOrRegion":"ID"}}}`,
			[]string{"category=authentication", "action=login", "outcome=failure", "user.name=demo-user@example.com", "source.ip=203.0.113.9", "source.geo.country_iso_code=ID"}},
		{"an entry of the System Log of Okta", "okta", `{"eventType":"user.session.start","published":"2026-12-27T08:00:00.000Z","outcome":{"result":"FAILURE","reason":"VERIFICATION_ERROR"},"actor":{"alternateId":"demo-user@example.com"},"client":{"ipAddress":"203.0.113.9","userAgent":{"rawUserAgent":"example-agent/1.0"}}}`,
			[]string{"dataset=okta.system", "category=authentication", "action=login", "outcome=failure", "user.name=demo-user@example.com", "source.ip=203.0.113.9"}},
	} {
		e, err := set.Decode(Input{Format: c.format, Data: c.line, Received: now})
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		for _, w := range c.want {
			k, v, _ := strings.Cut(w, "=")
			if got := look(e, k); got != v {
				t.Errorf("%s: %s is %q, want %q", c.name, k, got, v)
			}
		}
	}

	// A file of CloudTrail is one object with all its events. It is no event, and
	// the guide says that it has to be unwrapped first.
	whole := `{"Records":[` + trail + `]}`
	if _, err := set.Decode(Input{Format: "cloudtrail", Data: whole, Received: now}); err == nil {
		t.Error("a whole file of CloudTrail was read as one event")
	}
	if e, err := set.Decode(Input{Data: whole, Received: now}); err == nil && e.Dataset == "aws.cloudtrail" {
		t.Error("a whole file of CloudTrail was recognised as CloudTrail")
	}
}
