package server

import (
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// TestConnectGuide delivers what the guide "Connect clouds, identity services and
// gateways" (docs/integration.md) tells a relay or a plugin to deliver, in the way
// it says, and expects what the guide promises. All names, addresses and accounts
// are invented.
func TestConnectGuide(t *testing.T) {
	x := start(t, nil)
	admin := x.admin()
	in := x.key(admin, "ingest")
	stamp := time.Now().UTC().Add(-time.Minute)

	trail := func(name string) string {
		return fmt.Sprintf(`{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","userName":"demo-user","arn":"arn:aws:iam::000000000000:user/demo-user"},"eventTime":%q,"eventSource":"cloudtrail.amazonaws.com","eventName":%q,"awsRegion":"us-east-1","sourceIPAddress":"203.0.113.9","requestParameters":{"name":"main"},"recipientAccountId":"000000000000"}`, stamp.Format(time.RFC3339), name)
	}
	alerts := func() map[string]bool {
		var l listOf[store.Alert]
		admin.must("GET", "/alerts?limit=100", nil, &l)
		got := map[string]bool{}
		for _, a := range l.Items {
			got[a.RuleID] = true
		}
		return got
	}
	events := func(query string) int {
		var ev struct{ Items []map[string]any }
		admin.must("GET", "/events?"+query, nil, &ev)
		return len(ev.Items)
	}

	// A file of CloudTrail is one object with all its events. Delivered whole it is
	// no event: the guide says that it ends up under "Not understood", and that the
	// relay has to unwrap it.
	whole := x.deliver(admin, in, "aws-whole", "cloudtrail", fmt.Sprintf(`{"Records":[%s]}`, trail("StopLogging")))
	x.settle()
	x.until("the whole file among the records that were not understood", func() bool {
		var dead listOf[store.DeadLetter]
		admin.must("GET", "/dead-letters", nil, &dead)
		return dead.Total == 1 && len(dead.Items) == 1 && dead.Items[0].Source == whole
	})
	if alerts()["aws-logging-stopped"] {
		t.Error("a file of CloudTrail that was not unwrapped was read as events")
	}

	// Unwrapped, which is what jq -c '.Records[]' and the Lambda function do, the
	// same event is read, and logging that is stopped raises an alert.
	x.deliver(admin, in, "aws-prod", "cloudtrail", trail("StopLogging")+"\n"+trail("DescribeTrails"))
	x.settle()
	if got := alerts(); !got["aws-logging-stopped"] {
		t.Errorf("no alert aws-logging-stopped for CloudTrail, there are %v", got)
	}

	// Kong sends a JSON array when it batches. The server takes it as it is.
	kong := func(ip, uri string, status int) string {
		return fmt.Sprintf(`{"client_ip":%q,"request":{"method":"GET","uri":%q,"headers":{"host":"shop.example.com","user-agent":"demo-agent/1.0"}},"response":{"status":%d},"started_at":%d}`, ip, uri, status, stamp.UnixMilli())
	}
	var out struct{ Accepted int }
	in.must("POST", "/ingest?source=kong&format=web-access", "["+kong("203.0.113.7", "/a?b=1", 200)+","+kong("203.0.113.8", "/c", 404)+"]", &out)
	if out.Accepted != 2 {
		t.Fatalf("%d records of the batch of Kong were accepted, want 2", out.Accepted)
	}
	x.settle()
	if n := events("dataset=web.access&source=" + url.QueryEscape("http:"+in.name+"/kong")); n != 2 {
		t.Errorf("%d access events of Kong, want 2", n)
	}

	// The Cloud Function of the guide sends the entries of Cloud Logging without a
	// format. Each record is recognised by itself: the audit log as such, and the log
	// of the load balancer as an access log.
	audit := fmt.Sprintf(`{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","status":{},"authenticationInfo":{"principalEmail":"demo-user@example.com"},"requestMetadata":{"callerIp":"203.0.113.9","callerSuppliedUserAgent":"example-agent/1.0"},"serviceName":"iam.googleapis.com","methodName":"google.iam.admin.v1.CreateServiceAccountKey","resourceName":"projects/-/serviceAccounts/ci@proj-000.iam.gserviceaccount.com"},"resource":{"type":"project","labels":{"project_id":"proj-000"}},"timestamp":%q,"logName":"projects/proj-000/logs/cloudaudit.googleapis.com%%2Factivity"}`, stamp.Format(time.RFC3339))
	balancer := fmt.Sprintf(`{"httpRequest":{"requestMethod":"GET","requestUrl":"https://shop.example.com/a?b=1","status":200,"userAgent":"demo-agent/1.0","remoteIp":"203.0.113.7"},"timestamp":%q}`, stamp.Format(time.RFC3339))
	x.deliver(admin, in, "gcp-prod", "", audit+"\n"+balancer)
	x.settle()
	if got := alerts(); !got["gcp-service-account-key"] {
		t.Errorf("no alert gcp-service-account-key for the audit log of Google Cloud, there are %v", got)
	}
	if n := events("dataset=web.access&source=" + url.QueryEscape("http:"+in.name+"/gcp-prod")); n != 1 {
		t.Errorf("%d access events from the load balancer of Google Cloud, want 1", n)
	}
}
