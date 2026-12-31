package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// TestKeycloakThroughTheInterface sends the lines of Keycloak the way a log
// shipper would, and expects the alerts that the documentation promises.
func TestKeycloakThroughTheInterface(t *testing.T) {
	x := start(t, nil)
	admin := x.admin()
	in := x.key(admin, "ingest")

	at := time.Now().UTC().Add(-10 * time.Minute)
	line := func(typ, ip, user, extra string) string {
		at = at.Add(2 * time.Second)
		return fmt.Sprintf(`%s INFO  [org.keycloak.events] (executor-thread-1) type="%s", realmId="shop", realmName="shop", clientId="web", userId="%s", ipAddress="%s"%s`,
			strings.Replace(at.Format("2006-01-02 15:04:05.000"), ".", ",", 1), typ, user, ip, extra)
	}
	var lines []string
	for range 16 { // guessing the password of one account
		lines = append(lines, line("LOGIN_ERROR", "203.0.113.9", "00000000-0000-0000-0000-000000000001", `, error="invalid_user_credentials", username="demo-user-1"`))
	}
	for i := 1; i <= 6; i++ { // resets asked for six accounts
		lines = append(lines, line("SEND_RESET_PASSWORD", "203.0.113.20", fmt.Sprintf("00000000-0000-0000-0000-00000000010%d", i), fmt.Sprintf(`, username="demo-user-%d"`, i)))
	}
	lines = append(lines,
		line("RESET_PASSWORD", "203.0.113.20", "00000000-0000-0000-0000-000000000101", `, username="demo-user-1"`),
		line("REMOVE_CREDENTIAL", "203.0.113.20", "00000000-0000-0000-0000-000000000101", ""),
	)
	x.deliver(admin, in, "keycloak", "keycloak", strings.Join(lines, "\n"))
	x.settle()

	var alerts listOf[store.Alert]
	admin.must("GET", "/alerts?limit=100", nil, &alerts)
	got := map[string]bool{}
	for _, a := range alerts.Items {
		got[a.RuleID] = true
	}
	for _, want := range []string{"login-brute-force", "keycloak-reset-flood", "keycloak-takeover"} {
		if !got[want] {
			t.Errorf("no alert %s, there are %v", want, got)
		}
	}
}
