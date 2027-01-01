package parse

import (
	"strings"
	"testing"
)

// The log of Keycloak holds much more than events. When the format is named,
// every line is kept; without a name, only events are taken for Keycloak.
func TestKeycloakNamedFormatKeepsOtherLines(t *testing.T) {
	startup := `2026-12-01 08:00:00,123 INFO  [io.quarkus] (main) Keycloak 26.0.0 on JVM started in 9.1s`
	s := &Set{}
	e, err := s.Decode(Input{Format: "keycloak", Data: startup})
	if err != nil {
		t.Fatal(err)
	}
	if e.Dataset != "keycloak.log" || e.Get("log.level") != "info" || e.Time.IsZero() {
		t.Errorf("a named format keeps the line: %+v", e)
	}
	if e, err := s.Decode(Input{Data: startup}); err == nil && e.Dataset == "keycloak.log" {
		t.Error("without a name, a line that is no event must not be taken for Keycloak")
	}
}

// The events of a profile update and of a link to another identity carry the
// names of a person. A rule needs only the user name and the id.
func TestKeycloakKeepsNoNames(t *testing.T) {
	for _, line := range []string{
		`2026-12-01 08:00:00,123 INFO  [org.keycloak.events] (executor-thread-1) type="UPDATE_PROFILE", realmId="shop", clientId="web", userId="u1", ipAddress="203.0.113.9", username="alice", previous_first_name="Fakefirst", updated_first_name="Fakesecond", previous_last_name="Fakelast", updated_last_name="Fakenext", updated_email="alice@example.com", identity_provider_identity="link-00000@example.com"`,
		`{"time":1796112000000,"type":"UPDATE_PROFILE","realmId":"shop","clientId":"web","userId":"u1","ipAddress":"203.0.113.9","details":{"username":"alice","first_name":"Fakefirst","last_name":"Fakelast","previous_first_name":"Fakesecond","updated_last_name":"Fakenext","updated_email":"alice@example.com","identity_provider_identity":"link-00000@example.com"}}`,
	} {
		e, err := (&Set{}).Decode(Input{Data: line})
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"Fakefirst", "Fakesecond", "Fakelast", "Fakenext", "example.com"} {
			if strings.Contains(e.Message, name) {
				t.Errorf("%q: %s is kept in %q", line[:40], name, e.Message)
			}
		}
		if e.Get("user.name") != "alice" {
			t.Errorf("%q: the user is lost: %q", line[:40], e.Get("user.name"))
		}
	}
}

func TestKeycloakKeepsNoEmailAddress(t *testing.T) {
	for _, line := range []string{
		`2026-12-01 08:00:00,123 INFO  [org.keycloak.events] (executor-thread-1) type="SEND_RESET_PASSWORD", realmId="shop", clientId="web", userId="u1", ipAddress="203.0.113.9", username="alice", email="alice@example.com"`,
		`{"time":1796112000000,"type":"SEND_RESET_PASSWORD","realmId":"shop","clientId":"web","userId":"u1","ipAddress":"203.0.113.9","details":{"username":"alice","email":"alice@example.com"}}`,
	} {
		e, err := (&Set{}).Decode(Input{Data: line})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(e.Message, "example.com") || e.Get("user.name") != "alice" {
			t.Errorf("%q: the address is kept, or the user is lost: %q, %q", line[:40], e.Message, e.Get("user.name"))
		}
	}
}
