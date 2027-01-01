package core

import (
	"strings"
	"testing"
)

func TestRedactNamesWithAPrefix(t *testing.T) {
	for _, s := range []string{"new_password=synthetic1", "access_token=synthetic1", "client_secret: synthetic1", `"accessToken":"synthetic1"`, "newPassword=synthetic1"} {
		if got := Redact(s); strings.Contains(got, "synthetic1") {
			t.Errorf("%q was not masked: %q", s, got)
		}
	}
	for _, s := range []string{"NOPASSWD: ALL", "compass: north", "tokens=many"} {
		if got := Redact(s); got != s {
			t.Errorf("%q became %q", s, got)
		}
	}
}
