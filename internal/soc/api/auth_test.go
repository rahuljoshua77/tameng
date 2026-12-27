package api

import (
	"encoding/base32"
	"testing"
	"time"
)

// The values of RFC 6238, appendix B, cut to six digits.
func TestCodesOfTheSecondFactor(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got, err := totp(secret, at/totpStep); err != nil || got != want {
			t.Errorf("at %d: %s, not %s (%v)", at, got, want, err)
		}
	}
	var x usedCodes
	now := time.Unix(1111111111, 0)
	if !x.check(1, secret, " 050 471 ", now) || x.check(1, secret, "050471", now) {
		t.Error("a code works once")
	}
	if !x.check(2, secret, "050471", now.Add(20*time.Second)) || x.check(3, secret, "050471", now.Add(90*time.Second)) {
		t.Error("a code works for a short time")
	}
}

func TestPasswords(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil || !checkPassword(h, "correct horse battery") || checkPassword(h, "correct horse batterz") || checkPassword("", "") || checkPassword("nonsense", "x") {
		t.Errorf("%s %v", h, err)
	}
}

func TestNeighbours(t *testing.T) {
	if neighbours("2001:db8::1") != neighbours("2001:db8::ffff:1") || neighbours("2001:db8::1") == neighbours("2001:db8:0:1::1") || neighbours("192.0.2.1") != "192.0.2.1" {
		t.Error("a /64 counts as one address")
	}
}
