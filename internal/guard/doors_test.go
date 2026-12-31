package guard

import (
	"testing"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// The hash is written out in the code. It has to stay a real one with as many
// rounds as those of the users, or the time of an answer tells who exists.
func TestTheHashForNobodyIsReal(t *testing.T) {
	if !core.CheckPassword(noUser, "nobody") {
		t.Fatal("noUser is not the hash of its password")
	}
	own, err := core.HashPassword("x")
	if err != nil {
		t.Fatal(err)
	}
	if rounds(own) != rounds(noUser) {
		t.Fatalf("a user has %s rounds, nobody has %s", rounds(own), rounds(noUser))
	}
}

func rounds(hash string) string {
	for i, n := 0, 0; i < len(hash); i++ {
		if hash[i] == '$' {
			if n++; n == 2 {
				return hash[len("pbkdf2-sha256$"):i]
			}
		}
	}
	return ""
}
