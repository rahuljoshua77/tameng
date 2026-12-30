package core

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

const passwordRounds = 600_000 // what OWASP recommends for PBKDF2 with SHA-256

// HashPassword prepares a password for storing.
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return HashPasswordWith(password, salt, passwordRounds)
}

// HashPasswordWith is HashPassword with a given salt and number of rounds.
func HashPasswordWith(password string, salt []byte, n int) (string, error) {
	k, err := pbkdf2.Key(sha256.New, password, salt, n, 32)
	if err != nil {
		return "", err
	}
	e := base64.RawStdEncoding
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", n, e.EncodeToString(salt), e.EncodeToString(k)), nil
}

// CheckPassword compares a password with what HashPassword returned.
func CheckPassword(stored, password string) bool {
	salt, n, ok := readHash(stored)
	if !ok {
		return false
	}
	have, err := HashPasswordWith(password, salt, n)
	return err == nil && subtle.ConstantTimeCompare([]byte(have), []byte(stored)) == 1
}

// IsPasswordHash reports whether a text is what HashPassword returns.
func IsPasswordHash(s string) bool { _, _, ok := readHash(s); return ok }

func readHash(stored string) (salt []byte, n int, ok bool) {
	p := strings.Split(stored, "$")
	if len(p) != 4 || p[0] != "pbkdf2-sha256" {
		return nil, 0, false
	}
	n, err := strconv.Atoi(p[1])
	salt, err2 := base64.RawStdEncoding.DecodeString(p[2])
	return salt, n, err == nil && err2 == nil && n >= 1 && n <= 10_000_000
}

// Equal compares two secrets without telling by the time how much of them agrees.
func Equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
