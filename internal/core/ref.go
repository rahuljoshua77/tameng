package core

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
)

// NewRef returns the short code that links a refused visitor to an incident.
func NewRef() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return strings.ToUpper(hex.EncodeToString(b))
}
