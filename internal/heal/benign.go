package heal

import (
	_ "embed"
	"strings"
)

//go:embed benign.txt
var benignText string

// Benign is text that no virtual patch may match.
func Benign() []string { return strings.Split(strings.TrimSpace(benignText), "\n") }
