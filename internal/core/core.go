// Package core holds the types every other package shares: the attack-method
// catalogue, detection signals, redaction and pseudonyms.
package core

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// Clock is injectable so slow attacks (hours between requests) are testable.
type Clock func() time.Time

// Family is an independence class. Two signals of the same family are assumed
// to be correlated; only different families corroborate each other.
type Family string

const (
	FamSignature Family = "signature" // a known payload shape
	FamProtocol  Family = "protocol"  // malformed or abusive HTTP/JWT/GraphQL
	FamProfile   Family = "profile"   // deviates from what this route normally receives
	FamBehaviour Family = "behaviour" // pattern across many requests
	FamDecoy     Family = "decoy"     // touched something no legitimate user can know
	FamResponse  Family = "response"  // the upstream response shows damage
	FamPatch     Family = "patch"     // a virtual patch matched
	FamAI        Family = "ai"        // model opinion; can never deny on its own
)

// Signal is one piece of evidence about one request.
type Signal struct {
	Rule       string  `json:"rule"`
	Method     string  `json:"method"`
	Family     Family  `json:"family"`
	Confidence float64 `json:"confidence"`
	Where      string  `json:"where"`
	Evidence   string  `json:"evidence"` // redacted before it is stored here
	Decisive   bool    `json:"decisive,omitempty"`
	Retry      int     `json:"-"` // seconds until a visitor who sent too many requests may try again; 0 for any other signal
}

// Method is one attack technique that Tameng knows.
type Method struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Stage    string   `json:"stage"` // recon | probe | exploit | impact
	Severity int      `json:"severity"`
	Attack   []string `json:"attack"`
	CWE      []string `json:"cwe"`
	WSTG     []string `json:"wstg"`
	Attacker string   `json:"attacker"`
	Defence  string   `json:"defence"`
	Fix      string   `json:"fix"`
	Status   string   `json:"status"` // covered | partial | outside
}

//go:embed catalog.json
var catalogJSON []byte

var loadCatalog = sync.OnceValue(func() []Method {
	var m []Method
	if err := json.Unmarshal(catalogJSON, &m); err != nil {
		panic(fmt.Sprintf("embedded catalogue is invalid: %v", err))
	}
	return m
})

var methodIndex = sync.OnceValue(func() map[string]Method {
	idx := map[string]Method{}
	for _, m := range loadCatalog() {
		idx[m.ID] = m
	}
	return idx
})

// Catalog returns every known attack method.
func Catalog() []Method { return loadCatalog() }

// MethodByID looks a method up; ok is false for an unknown id.
func MethodByID(id string) (Method, bool) { m, ok := methodIndex()[id]; return m, ok }

// StageRank orders the kill chain so an actor's progress can be compared.
func StageRank(stage string) int {
	switch stage {
	case "recon":
		return 1
	case "probe":
		return 2
	case "exploit":
		return 3
	case "impact":
		return 4
	}
	return 0
}
