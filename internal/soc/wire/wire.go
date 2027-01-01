// Package wire holds what agents and the server say to each other.
package wire

import (
	"encoding/json"
	"time"
)

// Observation is one line of what an agent delivers.
type Observation struct {
	Key    string    `json:"key"` // the same when it is delivered again
	Time   time.Time `json:"time"`
	Host   string    `json:"host,omitempty"`
	Format string    `json:"format,omitempty"`
	File   string    `json:"file,omitempty"`
	Zone   string    `json:"zone,omitempty"`     // of the machine, such as +07:00, for times that do not say it
	Shift  int64     `json:"shift_ms,omitempty"` // how far the clock of the machine is behind that of the server; Time is corrected already
	Data   string    `json:"data"`
}

// Enroll asks to join.
type Enroll struct {
	Token        string   `json:"token"`
	Name         string   `json:"name"`
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	Version      string   `json:"version"`
	Capabilities []string `json:"capabilities"`
}

// Enrolled is the answer to Enroll. The token is only shown here.
type Enrolled struct {
	ID    string `json:"id"`
	Token string `json:"token"`
}

// Hello is the regular report of an agent about itself.
type Hello struct {
	Version      string          `json:"version"`
	OS           string          `json:"os"`
	Capabilities []string        `json:"capabilities"`
	Addresses    []string        `json:"addresses"`
	Status       json.RawMessage `json:"status"`
	Inventory    json.RawMessage `json:"inventory,omitempty"`
}

// Hole is one published weakness of an installed package that an update closes.
type Hole struct {
	ID    string  `json:"id"`              // usually a CVE number
	Score float64 `json:"score,omitempty"` // CVSS base score, 0 when nobody has given one
}

// Weakness is an installed package with its holes.
type Weakness struct {
	Package string `json:"package"` // the source package, as advisories name it
	Version string `json:"version"`
	Fixed   string `json:"fixed_version"` // closes all of them
	Holes   []Hole `json:"holes"`
}

// Vulnerabilities is everything that the last scan of an agent has found. What
// was reported before and is not in it any more is closed, unless Partial says
// that the list was cut.
type Vulnerabilities struct {
	Packages []Weakness `json:"packages"`
	Partial  bool       `json:"partial,omitempty"`
}

// Order is a measure that the agent has to carry out, or to take back.
type Order struct {
	ID     int64           `json:"id"`
	Kind   string          `json:"kind"`
	Target string          `json:"target"`
	Params json.RawMessage `json:"params"`
	Status string          `json:"status"` // running, or undoing
}

// Orders is the answer to Hello.
type Orders struct {
	Actions []Order   `json:"actions"`
	Time    time.Time `json:"time"`
}

// Result says how an order went.
type Result struct {
	OK     bool   `json:"ok"`
	Result string `json:"result"`
}

// Decision is something that has to be refused, or no longer.
type Decision struct {
	Seq    int64     `json:"seq"`
	Kind   string    `json:"kind"` // ip, network, user or session
	Value  string    `json:"value"`
	Active bool      `json:"active"`
	Until  time.Time `json:"until,omitzero"`
}

// Decisions is a list of them.
type Decisions struct {
	Items []Decision `json:"items"`
	Last  int64      `json:"last"`
	Full  bool       `json:"full"` // the list replaces everything known so far
}
