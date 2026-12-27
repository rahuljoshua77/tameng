// Package attack knows the tactics and techniques of MITRE ATT&CK for
// Enterprise. techniques.tsv is made from the official STIX data by
// tools/attack-table.py.
//
// © 2026 The MITRE Corporation. This work is reproduced and distributed with
// the permission of The MITRE Corporation.
package attack

import (
	_ "embed"
	"slices"
	"strings"
)

// Version of ATT&CK that the table was made from.
const Version = "20.2"

//go:embed techniques.tsv
var source string

// Tactics in the order in which attacks usually go on.
var Tactics = []string{"reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation", "stealth",
	"defense-impairment", "credential-access", "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"}

// Technique is one of the more than 600 ways that ATT&CK describes.
type Technique struct {
	ID      string
	Name    string
	Tactics []string
}

var (
	known    = map[string]Technique{}
	replaced = map[string]string{} // withdrawn identifiers and what stands for them now
)

func init() {
	for l := range strings.Lines(source) {
		f := strings.Split(strings.TrimSpace(l), "\t")
		if to, ok := strings.CutPrefix(f[1], ">"); ok {
			replaced[f[0]] = to
		} else {
			known[f[0]] = Technique{f[0], f[1], strings.Split(f[2], ",")}
		}
	}
}

// Find returns a technique. A withdrawn identifier leads to its successor.
func Find(id string) (Technique, bool) {
	id = strings.ToUpper(id)
	if to, ok := replaced[id]; ok {
		id = to
	}
	t, ok := known[id]
	return t, ok
}

// Tactic returns the present names for a tactic. "Defense evasion" was split
// in ATT&CK 19; the techniques of a rule say which part is meant.
func Tactic(name string, techniques []string) []string {
	name = strings.ReplaceAll(strings.ToLower(name), "_", "-")
	if name != "defense-evasion" {
		if slices.Contains(Tactics, name) {
			return []string{name}
		}
		return nil
	}
	var out []string
	for _, part := range []string{"stealth", "defense-impairment"} {
		if slices.ContainsFunc(techniques, func(id string) bool { t, _ := Find(id); return slices.Contains(t.Tactics, part) }) {
			out = append(out, part)
		}
	}
	if out == nil {
		out = []string{"stealth"}
	}
	return out
}
