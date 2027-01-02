package maze

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The services of the invented environment, in the order in which one leads to
// the next.
const (
	Wiki       = "wiki"
	Git        = "git"
	CI         = "ci"
	Vault      = "vault"
	Database   = "database"
	Storage    = "storage"
	Monitoring = "monitoring"
)

// Service is one part of the invented environment.
type Service struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Path  string `json:"path"`
	Gated bool   `json:"gated"` // opens only with a credential from the service before it
	About string `json:"about"`
}

// Services lists what can be switched on and off. The console and the API, which
// answer every other address, are always there.
func Services() []Service {
	return []Service{
		{Wiki, "Wiki", "/wiki", false, "Runbooks that name the repository of each system."},
		{Git, "Repositories", "/git", false, "Code and commit messages that point at the build jobs."},
		{CI, "Build jobs", "/ci", false, "Job logs that print a credential for the vault."},
		{Vault, "Secret store", "/internal/vault", true, "Gives the credential of the database."},
		{Database, "Database console", "/internal/db", true, "Tables of invented records, and where the backups go."},
		{Storage, "Backups", "/backups", false, "Dumps and environment files that name the monitoring."},
		{Monitoring, "Monitoring", "/monitoring", false, "Dashboards and alerts that point at the next system."},
	}
}

// Profile is what the invented company looks like.
type Profile struct {
	Name    string   `json:"name"`
	Title   string   `json:"title"`   // stands on the pages
	Systems []string `json:"systems"` // what the company runs; each has its own repository, jobs and secrets
}

// Builtin are the profiles that need no configuration.
func Builtin() []Profile {
	return []Profile{
		{"generic", "Internal platform", []string{"portal", "billing", "reports", "sync", "mail", "search"}},
		{"commerce", "Commerce operations", []string{"checkout", "catalogue", "orders", "shipping", "loyalty", "support"}},
		{"fintech", "Payments operations", []string{"ledger", "payouts", "transfers", "statements", "risk", "reconcile"}},
		{"saas", "Service operations", []string{"auth", "billing", "tenants", "webhooks", "search", "analytics"}},
	}
}

// DefaultDepth is how many systems one leads to the next before the trail ends.
const (
	DefaultDepth = 5
	MaxDepth     = 12
	maxProfiles  = 8
	minSystems   = 3
	maxSystems   = 24
)

var (
	reProfile = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	reSystem  = regexp.MustCompile(`^[a-z][a-z0-9]{1,15}$`)
)

// Profiles returns the built-in profiles and those of the configuration.
func Profiles(own []Profile) []Profile { return append(Builtin(), own...) }

// Find returns the profile with that name, or the first built-in one.
func Find(name string, own []Profile) Profile {
	all := Profiles(own)
	if i := slices.IndexFunc(all, func(p Profile) bool { return p.Name == name }); i >= 0 {
		return all[i]
	}
	return all[0]
}

// Names are the names of all profiles.
func Names(own []Profile) (out []string) {
	for _, p := range Profiles(own) {
		out = append(out, p.Name)
	}
	return out
}

// ValidateProfiles checks the profiles of the configuration. Their text ends up
// in pages and addresses, so it is kept to plain letters.
func ValidateProfiles(own []Profile) error {
	if len(own) > maxProfiles {
		return fmt.Errorf("maze.profiles: at most %d profiles", maxProfiles)
	}
	var errs []error
	seen := map[string]bool{}
	for _, b := range Builtin() {
		seen[b.Name] = true
	}
	for _, p := range own {
		bad := func(f string, a ...any) {
			errs = append(errs, fmt.Errorf("maze profile %q: "+f, append([]any{p.Name}, a...)...))
		}
		if !reProfile.MatchString(p.Name) {
			bad("the name is 2 to 32 small letters, digits and hyphens")
		}
		if seen[p.Name] {
			bad("the name is taken")
		}
		seen[p.Name] = true
		if len(p.Title) == 0 || len(p.Title) > 48 || strings.ContainsFunc(p.Title, func(r rune) bool { return r < ' ' || r >= 0x7f || strings.ContainsRune(`<>"'&@\`, r) }) {
			bad("the title is 1 to 48 plain letters")
		}
		if len(p.Systems) < minSystems || len(p.Systems) > maxSystems {
			bad("name %d to %d systems", minSystems, maxSystems)
		}
		names := map[string]bool{}
		for _, s := range p.Systems {
			if !reSystem.MatchString(s) || names[s] {
				bad("system %q: 2 to 16 small letters and digits, each once", s)
			}
			names[s] = true
		}
	}
	return errors.Join(errs...)
}
