// Command docs writes those parts of the documentation that the program knows
// best: the rules, the routes, the decoders, the feeds and the measures. They
// stand between two comments in the files.
//
//	go run ./tools/docs
package main

import (
	"cmp"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/lab"
	"github.com/rahuljoshua77/tameng/internal/soc/api"
	"github.com/rahuljoshua77/tameng/internal/soc/attack"
	"github.com/rahuljoshua77/tameng/internal/soc/intel"
	"github.com/rahuljoshua77/tameng/internal/soc/parse"
	"github.com/rahuljoshua77/tameng/internal/soc/respond"
	"github.com/rahuljoshua77/tameng/internal/soc/rules"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
)

// parts says where each list belongs.
var parts = map[string]func(io.Writer) error{
	"docs/platform/rule-catalogue.md:rules":      writeRules,
	"docs/platform/api.md:routes":                writeRoutes,
	"docs/platform/rules.md:decoders":            writeDecoders,
	"docs/platform/threat-intelligence.md:feeds": writeFeeds,
	"docs/platform/response.md:measures":         writeMeasures,
}

// slow parts are measured and take a few seconds. The test leaves them out.
var slow = map[string]func(io.Writer) error{"docs/autonomous-attackers.md:hunts": writeHunts}

func main() {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	maps.Copy(parts, slow)
	for name := range parts {
		path, now, want, err := compare(".", name)
		if err == nil && now != want {
			err = os.WriteFile(path, []byte(want), 0o644)
			fmt.Println("updated", path)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "docs:", err)
			os.Exit(1)
		}
	}
}

// compare returns a file as it is and as it should be.
func compare(root, name string) (path, now, want string, err error) {
	file, list, _ := strings.Cut(name, ":")
	path = filepath.Join(root, file)
	b, err := os.ReadFile(path)
	if err != nil {
		return path, "", "", err
	}
	now = string(b)
	begin, end := "<!-- begin "+list+", written by make docs -->\n", "<!-- end "+list+" -->"
	head, rest, ok := strings.Cut(now, begin)
	_, tail, ok2 := strings.Cut(rest, end)
	if !ok || !ok2 {
		return path, "", "", fmt.Errorf("%s has no place for %s", file, list)
	}
	var out strings.Builder
	if err := parts[name](&out); err != nil {
		return path, "", "", err
	}
	return path, now, head + begin + "\n" + out.String() + "\n" + end + tail, nil
}

func cell(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ", "<", "&lt;").Replace(s)
}

// section names the groups of rules whose prefix does not say enough.
var section = map[string]string{
	"aws": "Cloud (AWS)", "gcp": "Cloud (Google Cloud)", "azure": "Cloud (Azure)", "github": "GitHub", "identity": "Login services", "host": "Setup of machines", "package": "Setup of machines", "malware": "Malware", "kernel": "Reported by the kernel", "ssh": "Logins", "login": "Logins", "intel": "Threat intelligence",
	"docker": "Containers", "falco": "Containers", "privileged": "Any machine", "kubernetes": "Kubernetes",
	"crypto": "Any machine", "chain": "Sequences over several sources", "health": "The platform itself",
}

// writeRules lists all built-in rules as Markdown.
func writeRules(w io.Writer) error {
	all, err := rules.Builtin()
	if err != nil {
		return err
	}
	covered, tests, alerting := map[string]bool{}, 0, 0
	groups := map[string][]*sigma.Rule{}
	for _, r := range all {
		tests += len(r.Tests)
		if r.Quiet {
			continue
		}
		alerting++
		ts, _ := r.Techniques()
		for _, t := range ts {
			covered[t] = true
		}
		g, _, _ := strings.Cut(r.ID, "-")
		g = cmp.Or(section[g], strings.ToUpper(g[:1])+g[1:])
		groups[g] = append(groups[g], r)
	}
	fmt.Fprintf(w, "%d rules raise alerts and carry %d tests. %d more only select events for them. Together they touch %d techniques of ATT&CK %s. That a technique is touched does not mean that every way of carrying it out is noticed: each rule says what it looks for.\n", alerting, tests, len(all)-alerting, len(covered), attack.Version)
	names := make([]string, 0, len(groups))
	for g := range groups {
		names = append(names, g)
	}
	slices.Sort(names)
	for _, g := range names {
		fmt.Fprintf(w, "\n## %s\n\n| Rule | What it notices | Severity | Confidence | ATT&CK |\n|---|---|---|---:|---|\n", g)
		slices.SortFunc(groups[g], func(a, b *sigma.Rule) int { return cmp.Compare(a.ID, b.ID) })
		for _, r := range groups[g] {
			ts, _ := r.Techniques()
			fmt.Fprintf(w, "| `%s` | **%s.** %s | %s | %.2f | %s |\n", r.ID, cell(r.Title), cell(r.Description), r.Level, r.Confidence, strings.Join(ts, ", "))
		}
	}
	return nil
}

// writeRoutes lists all routes as Markdown.
func writeRoutes(w io.Writer) error {
	fmt.Fprintln(w, "| Method | Path | For | What it does |\n|---|---|---|---|")
	for _, e := range api.Table() {
		who := strings.Join(e.Roles, ", ")
		if len(e.Roles) == 0 {
			who = "everybody"
		}
		fmt.Fprintf(w, "| %s | `/api/v1%s` | %s | %s |\n", e.Method, e.Path, who, cell(e.About))
	}
	return nil
}

// writeHunts lets the adaptive attackers loose, without and with protection.
func writeHunts(w io.Writer) error {
	without, err := lab.Hunts("observe")
	if err != nil {
		return err
	}
	with, err := lab.Hunts("enforce")
	if err == nil {
		_, err = io.WriteString(w, lab.HuntsMarkdown(without, with))
	}
	return err
}

func writeDecoders(w io.Writer) error {
	fmt.Fprintln(w, "| Name | Reads |\n|---|---|")
	for _, f := range parse.Formats() {
		fmt.Fprintf(w, "| `%s` | %s |\n", f.Name, cell(f.About))
	}
	return nil
}

func writeFeeds(w io.Writer) error {
	fmt.Fprintln(w, "| Kind | What it contains | Secret |\n|---|---|---|")
	for _, k := range intel.Kinds {
		fmt.Fprintf(w, "| %s | %s | %s |\n", cell(k.Name), cell(k.About), cell(k.Secret))
	}
	return nil
}

func writeMeasures(w io.Writer) error {
	fmt.Fprintln(w, "| Measure | What happens | Can be undone | Without a person |\n|---|---|---|---|")
	yes := map[bool]string{true: "yes", false: "no"}
	for _, k := range respond.Kinds {
		fmt.Fprintf(w, "| %s (`%s`) | %s | %s | %s |\n", k.Name, k.ID, cell(k.About), yes[k.Undo], yes[k.Automatic])
	}
	return nil
}
