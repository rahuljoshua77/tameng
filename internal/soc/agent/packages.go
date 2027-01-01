package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/wire"
)

// Packages says what is done with the list of installed programs.
type Packages struct {
	Watch bool `json:"watch"` // report what is installed, updated and removed
	// Vulnerabilities is the address of a service with the API of OSV. The names and
	// versions of the packages are sent there, so nothing is sent unless it is set.
	Vulnerabilities string `json:"vulnerabilities"`
}

// Package is an installed program. Advisories name the source from which several
// packages are made.
type Package struct {
	Name, Version  string
	Source, SrcVer string
}

// Installed reads the package database below root. The ecosystem is the name that
// OSV has for the distribution, or "" when it has none.
func Installed(ctx context.Context, root string) (list []Package, ecosystem string, err error) {
	id, version := distribution(filepath.Join(root, "/etc/os-release"))
	short := strings.SplitN(version, ".", 2)[0]
	switch id {
	case "debian":
		ecosystem = "Debian:" + short
	case "ubuntu":
		ecosystem = "Ubuntu:" + version
		if y, err := strconv.Atoi(short); err == nil && y%2 == 0 && strings.HasSuffix(version, ".04") {
			ecosystem += ":LTS"
		}
	case "alpine":
		if p := strings.Split(version, "."); len(p) >= 2 {
			ecosystem = "Alpine:v" + p[0] + "." + p[1]
		}
	case "rocky":
		ecosystem = "Rocky Linux:" + short
	case "almalinux":
		ecosystem = "AlmaLinux:" + short
	}
	if version == "" {
		ecosystem = "" // Debian testing and unstable have no number, and no advisories under none
	}
	if b, err := os.ReadFile(filepath.Join(root, "/var/lib/dpkg/status")); err == nil {
		return dpkg(string(b)), ecosystem, nil
	}
	if b, err := os.ReadFile(filepath.Join(root, "/lib/apk/db/installed")); err == nil {
		return apk(string(b)), ecosystem, nil
	}
	if _, err := os.Stat(filepath.Join(root, "/var/lib/rpm")); err == nil {
		out := output("rpm", "--root", root, "-qa", "--qf", `%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n`)
		if out == "" {
			return nil, "", errors.New("the list of rpm packages cannot be read")
		}
		return rpm(out), ecosystem, nil
	}
	return nil, "", errNotHere
}

func distribution(file string) (id, version string) {
	b, _ := os.ReadFile(file)
	for _, l := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(l, "=")
		switch v = strings.Trim(strings.TrimSpace(v), `"'`); k {
		case "ID":
			id = v
		case "VERSION_ID":
			version = v
		}
	}
	return id, version
}

func dpkg(s string) (out []Package) {
	for _, block := range strings.Split(s, "\n\n") {
		var p Package
		installed := false
		for _, l := range strings.Split(block, "\n") {
			k, v, _ := strings.Cut(l, ": ")
			switch k {
			case "Package":
				p.Name = v
			case "Version":
				p.Version = v
			case "Status":
				installed = strings.HasSuffix(v, " installed")
			case "Source": // name, or name (version)
				p.Source, p.SrcVer, _ = strings.Cut(strings.TrimSuffix(v, ")"), " (")
			}
		}
		if installed && p.Name != "" {
			out = append(out, p.whole())
		}
	}
	return out
}

func (p Package) whole() Package {
	if p.Source == "" {
		p.Source = p.Name
	}
	if p.SrcVer == "" {
		p.SrcVer = p.Version
	}
	return p
}

func apk(s string) (out []Package) {
	for _, block := range strings.Split(s, "\n\n") {
		var p Package
		for _, l := range strings.Split(block, "\n") {
			if len(l) < 3 || l[1] != ':' {
				continue
			}
			switch l[0] {
			case 'P':
				p.Name = l[2:]
			case 'V':
				p.Version = l[2:]
			case 'o':
				p.Source = l[2:]
			}
		}
		if p.Name != "" {
			out = append(out, p.whole())
		}
	}
	return out
}

func rpm(s string) (out []Package) {
	for _, l := range strings.Split(s, "\n") {
		if f := strings.Split(l, "\t"); len(f) == 3 && f[0] != "gpg-pubkey" {
			out = append(out, Package{Name: f[0], Version: strings.TrimPrefix(f[1], "0:")}.whole())
		}
	}
	return out
}

// Weak is a package with holes that an update closes.
type Weak struct {
	Package Package
	IDs     []string
	Score   float64 // the highest CVSS base score, 0 when nobody has given one
	Fixed   string  // the newest version that closes one of them
	Holes   []wire.Hole
}

// Severity puts the score into words.
func (w Weak) Severity() string {
	switch {
	case w.Score >= 9:
		return "critical"
	case w.Score >= 7:
		return "high"
	case w.Score >= 4:
		return "medium"
	case w.Score > 0:
		return "low"
	}
	return "unknown"
}

var asks = &http.Client{Timeout: time.Minute}

func ask(ctx context.Context, address string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	for try := 0; ; try++ {
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(b))
		if err != nil {
			return err
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("User-Agent", "Tameng")
		res, err := asks.Do(r)
		if err != nil {
			return err
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
		res.Body.Close()
		if err != nil {
			return err
		}
		if (res.StatusCode == 429 || res.StatusCode >= 500) && try < 3 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(1<<try) * time.Second):
				continue
			}
		}
		if res.StatusCode != http.StatusOK {
			return fmt.Errorf("the list of vulnerabilities answered %d", res.StatusCode)
		}
		return json.Unmarshal(body, out)
	}
}

type advisory struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Upstream []string `json:"upstream"`
	Related  []string `json:"related"`
	Severity []struct{ Type, Score string }
	Affected []struct {
		Package struct{ Name, Ecosystem string }
		Ranges  []struct{ Events []map[string]string }
	}
}

// Vulnerable asks which packages have holes for which there is an update. Those
// without one are left out: nobody can do anything about them today.
func Vulnerable(ctx context.Context, service, ecosystem string, list []Package) ([]Weak, error) {
	if ecosystem == "" {
		return nil, errors.New("there are no advisories for this distribution")
	}
	type query struct {
		Package map[string]string `json:"package"`
		Version string            `json:"version"`
		Page    string            `json:"page_token,omitempty"`
	}
	sources := map[string]Package{}
	for _, p := range list {
		sources[p.Source+" "+p.SrcVer] = p
	}
	keys := slices.Sorted(maps.Keys(sources))
	service = strings.TrimSuffix(service, "/")
	var hit []Package
	for part := range slices.Chunk(keys, 500) {
		in := struct {
			Queries []query `json:"queries"`
		}{}
		for _, k := range part {
			in.Queries = append(in.Queries, query{Package: map[string]string{"name": sources[k].Source, "ecosystem": ecosystem}, Version: sources[k].SrcVer})
		}
		var out struct {
			Results []struct{ Vulns []struct{ ID string } }
		}
		if err := ask(ctx, service+"/v1/querybatch", in, &out); err != nil {
			return nil, err
		}
		for i, r := range out.Results {
			if len(r.Vulns) > 0 && i < len(part) {
				hit = append(hit, sources[part[i]])
			}
		}
	}
	var out []Weak
	for _, p := range hit {
		w := Weak{Package: p}
		q := query{Package: map[string]string{"name": p.Source, "ecosystem": ecosystem}, Version: p.SrcVer}
		for page := 0; page < 20; page++ {
			var got struct {
				Vulns []advisory
				Next  string `json:"next_page_token"`
			}
			if err := ask(ctx, service+"/v1/query", q, &got); err != nil {
				return nil, err
			}
			for _, v := range got.Vulns {
				w.add(v, p.Source, ecosystem)
			}
			if q.Page = got.Next; q.Page == "" {
				break
			}
		}
		if len(w.Holes) > 0 {
			slices.SortFunc(w.Holes, func(a, b wire.Hole) int { return strings.Compare(a.ID, b.ID) })
			for _, h := range w.Holes {
				w.IDs = append(w.IDs, h.ID)
			}
			out = append(out, w)
		}
	}
	slices.SortStableFunc(out, func(a, b Weak) int { return int(10*b.Score) - int(10*a.Score) })
	return out, nil
}

func (w *Weak) add(v advisory, name, ecosystem string) {
	fixed := ""
	for _, a := range v.Affected {
		if a.Package.Name != name || a.Package.Ecosystem != ecosystem {
			continue
		}
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e["fixed"] != "" {
					fixed = e["fixed"]
				}
			}
		}
	}
	if fixed == "" {
		return
	}
	if w.Fixed == "" || later(fixed, w.Fixed) {
		w.Fixed = fixed
	}
	score := 0.0
	for _, s := range v.Severity {
		score = max(score, cvss3(s.Score))
	}
	w.Score = max(w.Score, score)
	for _, id := range v.holes() {
		if i := slices.IndexFunc(w.Holes, func(h wire.Hole) bool { return h.ID == id }); i >= 0 {
			w.Holes[i].Score = max(w.Holes[i].Score, score)
		} else {
			w.Holes = append(w.Holes, wire.Hole{ID: id, Score: score})
		}
	}
}

// holes names the CVE numbers of an advisory. One of a distribution may close
// several at once. A related one counts only when there is no other.
func (v advisory) holes() (out []string) {
	for _, x := range slices.Concat([]string{v.ID}, v.Upstream, v.Aliases) {
		if strings.HasPrefix(x, "CVE-") && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, x := range v.Related {
		if strings.HasPrefix(x, "CVE-") {
			return []string{x}
		}
	}
	return []string{v.ID}
}

// What a report may hold, as the server takes it.
const (
	reportPackages = 5000
	reportHoles    = 20_000
)

// reportOf puts the result of a scan into the form for the server. The list is
// sorted by score, so that a cut one keeps the worst.
func reportOf(weak []Weak) *wire.Vulnerabilities {
	out := &wire.Vulnerabilities{Packages: []wire.Weakness{}}
	n := 0
	for _, w := range weak {
		if len(out.Packages) >= reportPackages || n+len(w.Holes) > reportHoles {
			out.Partial = true
			break
		}
		n += len(w.Holes)
		out.Packages = append(out.Packages, wire.Weakness{Package: w.Package.Source, Version: w.Package.SrcVer, Fixed: w.Fixed, Holes: w.Holes})
	}
	return out
}

// send delivers the report. done says that there is no reason to try again: it
// was taken, or the server will never take it. A server of an earlier version
// has no place for it, which is not a fault of this machine.
func (a *Agent) send(ctx context.Context, r *wire.Vulnerabilities) (done bool, err error) {
	err = a.link.json(ctx, http.MethodPost, "/agent/vulnerabilities", r, nil)
	var no *refused
	switch {
	case !errors.As(err, &no):
		return err == nil, err
	case no.Status == http.StatusNotFound:
		return true, nil
	}
	return no.Status/100 == 4 && no.Status != http.StatusTooManyRequests, err
}

// later compares two versions as dpkg does: numbers by their value, everything
// else by its letters, and "~" before the end, because 1.0~rc1 comes before 1.0.
func later(a, b string) bool {
	number := func(s string) (string, string) {
		i := 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		return strings.TrimLeft(s[:i], "0"), s[i:]
	}
	order := func(s string) int {
		switch {
		case s == "" || s[0] >= '0' && s[0] <= '9':
			return 0
		case s[0] == '~':
			return -1
		case s[0] >= 'A' && s[0] <= 'Z' || s[0] >= 'a' && s[0] <= 'z':
			return int(s[0])
		}
		return int(s[0]) + 256
	}
	epoch := func(s string) (string, string) {
		if e, rest, ok := strings.Cut(s, ":"); ok {
			return strings.TrimLeft(e, "0"), rest
		}
		return "", s
	}
	ea, a := epoch(a)
	eb, b := epoch(b)
	if ea != eb {
		return len(ea) > len(eb) || len(ea) == len(eb) && ea > eb
	}
	for a != "" || b != "" {
		for order(a) != 0 || order(b) != 0 {
			if x, y := order(a), order(b); x != y {
				return x > y
			}
			a, b = a[1:], b[1:]
		}
		var x, y string
		x, a = number(a)
		y, b = number(b)
		if x != y {
			return len(x) > len(y) || len(x) == len(y) && x > y
		}
	}
	return false
}

// cvss3 calculates the base score of a CVSS 3 vector, or 0.
func cvss3(vector string) float64 {
	if !strings.HasPrefix(vector, "CVSS:3") {
		return 0
	}
	m := map[string]string{}
	for _, p := range strings.Split(vector, "/") {
		k, v, _ := strings.Cut(p, ":")
		m[k] = v
	}
	changed := m["S"] == "C"
	weigh := func(k string, values map[string]float64) float64 { return values[m[k]] }
	pr := map[string]float64{"N": .85, "L": .62, "H": .27}
	if changed {
		pr = map[string]float64{"N": .85, "L": .68, "H": .5}
	}
	cia := map[string]float64{"H": .56, "L": .22, "N": 0}
	iss := 1 - (1-weigh("C", cia))*(1-weigh("I", cia))*(1-weigh("A", cia))
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-.029) - 3.25*math.Pow(iss-.02, 15)
	}
	if impact <= 0 {
		return 0
	}
	exploit := 8.22 * weigh("AV", map[string]float64{"N": .85, "A": .62, "L": .55, "P": .2}) * weigh("AC", map[string]float64{"L": .77, "H": .44}) * weigh("PR", pr) * weigh("UI", map[string]float64{"N": .85, "R": .62})
	sum := impact + exploit
	if changed {
		sum *= 1.08
	}
	n := int(math.Round(min(sum, 10) * 100_000)) // rounded up to one digit, as the standard says
	if n%10_000 == 0 {
		return float64(n) / 100_000
	}
	return float64(n/10_000+1) / 10
}

type packageState struct {
	List map[string]string `json:"list"` // name -> version
	Told map[string]string `json:"told"` // name -> version and holes that were reported
}

const (
	packagesEvery = 10 * time.Minute
	holesEvery    = 24 * time.Hour
)

// watchPackages reports what changes, and once a day what has holes.
func (a *Agent) watchPackages(ctx context.Context) error {
	root := a.conf.Integrity.Root
	if root == "" {
		root = "/"
	}
	file := filepath.Join(a.conf.DataDir, "packages.json")
	var asked time.Time
	var unsent *wire.Vulnerabilities
	return every(ctx, packagesEvery, func() error {
		list, ecosystem, err := Installed(ctx, root)
		if err != nil {
			return err
		}
		var st packageState
		if b, err := os.ReadFile(file); err == nil {
			_ = json.Unmarshal(b, &st)
		}
		first := st.List == nil
		now := map[string]string{}
		for _, p := range list {
			now[p.Name] = p.Version
		}
		var out []observation
		tell := func(action, name, version, before string) {
			out = append(out, observation{dataset: "host.packages", category: "configuration", action: action, outcome: "success", message: strings.TrimSpace(fmt.Sprintf("%s: %s %s", action, name, version)), log: [3]string{"", "tameng", "packages"},
				fields: map[string]string{"package.name": name, "package.version": version, "package.previous_version": before}})
		}
		if !first {
			for _, n := range slices.Sorted(maps.Keys(now)) {
				if old, ok := st.List[n]; !ok {
					tell("package-installed", n, now[n], "")
				} else if old != now[n] {
					tell("package-updated", n, now[n], old)
				}
			}
			for _, n := range slices.Sorted(maps.Keys(st.List)) {
				if _, ok := now[n]; !ok {
					tell("package-removed", n, "", st.List[n])
				}
			}
		}
		a.count("packages", len(now))
		changed := len(out) > 0
		st.List = now
		var trouble error
		if s := a.conf.Packages.Vulnerabilities; s != "" && (changed || time.Since(asked) > holesEvery) {
			weak, err := Vulnerable(ctx, s, ecosystem, list)
			if err != nil {
				trouble = err // the rest is reported all the same
			} else {
				asked = time.Now()
				told := map[string]string{}
				for _, w := range weak {
					ids := strings.Join(w.IDs[:min(len(w.IDs), 30)], ", ")
					told[w.Package.Source] = w.Package.SrcVer + " " + ids
					if st.Told[w.Package.Source] == told[w.Package.Source] {
						continue
					}
					out = append(out, observation{dataset: "host.packages", category: "configuration", action: "package-vulnerable", outcome: "failure", log: [3]string{"", "tameng", "packages"},
						message: fmt.Sprintf("%s %s has %d known holes, %s closes them: %s", w.Package.Source, w.Package.SrcVer, len(w.IDs), w.Fixed, ids),
						fields: map[string]string{"package.name": w.Package.Source, "package.version": w.Package.SrcVer, "package.fixed_version": w.Fixed, "vulnerability.id": ids, "vulnerability.count": strconv.Itoa(len(w.IDs)),
							"vulnerability.severity": w.Severity(), "vulnerability.score.base": strconv.FormatFloat(w.Score, 'f', 1, 64)}})
				}
				st.Told = told
				a.count("packages_vulnerable", len(weak))
				unsent = reportOf(weak)
			}
		}
		// A failure here does not end this part: it would ask the service about
		// all packages again and again while only the server is away.
		if unsent != nil {
			done, err := a.send(ctx, unsent)
			if err != nil {
				slog.Warn("the list of holes could not be sent to the server", "error", err)
			}
			if done {
				unsent = nil
			}
		}
		if err := a.report(out...); err != nil {
			return err
		}
		b, err := json.Marshal(st)
		if err != nil {
			return err
		}
		return errors.Join(writeFile(file, b), trouble)
	})
}

func (p Packages) check() error {
	if p.Vulnerabilities == "" {
		return nil
	}
	u, err := url.Parse(p.Vulnerabilities)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost" {
		return errors.New(`"vulnerabilities" must be an https address such as https://api.osv.dev`)
	}
	return nil
}
