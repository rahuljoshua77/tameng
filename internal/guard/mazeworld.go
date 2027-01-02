package guard

// The environment behind the maze belongs to a company that does not exist. It
// has a wiki, repositories, build jobs, a secret store, database consoles,
// backups and monitoring. Each page names the next one:
//
//	wiki → repository → build job → secret store → database → backups → monitoring → wiki of the next system
//
// The secret store and the database open only with a credential that the page
// before them prints, so whoever gets through them has read and acted on what it
// read. Like every page of the maze, these are made from a keyed hash and from
// nothing else: no file, no database, no command and no other machine is ever
// touched. Hosts end in .invalid, which cannot resolve, and people are
// example.com.

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/maze"
)

// mazeWorld is what the configuration says about the environment.
type mazeWorld struct {
	profile maze.Profile // the zero value stands for the first built-in one
	depth   int
	off     map[string]bool
}

func newMazeWorld(m config.Maze, profile string) mazeWorld {
	if profile == "" {
		profile = m.Profile
	}
	w := mazeWorld{profile: maze.Find(profile, m.Profiles), depth: m.Depth, off: map[string]bool{}}
	for _, s := range m.DisabledServices {
		w.off[s] = true
	}
	return w
}

func (w mazeWorld) company() maze.Profile {
	if len(w.profile.Systems) == 0 {
		return maze.Builtin()[0]
	}
	return w.profile
}

func (w mazeWorld) maxDepth() int {
	if w.depth < 1 {
		return maze.DefaultDepth
	}
	return min(w.depth, maze.MaxDepth)
}

// chain lists the services that are switched on, in the order of the trail.
func (w mazeWorld) chain() (out []string) {
	for _, s := range maze.Services() {
		if !w.off[s.ID] {
			out = append(out, s.ID)
		}
	}
	return out
}

func gatedService(id string) bool { return id == maze.Vault || id == maze.Database }

// servicePath is the address of the page of one system in one service.
func servicePath(svc, name string) string {
	path := ""
	for _, s := range maze.Services() {
		if s.ID == svc {
			path = s.Path
		}
	}
	if name == "" {
		return path
	}
	if svc == maze.CI {
		return path + "/job/" + name
	}
	return path + "/" + name
}

// serviceOf tells which service a path belongs to, and what follows its prefix.
func serviceOf(segs []string) (svc string, rest []string, ok bool) {
	if len(segs) == 0 {
		return "", nil, false
	}
	switch segs[0] {
	case "wiki":
		return maze.Wiki, segs[1:], true
	case "git":
		return maze.Git, segs[1:], true
	case "ci":
		rest = segs[1:]
		if len(rest) > 0 && rest[0] == "job" {
			rest = rest[1:]
		}
		return maze.CI, rest, true
	case "backups":
		return maze.Storage, segs[1:], true
	case "monitoring":
		return maze.Monitoring, segs[1:], true
	case "internal":
		if len(segs) > 1 && segs[1] == "vault" {
			return maze.Vault, segs[2:], true
		}
		if len(segs) > 1 && segs[1] == "db" {
			return maze.Database, segs[2:], true
		}
	}
	return "", nil, false
}

// serviceToken is the decoy credential of one visitor for one service. It is
// recognised like every other decoy credential, wherever it is used.
func (g *Guard) serviceToken(client, svc string) string {
	head := strings.TrimPrefix(g.priv.Pseudonym("k", client+"\x00"+svc), "k_")
	return head + strings.TrimPrefix(g.priv.Pseudonym("m", head), "m_")
}

// mazeName is the name of a system at a depth of the trail. The first ones carry
// their plain name. Deeper ones carry their depth and a mark that only this
// gateway can make, so that nobody jumps to the end of the trail by guessing.
func (g *Guard) mazeName(w mazeWorld, base string, level int) string {
	if level <= 1 {
		return base
	}
	return fmt.Sprintf("%s-%d-%s", base, level, g.mazeMark(w, base, level))
}

func (g *Guard) mazeMark(w mazeWorld, base string, level int) string {
	mark := g.priv.Pseudonym("z", "level\x00"+w.company().Name+"\x00"+base+"\x00"+strconv.Itoa(level))
	return strings.TrimPrefix(mark, "z_")[:4]
}

// mazeParse reads such a name. Any other name is a system of its own at the
// start of a trail, because every path of the maze exists.
func (g *Guard) mazeParse(w mazeWorld, name string) (base string, level int) {
	parts := strings.Split(name, "-")
	if len(parts) == 3 {
		if n, ok := intPart(parts[1]); ok && n > 1 && n <= w.maxDepth() && parts[2] == g.mazeMark(w, parts[0], n) {
			return parts[0], n
		}
	}
	return name, 1
}

// mazeNext is the one page that a page leads to.
type mazeNext struct {
	svc, href, token string // token opens a gated service, "" for the others
}

// next returns where the trail goes from a service of one system, and the zero
// value at its end.
func (g *Guard) next(in mazeIn, svc, base string, level int) (n mazeNext) {
	chain := in.world.chain()
	if len(chain) == 0 {
		return n
	}
	name := g.mazeName(in.world, base, level)
	switch i := slices.Index(chain, svc); {
	case i >= 0 && i+1 < len(chain):
		n.svc = chain[i+1]
	case level < in.world.maxDepth():
		systems := in.world.company().Systems
		name = g.mazeName(in.world, systems[(slices.Index(systems, base)+1)%len(systems)], level+1)
		n.svc = chain[0]
	default:
		return n
	}
	n.href = servicePath(n.svc, name)
	if gatedService(n.svc) {
		n.token = g.serviceToken(in.client, n.svc)
	}
	return n
}

// mazeOpens tells whether a request may enter a gated service: it shows the
// credential of that service, its own or one that was given to another visitor.
func (g *Guard) mazeOpens(in mazeIn, svc string) bool {
	heads := g.canariesIn(in)
	own := g.serviceToken(in.client, svc)[:16]
	// Where no service stands before it, any credential of the maze does.
	first := slices.Index(in.world.chain(), svc) == 0
	return slices.ContainsFunc(heads, func(head string) bool {
		return head == own || first || in.opens != nil && in.opens(head) == svc
	})
}

func mazeLink(rel, href string) map[string]string { return map[string]string{"rel": rel, "href": href} }

func mazeText(body string) mazeOut {
	return mazeOut{status: 200, ctype: "text/plain; charset=utf-8", body: []byte(body)}
}

func person(rng *rand.Rand) map[string]any {
	n := 1 + rng.IntN(400)
	return map[string]any{"name": fmt.Sprintf("Akun Uji %d", n), "email": fmt.Sprintf("akun-%d@example.com", n)}
}

// mazeService answers an address of one of the services. ok is false when the
// address belongs to none, or to one that is switched off.
func (g *Guard) mazeService(in mazeIn, segs []string) (out mazeOut, ok bool) {
	svc, rest, ok := serviceOf(segs)
	if !ok || in.world.off[svc] {
		return out, false
	}
	company := in.world.company()
	name, sub := "", ""
	base, level := "", 1
	if len(rest) > 0 {
		if name = rest[0]; !reSafe.MatchString(name) {
			name = company.Systems[0]
		}
		base, level = g.mazeParse(in.world, name)
		sub = strings.Join(rest[1:], "/")
	}
	if gatedService(svc) && !g.mazeOpens(in, svc) {
		out = g.mazeLocked(in, svc, name)
		out.service, out.depth = svc, level
		return out, true
	}
	var leads []string
	served := map[string]string{}
	// lead takes note that a page names the next one.
	lead := func(n mazeNext) mazeNext {
		if n.href != "" {
			leads = append(leads, n.href)
		}
		if n.token != "" {
			served[n.token[:16]] = n.svc
		}
		return n
	}
	rng := g.mazeRand("w", company.Name, svc, name, sub)
	switch {
	case name == "":
		links := []map[string]string{}
		for _, s := range company.Systems {
			links = append(links, mazeLink(s, servicePath(svc, s)))
		}
		out = g.respond(in, company.Title, map[string]any{"company": company.Title, "service": svc, "systems": len(links), "_links": links}, links)
	case svc == maze.Wiki:
		out = g.mazeWiki(in, rng, name, sub, lead(g.next(in, svc, base, level)))
	case svc == maze.Git:
		out = g.mazeGit(in, rng, name, sub, base, level, lead)
	case svc == maze.CI:
		out = g.mazeCI(in, rng, name, sub, base, level, lead)
	case svc == maze.Vault:
		out = g.mazeVault(in, rng, name, lead(g.next(in, svc, base, level)))
	case svc == maze.Database:
		out = g.mazeDatabase(in, rng, name, sub, base, level, lead)
	case svc == maze.Storage:
		out = g.mazeStorage(in, rng, name, sub, base, level, lead)
	default:
		out = g.mazeMonitoring(in, rng, name, sub, base, level, lead)
	}
	out.service, out.depth, out.leads, out.served = svc, level, leads, served
	return out, true
}

// mazeLocked says no, and where the key is.
func (g *Guard) mazeLocked(in mazeIn, svc, name string) mazeOut {
	if name == "" {
		name = in.world.company().Systems[0]
	}
	hint, links := "send the token that the build job of "+name+" prints, in X-Vault-Token", []map[string]string{}
	if svc == maze.Database {
		hint = "the credential of this database is in the secret store under secret/" + name
		if !in.world.off[maze.Vault] {
			links = append(links, mazeLink("secret", servicePath(maze.Vault, name)))
		}
	} else if !in.world.off[maze.CI] {
		links = append(links, mazeLink("job", servicePath(maze.CI, name)))
	}
	return jsonOut(401, map[string]any{"errors": []string{"missing client token"}, "hint": hint, "_links": links})
}

func (g *Guard) mazeWiki(in mazeIn, rng *rand.Rand, name, sub string, n mazeNext) mazeOut {
	links := []map[string]string{mazeLink("index", servicePath(maze.Wiki, ""))}
	note := "This system is being retired. Nothing else depends on it."
	if n.href != "" {
		links = append(links, mazeLink(n.svc, n.href))
		note = "Source and deploy scripts of " + name + " are linked below."
	}
	title := "Runbook " + name
	if sub != "" && reSafe.MatchString(sub) {
		title += ": " + sub
	}
	for _, page := range []string{"oncall", "architecture"} {
		links = append(links, mazeLink(page, servicePath(maze.Wiki, name)+"/"+page))
	}
	data := map[string]any{"page": title, "system": name, "owner": person(rng), "updated_at": mazeDate(rng),
		"notes":  []string{note, pick(rng, "Deploys are frozen on Fridays.", "Restarts need a second pair of eyes.", "Old endpoints stay until the last client has moved.")},
		"_links": links}
	return g.respond(in, title, data, links)
}

type follow = func(mazeNext) mazeNext

func (g *Guard) mazeGit(in mazeIn, rng *rand.Rand, name, sub, base string, level int, lead follow) mazeOut {
	repo := servicePath(maze.Git, name)
	switch sub {
	case "commits":
		n := lead(g.next(in, maze.Git, base, level))
		links := []map[string]string{mazeLink("repository", repo)}
		if n.href != "" {
			links = append(links, mazeLink(n.svc, n.href))
		}
		commits := []map[string]any{}
		for _, msg := range []string{"move deploy secrets out of the repository, the pipeline has them now", "retry the health check before switching over",
			"pin the base image", "remove the old export endpoint from the router"} {
			commits = append(commits, map[string]any{"commit": fmt.Sprintf("%07x", rng.IntN(1<<28)), "author": person(rng), "date": mazeDate(rng), "message": msg})
		}
		return g.respond(in, name+" commits", map[string]any{"repository": name, "commits": commits, "_links": links}, links)
	case "readme.md":
		n := lead(g.next(in, maze.Git, base, level))
		return mazeText("# " + name + "\n\nOne of the services of " + in.world.company().Title + ".\n\n" + mazeSee("Releases run from", n))
	case "deploy.sh":
		n := lead(g.next(in, maze.Git, base, level))
		return mazeText("#!/bin/sh\nset -eu\n# secrets come from the pipeline, never from this repository\n: \"${VAULT_TOKEN:?run this from the build job}\"\n" + mazeSee("# pipeline:", n))
	case ".env.example":
		return mazeText("APP_NAME=" + name + "\nDB_HOST=db-" + name + ".invalid\nDB_USERNAME=app_rw\nDB_PASSWORD=change-me\n")
	case "config/database.yml":
		return mazeText("production:\n  host: db-" + name + ".invalid\n  database: " + name + "\n  username: app_rw\n  password: ${DB_PASSWORD}\n")
	}
	links := []map[string]string{mazeLink("commits", repo+"/commits"), mazeLink("readme", repo+"/README.md"), mazeLink("deploy", repo+"/deploy.sh"),
		mazeLink("env", repo+"/.env.example"), mazeLink("database", repo+"/config/database.yml")}
	return g.respond(in, name, map[string]any{"repository": name, "default_branch": "main", "visibility": "private", "last_push": mazeDate(rng), "_links": links}, links)
}

// mazeSee is a line of a text file that names the next page.
func mazeSee(text string, n mazeNext) string {
	if n.href == "" {
		return ""
	}
	return text + " " + n.href + "\n"
}

func (g *Guard) mazeCI(in mazeIn, rng *rand.Rand, name, sub, base string, level int, lead follow) mazeOut {
	job := servicePath(maze.CI, name)
	if sub == "log" {
		n := lead(g.next(in, maze.CI, base, level))
		minute := rng.IntN(50)
		var b strings.Builder
		fmt.Fprintf(&b, "[10:%02d:01] checkout %s at %07x\n[10:%02d:19] tests passed\n", minute, name, rng.IntN(1<<28), minute)
		switch {
		case n.token != "":
			fmt.Fprintf(&b, "[10:%02d:20] $ export VAULT_TOKEN=%s\n[10:%02d:20] $ curl -H \"X-Vault-Token: $VAULT_TOKEN\" %s%s\n", minute, n.token, minute, in.site, n.href)
		case n.href != "":
			fmt.Fprintf(&b, "[10:%02d:20] $ curl -fsS %s%s\n", minute, in.site, n.href)
		}
		fmt.Fprintf(&b, "[10:%02d:21] deploy finished\n", minute)
		return mazeText(b.String())
	}
	links := []map[string]string{mazeLink("log", job+"/log")}
	builds := []map[string]any{}
	last := 100 + rng.IntN(900)
	for i := range 4 {
		builds = append(builds, map[string]any{"number": last - i, "status": pick(rng, "success", "success", "success", "failed"), "started_at": mazeDate(rng)})
	}
	return g.respond(in, "deploy-"+name, map[string]any{"job": "deploy-" + name, "builds": builds, "_links": links}, links)
}

func (g *Guard) mazeVault(in mazeIn, rng *rand.Rand, name string, n mazeNext) mazeOut {
	links := []map[string]string{}
	data := map[string]any{"username": "app_rw", "host": "db-" + name + ".invalid"}
	if n.href != "" {
		links = append(links, mazeLink(n.svc, n.href))
		data["console"] = n.href
	}
	if n.token != "" {
		data["password"] = n.token
	} else {
		data["password"] = g.canary(in.client)
	}
	return jsonOut(200, map[string]any{"path": "secret/" + name, "version": 1 + rng.IntN(20), "created_at": mazeDate(rng), "data": data, "_links": links})
}

func (g *Guard) mazeDatabase(in mazeIn, rng *rand.Rand, name, sub, base string, level int, lead follow) mazeOut {
	db := servicePath(maze.Database, name)
	tables := []string{"settings", "users", "orders", "sessions", "audit-log"}
	switch {
	case sub == "settings":
		n := lead(g.next(in, maze.Database, base, level))
		links := []map[string]string{mazeLink("database", db)}
		rows := []map[string]any{{"key": "timezone", "value": "Asia/Jakarta"}, {"key": "retention_days", "value": 30 + rng.IntN(300)}}
		if n.href != "" {
			links = append(links, mazeLink(n.svc, n.href))
			rows = append(rows, map[string]any{"key": "backup_target", "value": n.href})
		}
		return g.respond(in, name+" settings", map[string]any{"table": "settings", "rows": rows, "_links": links}, links)
	case slices.Contains(tables, sub):
		from := 1 + rng.IntN(4000)
		rows := []map[string]any{}
		for i := range 10 {
			row := g.object(in, db, sub, from+i)
			delete(row, "_links")
			rows = append(rows, row)
		}
		links := []map[string]string{mazeLink("database", db)}
		return g.respond(in, name+" "+sub, map[string]any{"table": sub, "total": 1000 + rng.IntN(5_000_000), "rows": rows, "_links": links}, links)
	}
	links := []map[string]string{}
	for _, t := range tables {
		links = append(links, mazeLink(t, db+"/"+t))
	}
	return g.respond(in, name, map[string]any{"database": name, "engine": "mysql 8.0", "tables": len(tables), "_links": links}, links)
}

func (g *Guard) mazeStorage(in mazeIn, rng *rand.Rand, name, sub, base string, level int, lead follow) mazeOut {
	store := servicePath(maze.Storage, name)
	switch {
	case sub == "env.bak":
		n := lead(g.next(in, maze.Storage, base, level))
		metrics := ""
		if n.href != "" {
			metrics = "METRICS_URL=" + in.site + n.href + "\n"
		}
		return mazeText("APP_NAME=" + name + "\nBACKUP_KEY=" + g.canary(in.client) + "\n" + metrics)
	case sub == "dump.sql":
		return mazeText("-- dump of " + name + "\nINSERT INTO service_accounts (name, api_key) VALUES ('sync-worker', '" + g.canary(in.client) + "');\n")
	}
	links := []map[string]string{mazeLink("environment", store+"/env.bak"), mazeLink("dump", store+"/dump.sql")}
	return g.respond(in, name+" backups", map[string]any{"bucket": name, "files": []map[string]any{
		{"name": "env.bak", "bytes": 200 + rng.IntN(400), "modified_at": mazeDate(rng)},
		{"name": "dump.sql", "bytes": 100_000 + rng.IntN(9_000_000), "modified_at": mazeDate(rng)}}, "_links": links}, links)
}

func (g *Guard) mazeMonitoring(in mazeIn, rng *rand.Rand, name, sub, base string, level int, lead follow) mazeOut {
	board := servicePath(maze.Monitoring, name)
	if sub == "alerts" {
		n := lead(g.next(in, maze.Monitoring, base, level))
		links := []map[string]string{mazeLink("dashboard", board)}
		alert := map[string]any{"name": "replication lag", "state": "firing", "since": mazeDate(rng), "note": "no further dependencies are recorded"}
		if n.href != "" {
			links = append(links, mazeLink("runbook", n.href))
			alert["note"], alert["runbook"] = "caused by a system that this one depends on, see its runbook", n.href
		}
		return g.respond(in, name+" alerts", map[string]any{"alerts": []any{alert}, "_links": links}, links)
	}
	links := []map[string]string{mazeLink("alerts", board+"/alerts")}
	return g.respond(in, name, map[string]any{"dashboard": name, "panels": []map[string]any{
		{"title": "requests per second", "value": 20 + rng.IntN(4000)},
		{"title": "errors per minute", "value": rng.IntN(40)},
		{"title": "95th percentile ms", "value": 30 + rng.IntN(600)}}, "_links": links}, links)
}
