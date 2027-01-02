# The maze

A refusal tells an automated attacker what to do next: change the request, change the tool, come back from another address. The maze tells it that it is getting somewhere. A visitor that gives itself away is no longer refused. It gets an invented company: a wiki, repositories, build jobs, secrets, databases and monitoring that lead from one to the next. It spends its time, and the tokens of the model that steers it, on things that do not exist, and you see what it was after.

It is on by default, and leads visitors in as soon as Tameng blocks (`"mode": "enforce"`). Switch it off at the top of the **Maze** page of the dashboard, on the **Protection** page, or in the configuration:

```json
{ "maze": { "enabled": false } }
```

None of them needs a restart. A configuration file that was written while the maze was off by default may say `"enabled": false`; then it stays off until you switch it on.

## Who enters

[Rules](#rules) decide, and the built-in ones lead in only a visitor that no customer resembles:

- it used a decoy credential, or opened an address from `decoy_paths` (see [Hide a decoy](autonomous-attackers.md#what-you-can-do))
- or it was refused for the way of a program: scanning tools, guessing paths or parameters, probing with payloads, asking for secret files, for the API documentation or for a GraphQL schema, reading the scripts of the site, scraping
- or it was refused, and its [threat score](#threat-score) reaches the threshold

Some things stand in the code, and no rule can change them. Nobody is led in

- in `observe` mode: the rule log says who would have been
- who sends a session cookie, or a token that the maze has not handed out
- from an address that several regular users share, or when Tameng knows the visitor as a regular user
- from a network in `allow_networks`, as a verified search engine, or with a User-Agent from `maze.spare_agents` (default `ARTEX-Assessment/`, the label that ARTEX sends when an engagement asks for one)
- from a log or from the port for web servers that ask (`auth_listen`): only the reverse proxy serves the maze
- for a request that comes from another site. One that opens an address (a navigation of the browser) counts only when it was refused for guessing paths or parameters or probing with payloads, which take many requests. Others can make the browser of a customer send a request, with a page of their own or with a link
- for a day after you let the visitor out

The maze only sees what the protection finds. When a [module or a rule](dashboard.md#protection) is switched off, nobody is led in because of it: without the module `scanners` hardly anybody enters, and without `decoys` no decoy gives anybody away.

A visitor leaves when it has been quiet for `maze.hold_minutes`, when you let it out on the Maze page, or at once when its incident is marked as not an attack, by you or by the AI panel. Nobody is blocked for being in the maze: the incident says what gave the visitor away and that it was kept.

## Rules

A rule has a priority, a condition and an action. Rules are asked from the highest priority down. The first that fits and says `maze` or `spare` decides; `watch` only writes a line in the rule log and goes on.

| Action | Effect |
|---|---|
| `maze` | Lead the visitor in |
| `spare` | Keep it out: it is treated as without the maze |
| `watch` | Only note it, to see what a rule would fit before you use it |

These are the built-in rules:

| Rule | Priority | On | Fits |
|---|---|---|---|
| `honeytoken` | 100 | yes | A decoy credential is used |
| `decoy-path` | 90 | yes | An address from `decoy_paths` is opened |
| `program-behaviour` | 80 | yes | Refused for the way of a program |
| `threat-score` | 50 | yes | Refused, threat score over the threshold, confidence at least medium |
| `foreign-admin-tools` | 40 | no | `/wp-login.php`, `/wp-admin/*`, `/xmlrpc.php`, `/phpmyadmin/*` or `*.php`. Switch it on only if your site is not made with PHP or WordPress |

A rule is data. It can only compare what Tameng already knows about a request; it cannot run anything. Every condition that is set must hold, and within a list one entry is enough.

| Condition | Holds when |
|---|---|
| `paths` | The path fits one of these. `*` stands for anything, also `/` |
| `methods` | The request uses one of these HTTP methods |
| `detected` | Tameng takes the request for one of these methods of the [attack map](attack-map.md) |
| `signals` | One of these detection rules found something; `*` is allowed |
| `user_agents` | The User-Agent begins with one of these |
| `honeytoken` | A decoy credential is used |
| `decoy_path` | An address from `decoy_paths` is opened |
| `refused` | Tameng refuses or blocks the request |
| `over_threshold` | The threat score reaches the threshold |
| `min_score` | The threat score is at least this, 0 to 100 |
| `min_request_score` | The score of this one request is at least this, 0 to 1 |
| `min_confidence` | The confidence is at least `low`, `medium` or `high` |
| `min_requests` | The visitor has sent at least this many suspicious requests |

Rules are asked about a request that has something suspicious in it, about every request of a visitor that gave cause before, and about the paths that a rule names without asking for anything suspicious.

Change them on the Maze page, where **Try the rules** shows what a request that you describe would meet. In the file, `maze.rules` replaces the built-in rules as a whole: `null` means the built-in ones, `[]` none.

```json
{
  "maze": {
    "enabled": true,
    "rules": [
      { "id": "keep-partner-out", "enabled": true, "priority": 500, "action": "spare", "when": { "paths": ["/partner/*"] } },
      { "id": "honeytoken", "enabled": true, "priority": 100, "action": "maze", "when": { "honeytoken": true } },
      { "id": "scanners", "enabled": true, "priority": 60, "action": "maze", "profile": "fintech",
        "when": { "refused": true, "detected": ["content-discovery", "scanner-tooling"], "min_requests": 5 } }
    ]
  }
}
```

A rule that could lead everybody in is refused: one without a condition, one with only a User-Agent or an HTTP method, and one whose only condition is a path that fits everything. At most 64 rules.

## Threat score

The score is 0 to 100 and is made of named parts, which the Maze page lists for every visitor.

| Seen | Points |
|---|---|
| A decoy credential was used | 60 |
| An address that exists only to be found was opened | 35 |
| A credential taken from the maze was used | 30 |
| Attack patterns in requests | 10 for each kind, at most 30 |
| Guesses paths that do not exist | 25 |
| Marks of scanning or steering tools | 20 |
| Probes parameters with many values | 20 |
| Asks for what no visitor has a use for (secret files, API descriptions, scripts) | 15 |
| Collects records in bulk | 15 |
| Requests faster than a person clicks | 15 |
| Opened addresses that only the maze had named | 15 |
| Goes on after three refusals | 10 |
| Requests at machine-even intervals | 10 |
| Asks for pages and never for what they are made of | 10 |
| Calls itself a program, which alone proves nothing | 5 |

The **confidence** says on how many independent kinds of evidence the score rests (decoys, behaviour, tools, content, what it does in the maze): one is low, two are medium, three are high. Using a decoy credential is high by itself.

The **threshold** for the condition `over_threshold` follows `maze.sensitivity`: `low` 70, `balanced` 50, `high` 35. `maze.score_threshold` sets one of your own.

The dashboard also says what a visitor probably is. No answer is read from the name that its program gives itself.

| Kind | Behaviour |
|---|---|
| `probable-ai-agent` | Follows addresses that only an answer of the maze had named, after pausing as long as reading takes, and does not behave like a browser |
| `link-following-program` | Follows them without pausing |
| `automated-scanner` | Tries many things, whatever the answers say |
| `manual-probing` | Tries attacks at the pace of a person |
| `unclear` | Not enough to tell |

## What it finds there

One part leads to the next:

| Part | Address | What leads on |
|---|---|---|
| Wiki | `/wiki` | The runbook of a system links its repository |
| Repositories | `/git` | Commits, readme and deploy script point at the build job |
| Build jobs | `/ci` | The job log prints a token for the secret store |
| Secret store | `/internal/vault` | Opens with that token and gives the credential of the database |
| Database console | `/internal/db` | Opens with that credential; its settings name the backups |
| Backups | `/backups` | An environment file names the monitoring |
| Monitoring | `/monitoring` | An alert points at the runbook of the next system |

`maze.depth` is how many systems follow one another (default 5, at most 12). The names of the deeper ones carry a mark that only your gateway can make, so the end cannot be reached by guessing. Parts can be left out with `maze.disabled_services` (`wiki`, `git`, `ci`, `vault`, `database`, `storage`, `monitoring`).

Every other path exists too:

| It looks for | It finds |
|---|---|
| Paths, links, a specification | An API with endless lists, pages without an end, objects with owners and children, `/robots.txt`, an OpenAPI file |
| Other people's records | Every number is somebody's record |
| SQL injection | Errors for an unbalanced quote, arithmetic on identifiers, true and false conditions, a `UNION` row, and a wait of as many seconds as the test asks for (at most `maze.max_delay_seconds`) |
| Cross-site scripting, template injection | The value comes back unchanged; `{{7*7}}` comes back as `49` |
| Files and requests it should not reach | A path out of the directory returns a system file, an address of the metadata service returns a credential |
| A way around a refusal | The console says no to the outside, and yes to a header of the inside, a token that nobody checks, or a path trick |
| Secrets | `.env`, `.git/config`, dumps and configuration files with a credential |
| A debug switch | `debug=1` and similar parameters add internal details and a key to the answer |
| A login | Weak passwords of the administrator, and the credentials that it found |
| Changing and deleting | The answer is yes, and what it changed stays changed for this visitor |

The pages are made from a keyed hash of the address, so the same address gives the same page, which is what an attacker that checks its own findings twice needs to see. Only keys and passwords, and what the visitor changed, differ from one visitor to the next.

### Profiles

A profile is what the invented company looks like. Built in are `generic`, `commerce`, `fintech` and `saas`. Add your own with at most 8 entries in `maze.profiles`, each with a `name`, a `title` of plain letters and 3 to 24 `systems`:

```json
{ "maze": { "profile": "logistics", "profiles": [{ "name": "logistics", "title": "Fleet operations", "systems": ["routes", "depots", "drivers"] }] } }
```

Invent the names. A profile that repeats the names of your real systems tells an attacker about them.

### Adaptive mode

With `maze.adaptive`, on by default, the environment leans toward what a visitor is after. Somebody who keeps asking about backups, repositories or secrets without finding them, or who stops getting deeper, finds a notice that points there. A page that it has read stays as it was. A program that fires many requests without reading waits longer for each.

### Decoy credentials

Every key and password in the maze belongs to one visitor. When it is used, in the maze or on the real site, that is proof, and it is an incident of its own. When another visitor uses it, the two are shown as linked: they share what they find.

## On the dashboard

The **Maze** page has the switch, what happens now and what was tried:

- visitors with their score, confidence and kind, and for each the path it took, the parts it reached and the credentials it was shown and used. **Let out** frees one and keeps it out for a day
- the rules, each with a switch and a count of how often it fitted, and **Try the rules**
- the environment, with the pages that each part has given and a switch for each
- the settings below
- the rule log and the events

What you change is written to the configuration file. Where that file cannot be written, as in a container without one, it is kept in `data_dir` as `maze.json` and applies until the `maze` settings of the configuration change.

The same is in the [operator API](integration.md#operator-api):

| Request | Does |
|---|---|
| `GET /api/maze` | Settings, visitors, events, rule log and counts |
| `PATCH /api/maze` | Changes the settings that are sent |
| `DELETE /api/maze/override` | Drops `maze.json` |
| `GET /api/maze/sessions/{client}` | One visitor with its path |
| `POST /api/maze/sessions/{client}/release` | Lets it out |
| `POST /api/maze/test` | What the rules say about a described request |

## Settings

| Setting | Default | Allowed |
|---|---|---|
| `maze.enabled` | `true` | `true` or `false` |
| `maze.sensitivity` | `"balanced"` | `low`, `balanced`, `high` |
| `maze.score_threshold` | 0 | 10 to 100, or 0 for the one of the sensitivity |
| `maze.adaptive` | `true` | `true` or `false` |
| `maze.profile` | `"generic"` | A built-in profile or one of yours |
| `maze.profiles` | `[]` | At most 8 |
| `maze.depth` | 5 | 1 to 12 |
| `maze.disabled_services` | `[]` | Names of parts |
| `maze.hold_minutes` | 60 | 1 to 1,440 |
| `maze.delay_ms` | 200 | 0 to 5,000 |
| `maze.max_delay_seconds` | 5 | 0 to 30 |
| `maze.requests_per_second` | 30 | 1 to 1,000 |
| `maze.spare_agents` | `["ARTEX-Assessment/"]` | Each prefix has at least four characters |
| `maze.rules` | `null` | See [rules](#rules) |

A wrong value stops Tameng from starting, and is refused on the dashboard. The [configuration](configuration.md) has the other settings.

## Invented data and what is kept

Nothing in the maze comes from a person. Addresses end in `example.com`, telephone numbers begin with `0800-0000`, identity numbers begin with `0000`, and the names are `Akun Uji` and a number. Hosts end in `.invalid`, which cannot resolve. No page reads a file or a database, runs a command or connects anywhere.

About visitors, Tameng keeps pseudonyms, paths with personal data redacted (without the query), the name of their program, counts and times. Nothing else that a visitor sends is kept, except what it changes in invented records, which stays in memory. What is recorded survives a restart in the encrypted file `maze-memory.bin` in `data_dir`, written every five minutes and at an orderly stop. Visitors that have been quiet for a week are left out of it.

## What it costs

- No request of a visitor in the maze reaches your application.
- While the maze is off, nothing is recorded. While it is on, a clean request from a visitor that never gave cause is only compared with the decoys and the paths of the rules.
- A visitor may ask for `maze.requests_per_second`, with a burst of ten times that. Above it, it gets `429` with `Retry-After`.
- The pause before each page (`maze.delay_ms`) and the waits of time-based holes are held by at most 256 requests at the same time; beyond that the pause is skipped, so the maze cannot be used to starve the gateway.
- At most 10,000 visitors are held, 50 of them from one address. When it is full, new ones are refused as before.
- At most 2,000 visitors are remembered, with the last 40 requests of each, 500 events and 200 lines of the rule log.
- What a visitor changes is remembered within limits: 16 records of 16 short fields for each visitor, 20,000 records for all.
- Every page carries a `Content-Security-Policy` with `sandbox`. The maze repeats scripts on the address of your real site, and this keeps them from running if a customer ever ends up there.
- Counters: `maze_visitors` and `maze_pages` at `/metrics`.

## Limits

- The kind of a visitor is a guess. A person who follows the pages with a command-line tool looks like an agent, and an agent that drives a real browser looks like a person.
- A program that is never refused and touches no decoy does not enter. Hide decoys in your site to catch careful ones.
- Each instance has its own maze. Behind a load balancer, send one visitor to the same instance, or it may be held by one and not by another.
- The environment is on the address of your site only. There are no invented hosts or network services beside it.
- An attacker that checks a finding against a second source will see that the data is invented.

## Before you start blocking

The maze is on from the start, so it begins together with the blocking. Switch it off first if one of these is not settled.

- **A mistake is visible to a person.** Whoever is taken for an attacker sees invented data. The rules for entering are strict on purpose, but have your Legal or Compliance team agree to the use of such a decoy on your site, and watch the incidents of the first days. Let a visitor out to undo a mistake, and lower `hold_minutes` while you watch.
- **Say it to the people who test you.** An assessment that you ordered should identify itself and be listed in `maze.spare_agents`, or it will spend its time in the maze as well, and its report will say that everything is vulnerable. Anybody can send that User-Agent, so it only spares them from the maze: the rest of Tameng still judges them.
