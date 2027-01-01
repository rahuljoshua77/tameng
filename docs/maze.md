# The maze

A refusal tells an automated attacker what to do next: change the request, change the tool, come back from another address. The maze tells it that it is getting somewhere. A visitor that gives itself away is no longer refused. It gets an endless site of invented pages, and it spends its time, and the tokens of the model that steers it, on holes that do not exist.

It is off by default. Turn it on in the configuration and restart:

```json
{ "mode": "enforce", "maze": { "enabled": true } }
```

## Who enters

Only a visitor that no customer resembles, and only in `enforce` mode:

- it opened an address from `decoy_paths`, or used a decoy credential (see [Hide a decoy](autonomous-attackers.md#what-you-can-do))
- or it was refused for the way of a program: scanning tools, guessing paths or parameters, probing with payloads, asking for secret files, for the API documentation or for a GraphQL schema, reading the scripts of the site, scraping. In the [attack map](attack-map.md) these are the methods `scanner-tooling`, `content-discovery`, `param-mining`, `payload-probing`, `secret-file-probe`, `spec-probe`, `graphql-introspection`, `frontend-harvest` and `data-scrape`

Others can make the browser of a customer send a request, with a page of their own or with a link. So a request that comes from another site never counts, and one that opens an address (a navigation of the browser) counts only for guessing paths or parameters and probing with payloads, which take many requests.

Never in the maze: anybody who sends a session cookie or a token that the maze has not handed out, addresses that several regular users share, visitors that Tameng knows as regular users, networks in `allow_networks`, search engines that are verified, and assessments that identify themselves with a User-Agent from `maze.spare_agents` (default `ARTEX-Assessment/`, the label that ARTEX sends when an engagement asks for one). They are treated as before. Nobody enters from a log or from the port for web servers that ask (`auth_listen`): only the reverse proxy serves the maze.

A visitor leaves when it has been quiet for `maze.hold_minutes`, or at once when its incident is marked as not an attack, by you or by the AI panel. Nobody is blocked for it: the incident says what gave the visitor away and that it was kept. The journal notes the catch, and again at 10, 100, 1,000 and 10,000 requests.

## Settings

| Setting | Default | Allowed |
|---|---|---|
| `maze.enabled` | `false` | `true` or `false` |
| `maze.hold_minutes` | 60 | 1 to 1,440 |
| `maze.delay_ms` | 200 | 0 to 5,000 |
| `maze.max_delay_seconds` | 5 | 0 to 30 |
| `maze.spare_agents` | `["ARTEX-Assessment/"]` | Each prefix has at least four characters, or every visitor would be spared |

A wrong value stops Tameng from starting. The [configuration](configuration.md) has the other settings.

## What it finds there

Every path exists and none of it is read from your application or your database. The pages are made from a keyed hash of the path, so the same path always gives the same page, which is what an attacker that checks its own findings twice needs to see. Only the keys and passwords, and what the visitor changed itself, differ from one visitor to the next.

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

Every key and password in the maze is a decoy credential of that visitor. When it uses one, in the maze or on the real site, that is proof, and it is an incident of its own.

## Invented data

Nothing in the maze comes from a person. Addresses end in `example.com`, telephone numbers begin with `0800-0000`, identity numbers begin with `0000`, and the names are `Akun Uji` and a number. A test crawls the maze and fails if anything else appears.

## What it costs

- No request of a visitor in the maze reaches your application.
- Pages are small and cheap to make. The pause before each page (`maze.delay_ms`) and the waits of time-based holes are held by at most 256 requests at the same time; beyond that the pause is skipped, so the maze cannot be used to starve the gateway.
- At most 10,000 visitors are held, 50 of them from one address. When it is full, new ones are refused as before.
- What a visitor changes is remembered within limits: 16 records of 16 short fields for each visitor, 20,000 records for all.
- Every page carries a `Content-Security-Policy` with `sandbox`. The maze repeats scripts on the address of your real site, and this keeps them from running if a customer ever ends up there. An attacker that confirms cross-site scripting in a real browser will see that nothing runs.
- Counters: `maze_visitors` and `maze_pages` at `/metrics`.

## Before you turn it on

- **A mistake is visible to a person.** Whoever is taken for an attacker sees invented data. The rules for entering are strict on purpose, but have your Legal or Compliance team agree to the use of such a decoy on your site, and watch the incidents of the first days. Mark a mistake as not an attack to let the visitor out, and lower `hold_minutes` while you watch.
- **Say it to the people who test you.** An assessment that you ordered should identify itself and be listed in `maze.spare_agents`, or it will spend its time in the maze as well, and its report will say that everything is vulnerable. Anybody can send that User-Agent, so it only spares them from the maze: the rest of Tameng still judges them.
- **It cannot be perfect.** An attacker that checks a hole against a second source, or that has a way to tell invented data from real data, will see through it. A model that reads the pages does not know that the data is invented unless it looks at it carefully; it is not hidden that it is invented.
