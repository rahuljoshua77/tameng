# Configuration

There are three ways to configure Tameng, and they can be combined:

1. **A file.** `tameng init` writes `tameng.json` with every setting and its default. Unknown keys are errors, so a typo cannot silently disable protection. `tameng serve` reads `tameng.json` in the current folder, or the file that `-config` names.
2. **Environment variables.** With `TAMENG_UPSTREAM` set, no file is needed. A variable wins over the file.
3. **The dashboard or the [API](integration.md#operator-api).** Changes are checked, written to the file and applied at once.

`mode`, `trusted_proxies`, `allow_networks`, `session_cookies`, `inspect_bytes`, `max_body_bytes`, `pii_limit`, `decoys`, `decoy_paths`, `exclude`, `challenge`, `app`, `protection` and `maze` can change while Tameng runs, and every one of them can be changed on the dashboard: the mode with the button at the top right, `protection` on the [Protection page](dashboard.md#protection), `maze` on the Maze page, the others on the Settings page. A change of the file is also read, without a restart, for `capture`, `waiting_room`, `sign_in` and `client_ip_header`, but these have no field on the dashboard. The settings that the table below marks with a restart are read at the start only. If the new file is invalid, the running settings stay in force.

Tameng looks at the file every two seconds. An invalid file is reported in the log. If an environment variable sets `trusted_proxies`, `challenge`, or `app` (with `TAMENG_OWN_HOSTS`), the dashboard cannot change that setting and says so, because the variable would win again at the next start. The mode button then works until the next restart only.

`tameng check-config` validates everything and points out what is missing, without starting.

## Gateway

| Key | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8080` | Address for visitors; `off` when no traffic goes through Tameng. Then name something else to protect with: `logs` or `auth_listen` |
| `auth_listen` | none | Address on which a [web server may ask](integration.md#or-let-your-web-server-ask) whether a request may pass, for example `127.0.0.1:9799`. It must be a loopback or private address, because Tameng believes what the web server says about the visitor |
| `admin` | `127.0.0.1:9797` | Address of the dashboard; must be loopback, unless `TAMENG_ADMIN_EXPOSE=yes` |
| `upstream` | `http://127.0.0.1:3000` | The protected application, an `http` or `https` address |
| `upstream_timeout_seconds` | `60` | How long the application may take to start answering; `1` to `3600` |
| `tls_cert`, `tls_key` | none | PEM files, both or neither; Tameng then speaks HTTPS and HTTP/2. A renewed certificate is picked up without a restart |
| `shutdown_delay_seconds` | `0` | Keep serving this long after a stop signal, while `/readyz` already says no; `0` to `300` |
| `mode` | `observe` | `observe` records only, `enforce` refuses and blocks |
| `data_dir` | `data` | State, logs and generated secrets. One Tameng at a time may use a folder |
| `retention_days` | `30` | Days before a log file is deleted; `0` keeps them |
| `trusted_proxies` | none | Addresses or networks whose `X-Forwarded-For` is believed, see [step 2 of connecting an application](integration.md#2-tell-visitors-apart). A network that holds every address (`/0`) is refused |
| `client_ip_header` | none | A header in which a trusted proxy writes the address of the visitor, such as `CF-Connecting-IP` or `True-Client-IP`. It is read instead of `X-Forwarded-For`, and only from a peer in `trusted_proxies`, so the proxy must overwrite it and never pass on the one of the visitor. Needs `trusted_proxies` |
| `allow_networks` | none | `{"cidr", "reason"}`; exempt from behaviour checks, for example a support office. Payload checks stay on. A reason is needed, and a network that holds every address is refused |
| `session_cookies` | common names | Cookies that identify a session |
| `inspect_bytes` | `262144` | How much of a request body is read and inspected before the request is forwarded, and how much of an answer is inspected; `4096` to `8388608`. The rest of a larger request is inspected while it streams to the application |
| `max_body_bytes` | `20971520` | Larger bodies get a 413. Not smaller than `inspect_bytes` |
| `pii_limit` | `50` | Distinct personal data items in one response before it is reported; `0` turns the check off |
| `capture.enabled` | `false` | Keeps the address, the device and the request of every request that was judged suspicious, in the log, [encrypted](#capture-for-follow-up). |
| `capture.device_headers` | `["X-Device-Id"]` | Headers in which your application sends a device id |
| `capture.body_bytes` | `2048` | How much of the body is kept; `0` for none, at most `65536` |
| `capture.plaintext` | `false` | Keeps the capture readable in the log file instead of encrypted, for example to search it or to send it to a SIEM |
| `protection.disabled_modules` | `[]` | Parts of the protection that are switched off, by the names in the [list of modules](dashboard.md#protection). Everything is on by default |
| `protection.disabled_rules` | `[]` | Single rules that are switched off, by the name that an incident shows, such as `sqli.union`, or `known.` and the id for a published vulnerability or a rule of your own |
| `maze.enabled` | `true` | Answers an automated attacker with an invented company instead of a refusal, see [the maze](maze.md). Only while `mode` is `enforce` |
| `maze.rules` | `null` | Who enters the maze. `null` means the built-in rules, `[]` none; see [rules](maze.md#rules) |
| `maze.sensitivity` | `"balanced"` | From which threat score a visitor qualifies: `low` (70), `balanced` (50) or `high` (35) |
| `maze.score_threshold` | `0` | A threshold of your own, `10` to `100`; `0` uses the one of the sensitivity |
| `maze.adaptive` | `true` | Leans the environment toward what a visitor is after |
| `maze.profile` | `"generic"` | What the invented company looks like: `generic`, `commerce`, `fintech`, `saas` or one of yours |
| `maze.profiles` | `[]` | Profiles of your own, see [profiles](maze.md#profiles); at most 8 |
| `maze.depth` | `5` | How many invented systems lead one to the next; `1` to `12` |
| `maze.disabled_services` | `[]` | Parts of the environment that are left out |
| `maze.requests_per_second` | `30` | Of one visitor in the maze; above it, it is told to wait. `1` to `1000` |
| `maze.hold_minutes` | `60` | A visitor in the maze that is quiet for this long is let out; `1` to `1440` |
| `maze.delay_ms` | `200` | Pause before each page of the maze, `0` for none; at most `5000` |
| `maze.max_delay_seconds` | `5` | The longest that a "time-based" hole of the maze keeps a request; at most `30` |
| `maze.spare_agents` | `["ARTEX-Assessment/"]` | Prefixes of the User-Agent of assessments that you ordered. They are refused as before and never enter the maze. At least four characters each |
| `decoys` | `true` | Answer probes for secret files with invented credentials |
| `decoy_paths` | none | Addresses that your application does not have, such as `/internal/export-v2`: a whole path of at least four characters, without `?`, `#` or `*`. Hide them in an app or a script. Whoever opens one has [taken it apart](autonomous-attackers.md#what-you-can-do) |
| `exclude.hosts` | none | Domains that are forwarded without protection: nothing is checked, blocked or recorded for them. `*.dev.example.com` takes every name below it. A visitor chooses the host name, so list only names that your application or web server keeps apart. The waiting room and the sign-in still apply |
| `exclude.paths` | none | The same for a path and everything below it, on every domain, such as `/public`. A path with `%`, `..`, `//`, `;` or `\` in it stays protected |
| `challenge` | `suspicious` | Who gets a puzzle that the browser solves by itself: `off`, `suspicious` for visitors who may be a program, or `always`, for example during a flood |
| `verify_crawlers` | `true` | Ask the name server whether a visitor who claims to be Googlebot, Bingbot, Applebot, YandexBot, Baiduspider, PetalBot or Amazonbot is genuine. Genuine ones may follow dead links, false ones are refused. Without an answer nothing changes. Only `tameng serve` and the commands based on it do this, not the Caddy module or the Go package |
| `logs.files` | none | [Logs to follow](logs.md); `journald` stands for the system log |
| `logs.syslog` | none | UDP address that takes system log messages, for example `127.0.0.1:5514`; loopback or private only |
| `firewall` | `false` | Lets the kernel of this machine [drop the blocked addresses](logs.md#hand-the-blocks-to-a-firewall), with nftables. Linux only, needs `CAP_NET_ADMIN` and a restart |
| `blocklists` | none | `{"file", "format"}`; [files with the blocked addresses](logs.md#hand-the-blocks-to-a-firewall) for a firewall. The file is an absolute path. Formats: `plain`, `nginx`, `apache`, `haproxy`, `ipset`, `nftables`, `json` |
| `connectors` | none | [Services in front](logs.md#hand-the-blocks-to-a-cdn-or-cloud) that refuse the blocked addresses: `{"type": "cloudflare", "account", "list"}` or `{"type": "aws-waf", "region", "scope", "ipv4", "ipv6"}`. Needs a restart |
| `rules_file` | none | [Your own rules](rules.md) for known vulnerabilities and anything else you want to refuse or record, and [limits for the rate of an endpoint](rules.md#limit-the-rate-of-an-endpoint) |
| `suspect_lists` | none | Files or `https` addresses with [suspicious addresses](rules.md#suspicious-addresses). They raise suspicion and never block on their own. An address on the network is fetched every 6 hours |
| `crowdsec.url` | none | The local API of [CrowdSec](rules.md#crowdsec), such as `http://127.0.0.1:8080`. Its decisions count as suspicious addresses and are fetched every 5 minutes. The key of the bouncer comes from `TAMENG_CROWDSEC_BOUNCER_KEY`. Needs a restart |
| `rule_channels` | none | `{"url", "key"}`; [signed rules](rules.md#rules-between-two-versions) that are fetched every hour. Needs a restart |
| `waiting_room` | off | [Lets only so many visitors in at once](doors.md#waiting-room). |
| `sign_in` | off | [A name and a password before a part of the site](doors.md#sign-in). |
| `peers.listen` | none | Address on which other instances reach this one, for example `10.0.0.1:9798`. Needed as soon as there are other instances, together with `TAMENG_PEER_KEY` |
| `peers.urls` | none | The other instances, for example `http://10.0.0.2:9798`. A name with several addresses means all of them. See [More than one instance](deployment.md#more-than-one-instance) |
| `platform.url` | none | The [Tameng server](platform/configuration.md#gateway) to which the gateway reports. With it, the server gets the real addresses of the requests it is told about. `platform.fingerprint` names its certificate, `platform.send` is `findings` (default) or `all`, and `platform.block` (default `true`) refuses what the server has decided to block. The key comes from `TAMENG_PLATFORM_KEY` |

Tameng follows the content of `rules_file` and `suspect_lists` while it runs. Their paths can only be changed in the file or the environment, not on the dashboard. Fetched lists and rules are kept in `data_dir/remote`, so Tameng starts without the network.

Name `trusted_proxies` as narrowly as the proxy actually is, not a whole private range. On a host that runs other containers of your own next to Tameng, for example several `docker compose` projects behind one reverse proxy, a wide prefix such as `172.16.0.0/12` is also the address of every one of those other containers: whichever of them can reach Tameng's port could then set `X-Forwarded-For` to any address it likes. Write the single address or the one `/16` of the proxy's own Docker network instead, and check it with `docker network inspect`.

## `app`

| Key | Default | Meaning |
|---|---|---|
| `own_hosts` | none | Hosts that redirects and WebSocket origins may name; `*.example.com` is allowed |
| `webhook_hosts` | any public host | When set, URLs in requests must point to one of these |
| `jwt_algorithms` | any except `none` | When set, tokens with another algorithm are refused. List `none` only if the application really uses unsigned tokens |
| `graphql_max_depth`, `graphql_max_alias`, `graphql_max_batch` | `0` | `0` uses the built-in limits: 20 levels, 30 names for one field in a mutation and 150 in a query, 20 operations at once |
| `strict_paths` | none | Parts of the site, and everything below them, where even a fragment of an attack is refused, such as a bare command or `' or 1`. Meant for pages of administrators and for APIs with fixed values, not for free text: [it refuses more harmless texts too](benchmark.md#tests-of-other-projects) |
| `anonymous_paths` | none | Addresses that answer without a login on purpose, and everything below them. Tameng points out an address that names itself internal (`/internal/`, `/admin/`, `/debug/` and similar) when it answers a visitor who sent no credential at all; list here what is meant to be public |
| `proxy_headers` | none | Headers that the proxy in front of Tameng really sets and the application reads, such as `X-Original-URL`. Without this Tameng removes them, because most proxies hand on what a visitor sends |
| `exceptions` | none | Methods to keep quiet in one place, see below |

### Exceptions

Some pages are meant to receive what looks like an attack: an editor that saves HTML, or a tool that records whole pages. An entry in `app.exceptions` keeps the named methods quiet there and changes nothing anywhere else:

```json
"exceptions": [
  {"path": "/cms", "field": "content", "methods": ["xss"], "reason": "Editors write HTML"}
]
```

It covers the path and everything below it. An empty `field` means every field. The method names are in the [attack map](attack-map.md). Behaviour checks always stay on. Prefer an exception to marking many false positives: a false positive makes the rule weaker for the whole site.

## `behaviour`

A value of `0` or an empty string uses the default.

| Key | Default | Meaning |
|---|---|---|
| `max_actors` | `50000` | Visitors kept in memory |
| `login_paths` | common names | Regular expression for login endpoints |
| `rps`, `burst` | `25`, `120` | Above this rate a visitor is slowed down, never blocked |

## `ai`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Also needs `OPENROUTER_API_KEY` |
| `base_url` | `https://openrouter.ai/api/v1` | Where the calls go, with the key. It must be an `https` address, or one on this machine |
| `triage`, `skeptic`, `author` | see README | Models in order of preference; `tameng init` writes the defaults. `skeptic` must use other vendors than `triage` |
| `daily_budget_usd` | `2` | Calls stop once this much was spent in a day; `0` makes none. When the provider does not report a price, 3 dollars for a million tokens read and 15 for a million written are assumed |
| `calls_per_minute` | `20` | Most calls in one minute |
| `timeout_seconds` | `45` | How long one call may take |
| `audit_minutes` | `15` | How often quiet visitors are reviewed; `0` turns it off |
| `allow_retention` | `false` | `true` allows providers without zero data retention |

**What leaves the machine.** For one incident: its number, score and stage, whether the visitor is an established user and whether they are signed in, the counts of requests, refusals and answers by status, the duration, the routes with counts, and up to 12 pieces of evidence. In a route, numbers, ids, e-mail addresses and long tokens are replaced by markers such as `{int}`, but a word in a path stays as it is. A piece names the rule and the method, where it was found, and the fragment that matched, cut to 120 characters. The review of quiet visitors sends counts for each visitor under a pseudonym. No address, session, cookie, header or body is sent, and the models have no tools and act on nothing. Before anything is stored or sent, passwords, tokens, e-mail addresses, telephone and identity numbers, and other long digit runs are replaced by markers. Public network addresses (IPv4 and IPv6) in a fragment or a route name become `[IP]` before the call, although the evidence on the dashboard keeps them, for example the address of the server that a payload calls back. Internal, loopback, link-local and metadata addresses stay. **Names and free text are not masked**, so a fragment can still hold them. Every call forbids providers that collect data, and asks for zero data retention unless `allow_retention` is `true`. Have your legal or compliance team agree before you switch it on, and use `tameng check-ai` to see what it costs.

## `brain`

| Key | Default | Meaning |
|---|---|---|
| `assets` | none | `{"prefix", "weight", "cves"}`; weight 0.5 to 1.5 raises or lowers the priority of a path, and `cves` lists known open vulnerabilities behind it |
| `kev_lookup` | `false` | Ask a public service every 12 hours whether the CVEs listed in `assets` are being exploited. This sends the CVE numbers to that service |
| `kev_base_url` | `https://vulnerability.circl.lu` | The service to ask |

## `notify`

| Key | Default | Meaning |
|---|---|---|
| `min_level` | `P2` | Least urgent level that is sent, `P1` to `P4` |
| `format` | `json` | `json` or `slack` |
| `dashboard_url` | none | Added to messages as a link |

The address comes from `TAMENG_WEBHOOK_URL`. See [Webhook](integration.md#webhook) for the format and the signature.

## Environment

A variable that holds a list takes commas or blanks between the entries.

| Variable | Meaning |
|---|---|
| `TAMENG_UPSTREAM`, `TAMENG_LISTEN`, `TAMENG_ADMIN`, `TAMENG_MODE`, `TAMENG_DATA_DIR` | Replace the setting of the same name |
| `TAMENG_RULES_FILE`, `TAMENG_AUTH_LISTEN`, `TAMENG_CHALLENGE`, `TAMENG_SYSLOG`, `TAMENG_PEER_LISTEN` | `rules_file`, `auth_listen`, `challenge`, `logs.syslog` and `peers.listen` |
| `TAMENG_TRUSTED_PROXIES`, `TAMENG_OWN_HOSTS`, `TAMENG_SUSPECT_LISTS`, `TAMENG_LOGS`, `TAMENG_PEERS` | `trusted_proxies`, `app.own_hosts`, `suspect_lists`, `logs.files` and `peers.urls` |
| `TAMENG_PLATFORM_URL`, `TAMENG_PLATFORM_FINGERPRINT` | `platform.url` and `platform.fingerprint` |
| `TAMENG_PLATFORM_KEY` | The key of the gateway at the Tameng server, with the role *gateway* |
| `TAMENG_PEER_KEY` | Protects what instances tell each other, at least 32 characters, the same on all of them |
| `TAMENG_WEBHOOK_URL`, `TAMENG_WEBHOOK_SECRET` | Where to send incidents, and the key that signs them |
| `TAMENG_LOG` | `json` for structured logs |
| `OPENROUTER_API_KEY` | Turns the AI panel on. Never stored |
| `TAMENG_CROWDSEC_BOUNCER_KEY` | Key of a bouncer, from `cscli bouncers add tameng` |
| `TAMENG_CLOUDFLARE_TOKEN` | Token that may edit account filter lists, and nothing else |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | For `aws-waf`: an account that may only read and update the named IP sets |
| `TAMENG_CHANNEL_KEY` | The private key from `tameng channel-key`, for `tameng sign-rules` only |
| `TAMENG_SECRET` | Key for pseudonyms and encryption, at least 32 characters. Generated when empty. **If you lose it, old evidence cannot be read** |
| `TAMENG_ADMIN_TOKEN` | Dashboard token, at least 24 characters. Generated when empty |
| `TAMENG_ADMIN_EXPOSE` | `yes` allows a non-loopback dashboard inside a container, and an `auth_listen` that is not private. Restrict the port yourself |

## Commands

`tameng help` lists them. A command that fails prints `Error:` and what is wrong, and ends with 1. An unknown command ends with 2. Put flags before file names and addresses, except for `block` and `unblock`. Most commands read the configuration from `-config FILE` (default `tameng.json`).

In front of an application:

| Command | Purpose |
|---|---|
| `protect [-enforce] [-listen ADDRESS] [-data FOLDER] URL` | Protect an application now, without a configuration file. It observes unless `-enforce` is given. Without `-listen` it uses `127.0.0.1:8080`, or a free port. `-data` is where it keeps its state (default `tameng-data`) |
| `init` | Write `tameng.json`; an existing file is never overwritten |
| `serve` | Run the gateway and dashboard |
| `demo [-play]` | Try it locally with a sample site; `-play` adds visitors and attacks. Its data is deleted when you stop it |
| `check-config` | Validate the configuration and point out gaps |
| `check-rules FILE` | Validate your own rules before the gateway reads them |
| `check-webhook` | Send a test message to the webhook |
| `check-ai` | Test the key and the models, and print what the test cost. Needs no file |
| `pseudonym IP` | Find the pseudonym of an address during an investigation |
| `decoy PLACE` | Make a credential that only a thief will use, to hide in an app or a script |
| `journal FILE` | Read a log file with decrypted evidence |
| `readiness [-days N]` | Say what enforce mode would have refused in the last days (default 14), and which of it looks like a mistake |
| `hash-password` | Prepare a password for `sign_in`. It reads one line from the input, 12 to 256 characters, and the password is visible while you type |
| `channel-key FILE` | Make the keys for a channel of rules: the private key goes into `FILE`, the public key is printed |
| `sign-rules FILE` | Sign a rule file for such a channel with the key in `TAMENG_CHANNEL_KEY`, and print the result |
| `health` | Ask a running gateway whether it is ready; for container health checks. Ends with 0 when it is |

On one machine, without a server (see [Logs, firewalls and web servers](logs.md)):

| Command | Purpose |
|---|---|
| `doctor [-data FOLDER]` | Say what Tameng finds here, what is missing and what to do next. Changes nothing |
| `watch [FLAGS] [LOG...]` | Follow the logs of this machine and show who attacks. `-firewall` blocks them, `-install` does so from every start of the machine on (Linux, systemd, root), `-remove` takes that back, `-allow NETWORK` never blocks a network (repeatable), `-list FILE` with `-format` keeps the blocked addresses in a file, `-syslog ADDRESS` also takes system log messages by UDP, `-data FOLDER` is where it keeps its state |
| `blocks`, `block IP`, `unblock IP` | Who is blocked, block somebody yourself (`-for 2h`, at most 720 hours, and `-why TEXT`), let somebody in again. They talk to the running Tameng; `-data FOLDER` names its data folder if it is not `tameng-data`, `data` or the one of `watch -install` |
| `logs [-list FORMAT] [-n COUNT] FILE...` | Find attackers in old logs, `-` for the standard input. `-list` prints only the addresses of those who would be blocked, in one of the formats of `blocklists`; `-n` is how many visitors are shown (25) |

Measuring:

| Command | Purpose |
|---|---|
| `eval FILE...` | Measure false positives with scenario files |
| `scenarios` | Run the example attacks and print the outcome as Markdown |
| `drill [-agents]` | Work through the checklist of an AI pentest agent and print the outcome; `-agents` plays [attackers that adapt](autonomous-attackers.md), without and with protection |
| `coverage` | Print the attack map as Markdown |

Server, agent and rules of the platform (see the [platform](platform/getting-started.md)):

| Command | Purpose |
|---|---|
| `server run`, `check`, `restore`, `password`, `fingerprint`, `health` | The Tameng server; `tameng server help` explains each. `-config FILE` or `TAMENG_SERVER_CONFIG` names its file |
| `agent run`, `join`, `check`, `audit`, `scan` | The agent on a machine; `tameng agent help` explains each. `-config FILE` or `TAMENG_AGENT_CONFIG` names its file |
| `rules test FILE...`, `rules try [-format F] [-rules FILE] LOG...` | Check rules and run their tests, or run a log through all rules without storing anything |

And: `version` prints the version, `licenses` prints the licences of the libraries in the program.

The dashboard port also serves `/healthz` and `/readyz`. Everything else on it needs the admin token, also `/metrics` in Prometheus format, which takes it as a bearer token. The metrics are `tameng_` followed by `requests`, `allowed`, `observed`, `slowed`, `denied`, `blocked`, `responses_withheld`, `decoys_served`, `maze_visitors`, `maze_pages`, `waiting_room_pages`, `log_events`, `challenges`, `inspection_failures`, `upstream_5xx` or `journal_dropped`, each with `_total`; `active_blocks`, `enforcing`, `upstream_up` and `ai_spend_usd_today`; `webhook_sent_total` and `webhook_lost_total` while a webhook is set; and the histograms `inspection_seconds` and `response_inspection_seconds`. [Monitoring](deployment.md#monitoring) says which to watch.

## Capture for follow-up

Tameng normally stores pseudonyms only. To follow up tampering you need more: who connected, from which device, and what exactly was sent. With `"capture": {"enabled": true}` every request that Tameng judges suspicious gets one more field in the log, `capture_enc`, with:

- the address Tameng acted on, the address that really connected, and `X-Forwarded-For` as sent, so a forged one shows as a difference
- the device id from `capture.device_headers`, and the browser signature (user agent, language, platform)
- the request line, all headers and the beginning of the body

`Authorization`, other headers that name a token, API key, secret, password, session, credential or signature, and the values of cookies are replaced by `[MASKED]` or left out, and personal data in the request line, the other headers and the body is masked as in any evidence: e-mail addresses, telephone and identity numbers and tokens. Addresses are not masked here, in no header and not in the request or the body, because a follow-up looks for them: the address of the visitor, one that a forged header names, or one that an attack calls back. Names and free text are not masked either. Requests that are allowed leave nothing. The field is encrypted like the rest of the evidence, unless you set `"plaintext": true`: then it stands readable in the log as `capture`, and anybody who can read `data_dir`, its backups or whatever ships the log can read addresses, device ids and requests. The dashboard shows it on the page of an incident, in the table of its requests, after you press **Show address, device and request**; it is decrypted only then, and every look is written to the log. `tameng journal FILE` shows it as well, under "captured". It is deleted with the log file after `retention_days`.

An address and a device id are personal data, and a request can contain more. Have your legal or compliance team agree first, keep `retention_days` short, and limit who can read `data_dir` and the secret. Tameng cannot know a device id by itself: it only repeats what your application sends in the configured header, and a visitor can forge that header too.
