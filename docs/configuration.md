# Configuration

There are three ways to configure Tameng, and they can be combined:

1. **A file.** `tameng init` writes `tameng.json` with every setting. Unknown keys are errors, so a typo cannot silently disable protection.
2. **Environment variables.** With `TAMENG_UPSTREAM` set, no file is needed. A variable wins over the file.
3. **The dashboard or the [API](integration.md#operator-api).** Changes are checked, written to the file and applied at once.

`mode`, `trusted_proxies`, `allow_networks`, `session_cookies`, `inspect_bytes`, `max_body_bytes`, `pii_limit`, `decoys`, `decoy_paths`, `challenge` and `app` can change while Tameng runs, and every one of them can be changed on the dashboard: the mode with the button at the top right, the others on the Settings page. The rest needs a restart. If the new file is invalid, the running settings stay in force.

`tameng check-config` validates everything and points out what is missing, without starting.

## Gateway

| Key | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8080` | Address for visitors; `off` when no traffic goes through Tameng |
| `auth_listen` | none | Address on which a [web server may ask](integration.md#or-let-your-web-server-ask) whether a request may pass, for example `127.0.0.1:9799` |
| `admin` | `127.0.0.1:9797` | Address of the dashboard; must be loopback |
| `upstream` | `http://127.0.0.1:3000` | The protected application |
| `upstream_timeout_seconds` | `60` | How long the application may take to start answering |
| `tls_cert`, `tls_key` | none | PEM files; Tameng then speaks HTTPS and HTTP/2. A renewed certificate is picked up without a restart |
| `shutdown_delay_seconds` | `0` | Keep serving this long after a stop signal, while `/readyz` already says no |
| `mode` | `observe` | `observe` records only, `enforce` refuses and blocks |
| `data_dir` | `data` | State, logs and generated secrets |
| `retention_days` | `30` | Days before a log file is deleted; `0` keeps them |
| `trusted_proxies` | none | Addresses whose `X-Forwarded-For` is believed |
| `client_ip_header` | none | A header in which a trusted proxy writes the address of the visitor, such as `CF-Connecting-IP` or `True-Client-IP`. It is read instead of `X-Forwarded-For`, and only from a peer in `trusted_proxies`, so the proxy must overwrite it and never pass on the one of the visitor. Needs a restart |
| `allow_networks` | none | `{"cidr", "reason"}`; exempt from behaviour checks, for example a support office. Payload checks stay on |
| `session_cookies` | common names | Cookies that identify a session |
| `inspect_bytes` | `262144` | How much of a request body is read and inspected before the request is forwarded, and how much of an answer is inspected. The rest of a larger request is inspected while it streams to the application |
| `max_body_bytes` | `20971520` | Larger bodies get a 413 |
| `pii_limit` | `50` | Distinct personal data items in one response before it is reported |
| `capture.enabled` | `false` | Keeps the address, the device and the request of every request that was judged suspicious, in the log, [encrypted](#capture-for-follow-up). Needs a restart |
| `capture.device_headers` | `["X-Device-Id"]` | Headers in which your application sends a device id |
| `capture.body_bytes` | `2048` | How much of the body is kept; `0` for none, at most `65536` |
| `maze.enabled` | `false` | Answers an automated attacker with an endless site of invented pages instead of a refusal, see [the maze](maze.md). Needs a restart |
| `maze.hold_minutes` | `60` | A visitor in the maze that is quiet for this long is let out |
| `maze.delay_ms` | `200` | Pause before each page of the maze, `0` for none |
| `maze.max_delay_seconds` | `5` | The longest that a "time-based" hole of the maze keeps a request |
| `maze.spare_agents` | `["ARTEX-Assessment/"]` | Prefixes of the User-Agent of assessments that you ordered. They are refused as before and never enter the maze |
| `capture.plaintext` | `false` | Keeps the capture readable in the log file instead of encrypted, for example to search it or to send it to a SIEM |
| `decoys` | `true` | Answer probes for secret files with invented credentials |
| `decoy_paths` | none | Addresses that your application does not have, such as `/internal/export-v2`. Hide them in an app or a script. Whoever opens one has [taken it apart](autonomous-attackers.md#what-you-can-do) |
| `challenge` | `suspicious` | Who gets a puzzle that the browser solves by itself: `off`, `suspicious` for visitors who may be a program, or `always`, for example during a flood |
| `verify_crawlers` | `true` | Ask the name server whether a visitor who claims to be Googlebot, Bingbot, Applebot, YandexBot, Baiduspider, PetalBot or Amazonbot is genuine. Genuine ones may follow dead links, false ones are refused. Without an answer nothing changes |
| `logs.files` | none | [Logs to follow](logs.md); `journald` stands for the system log |
| `logs.syslog` | none | UDP address that takes system log messages, for example `127.0.0.1:5514`; loopback or private only |
| `firewall` | `false` | Lets the kernel of this machine [drop the blocked addresses](logs.md#hand-the-blocks-to-a-firewall), with nftables. Linux only, needs `CAP_NET_ADMIN` and a restart |
| `blocklists` | none | `{"file", "format"}`; [files with the blocked addresses](logs.md#hand-the-blocks-to-a-firewall) for a firewall. Formats: `plain`, `nginx`, `apache`, `haproxy`, `ipset`, `nftables`, `json` |
| `connectors` | none | [Services in front](logs.md#hand-the-blocks-to-a-cdn-or-cloud) that refuse the blocked addresses: `cloudflare`, `aws-waf`. Needs a restart |
| `rules_file` | none | [Your own rules](rules.md) for known vulnerabilities and anything else you want to refuse or record |
| `suspect_lists` | none | Files or `https` addresses with [suspicious addresses](rules.md#suspicious-addresses). They raise suspicion and never block on their own |
| `crowdsec.url` | none | The local API of [CrowdSec](rules.md#crowdsec), such as `http://127.0.0.1:8080`. Its decisions count as suspicious addresses. Needs a restart |
| `rule_channels` | none | `{"url", "key"}`; [signed rules](rules.md#rules-between-two-versions) that are fetched every hour. Needs a restart |
| `waiting_room` | off | [Lets only so many visitors in at once](doors.md#waiting-room). Needs a restart |
| `sign_in` | off | [A name and a password before a part of the site](doors.md#sign-in). Needs a restart |
| `peers.listen` | none | Address on which other instances reach this one, for example `10.0.0.1:9798` |
| `peers.urls` | none | The other instances, for example `http://10.0.0.2:9798`. A name with several addresses means all of them. See [More than one instance](deployment.md#more-than-one-instance) |

Tameng follows the content of `rules_file` and `suspect_lists` while it runs. Their paths can only be changed in the file or the environment, not on the dashboard.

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
| `triage`, `skeptic`, `author` | see README | Models in order of preference. `skeptic` must use other vendors than `triage` |
| `daily_budget_usd` | `2` | Calls stop once this much was spent in a day; `0` makes none. When the provider does not report a price, 3 dollars for a million tokens read and 15 for a million written are assumed |
| `calls_per_minute` | `20` | |
| `timeout_seconds` | `45` | |
| `audit_minutes` | `15` | How often quiet visitors are reviewed; `0` turns it off |
| `allow_retention` | `false` | `true` allows providers without zero data retention |

## `brain`

| Key | Default | Meaning |
|---|---|---|
| `assets` | none | `{"prefix", "weight", "cves"}`; weight 0.5 to 1.5 raises or lowers the priority of a path, and `cves` lists known open vulnerabilities behind it |
| `kev_lookup` | `false` | Ask a public service whether the CVEs listed in `assets` are being exploited. This sends the CVE numbers to that service |
| `kev_base_url` | `https://vulnerability.circl.lu` | The service to ask |

## `notify`

| Key | Default | Meaning |
|---|---|---|
| `min_level` | `P2` | Least urgent level that is sent, `P1` to `P4` |
| `format` | `json` | `json` or `slack` |
| `dashboard_url` | none | Added to messages as a link |

The address comes from `TAMENG_WEBHOOK_URL`. See [Webhook](integration.md#webhook) for the format and the signature.

## Environment

| Variable | Meaning |
|---|---|
| `TAMENG_UPSTREAM`, `TAMENG_LISTEN`, `TAMENG_ADMIN`, `TAMENG_MODE`, `TAMENG_DATA_DIR` | Replace the setting of the same name |
| `TAMENG_RULES_FILE`, `TAMENG_AUTH_LISTEN`, `TAMENG_CHALLENGE`, `TAMENG_SYSLOG`, `TAMENG_PEER_LISTEN` | `rules_file`, `auth_listen`, `challenge`, `logs.syslog` and `peers.listen` |
| `TAMENG_TRUSTED_PROXIES`, `TAMENG_OWN_HOSTS`, `TAMENG_SUSPECT_LISTS`, `TAMENG_LOGS`, `TAMENG_PEERS` | Lists, separated by commas |
| `TAMENG_PEER_KEY` | Protects what instances tell each other, at least 32 characters, the same on all of them |
| `TAMENG_WEBHOOK_URL`, `TAMENG_WEBHOOK_SECRET` | Where to send incidents, and the key that signs them |
| `TAMENG_LOG` | `json` for structured logs |
| `OPENROUTER_API_KEY` | Turns the AI panel on. Never stored |
| `TAMENG_CROWDSEC_BOUNCER_KEY` | Key of a bouncer, from `cscli bouncers add tameng` |
| `TAMENG_CLOUDFLARE_TOKEN` | Token that may edit account filter lists, and nothing else |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | For `aws-waf`: an account that may only read and update the named IP sets |
| `TAMENG_SECRET` | Key for pseudonyms and encryption, at least 32 characters. Generated when empty. **If you lose it, old evidence cannot be read** |
| `TAMENG_ADMIN_TOKEN` | Dashboard token, at least 24 characters. Generated when empty |
| `TAMENG_ADMIN_EXPOSE` | `yes` allows a non-loopback dashboard inside a container. Restrict the port yourself |

## Commands

| Command | Purpose |
|---|---|
| `protect [-enforce] URL` | Protect an application now, without a configuration file |
| `watch [-list FILE] [LOG...]` | [Follow the logs](logs.md) of this machine |
| `logs [-list FORMAT] FILE...` | Find attackers in old logs |
| `init` | Write `tameng.json` |
| `serve [-config FILE]` | Run the gateway and dashboard |
| `demo [-play]` | Try it locally with a sample site; `-play` adds visitors and attacks |
| `check-config` | Validate the configuration and point out gaps |
| `check-rules FILE` | Validate your own rules before the gateway reads them |
| `check-webhook` | Send a test message to the webhook |
| `check-ai` | Test the key and the models |
| `eval FILE` | Measure false positives with a scenario file |
| `scenarios` | Run the example attacks and print the outcome as Markdown |
| `drill [-agents]` | Work through the checklist of an AI pentest agent and print the outcome; `-agents` plays [attackers that adapt](autonomous-attackers.md), without and with protection |
| `coverage` | Print the attack map as Markdown |
| `decoy PLACE` | Make a credential that only a thief will use, to hide in an app or a script |
| `pseudonym IP` | Find the pseudonym of an address during an investigation |
| `readiness` | Say what enforce mode would have refused in the last days, and which of it looks like a mistake |
| `hash-password` | Prepare a password for `sign_in` |
| `channel-key FILE`, `sign-rules FILE` | Make the keys for a channel of rules, and sign its rules |
| `journal FILE` | Read a log file with decrypted evidence |
| `health` | Ask a running gateway whether it is ready; for container health checks |
| `version` | Print the version |

The dashboard port also serves `/healthz` and `/readyz`, and `/metrics` in Prometheus format, which needs the admin token as a bearer token.

## Capture for follow-up

Tameng normally stores pseudonyms only. To follow up tampering you need more: who connected, from which device, and what exactly was sent. With `"capture": {"enabled": true}` every request that Tameng judges suspicious gets one more field in the log, `capture_enc`, with:

- the address Tameng acted on, the address that really connected, and `X-Forwarded-For` as sent, so a forged one shows as a difference
- the device id from `capture.device_headers`, and the browser signature (user agent, language, platform)
- the request line, all headers and the beginning of the body

`Authorization`, other headers that name a token, key or secret, and the values of cookies are replaced by `[MASKED]` or left out, and personal data in the request line and the body is masked as in any evidence. Requests that are allowed leave nothing. The field is encrypted like the rest of the evidence, unless you set `"plaintext": true`: then it stands readable in the log as `capture`, and anybody who can read `data_dir`, its backups or whatever ships the log can read addresses, device ids and requests. The dashboard shows it on the page of an incident, in the table of its requests, after you press **Show address, device and request**; it is decrypted only then, and every look is written to the log. `tameng journal FILE` shows it as well, under "captured". It is deleted with the log file after `retention_days`.

An address and a device id are personal data, and a request can contain more. Have your legal or compliance team agree first, keep `retention_days` short, and limit who can read `data_dir` and the secret. Tameng cannot know a device id by itself: it only repeats what your application sends in the configured header, and a visitor can forge that header too.
