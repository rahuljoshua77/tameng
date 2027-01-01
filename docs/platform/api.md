# API

Everything the dashboard does goes through this API, so everything can be automated. The base is `https://<server>/api/v1`; `GET /api/v1/openapi.json` describes it for tools.

## Signing in

Programs use a key, made under **Settings, API keys**, with the smallest role that is enough. It is shown once. A key has one of the roles `viewer`, `analyst`, `responder`, `admin`, `ingest`, `enforcer` or `gateway`, and is valid for up to ten years or until it is revoked. Each of the four roles for people includes the ones before it. `ingest` only delivers events, `enforcer` only fetches decisions, `gateway` can do both. A key belongs to a program: it goes on working when the person who made it is locked out, unless it is revoked with the person.

```sh
curl -sS -H "Authorization: Bearer <API_KEY>" "https://soc.example.com:8443/api/v1/incidents?status=open&limit=5"
```

Agents use a token of their own, which they receive when they join with an enrollment token. It works only for the routes marked *agent* below, and an agent that is refused stops working at once. `POST /agent/enroll` needs no sign-in, but an enrollment token that an administrator made under **Endpoints**: valid for 1 to 720 hours and 1 to 10,000 machines.

People sign in with `POST /login` (`name`, `password`, and `code` when the person has a second factor). The answer sets the cookie `tameng_session`, with `HttpOnly` and `SameSite=Strict`, and `Secure` when the connection is TLS. A session ends after 12 hours, or after 2 hours without a request. Until a new person has chosen their own password, only `/me`, `/me/password` and `/logout` work.

The dashboard uses this cookie. A request with a cookie that is not a `GET`, and the sign-in itself, needs the header `X-Tameng` with any value, and has to come from the same site: a `Sec-Fetch-Site` other than `same-origin`, or an `Origin` of another host, is refused with 403 `csrf`. Requests with an `Authorization` header need neither. Wrong passwords slow a sign-in down, see [Security](security.md#what-is-built-in).

## Conventions

- Bodies are JSON, times are RFC 3339 in UTC. Unknown fields are refused. A body may have 1 MiB, a parameter 2,000 characters; deliveries of events have limits of their own.
- Lists take `limit` (at most 500, 50 without it) and `offset` (at most 100,000; beyond that the list is empty) and answer `{"items": [...], "total": n}`. Events take `cursor` instead, from `next` of the page before.
- Times are `from` and `to`, or `range` such as `24h` or `7d` that ends now, up to 400 days; no time may be longer than ten years. Without any of them most lists look at the last 24 hours and alerts at the last 30 days.
- An error is `{"error": {"code": "...", "message": "..."}}` with a fitting status. The message is written for people.
- 400 means that the body is not valid JSON, 401 signed out or a key that is not valid, 403 the wrong role, a missing `X-Tameng` or a password that has to be changed first, 404 that it does not exist, 409 that somebody else was faster, 413 that something is too large, 421 an unknown host name, 422 that the content does not make sense, 429 slow down or that the queue is full, 502 that a channel or a feed could not be reached, 503 that the server is busy or a search took too long.
- Senders of events must repeat after 429 and 503, after the seconds in `Retry-After` if it is there.
- Whoever changes something should send back the `revision` that came with it (`version` for a rule). If somebody else has changed it in the meantime, the answer is 409 and nothing is lost. Without a revision, the change replaces what is there.
- A change goes on when the client breaks the connection. Look at the state before you repeat it.
- A person or a key may ask about 100 times a second, and 300 times at once; more is answered with 429 and `Retry-After: 5`. Keys with the role `ingest` or `gateway`, and agents, are not limited like this. Signing in, changing a password, a second factor and joining as an agent are limited to 10 tries a minute for each address.

## Delivering events

`POST /ingest` takes one record on each line, or a JSON array, also compressed with gzip (`Content-Encoding: gzip`). A delivery may have 32 MiB after unpacking and 100,000 records, a record 256 KiB. All records of a delivery are accepted or none. The answer, `{"accepted": n}`, comes when everything is safe on the disk. When the queue is full the answer is 429 `queue_full` with `Retry-After: 10`; send the delivery again then. A key with the role `ingest`, `gateway` or `admin` may deliver.

| Parameter | Meaning |
|---|---|
| `source` | A name for the source. The name of the key is put before it |
| `format` | The [decoder](rules.md#decoders); without it the format is recognised. `tameng-gateway` needs a key with the role *gateway*, and `tameng-agent` only comes from agents, so that nobody else can speak for them |
| `host` | The machine, if the records do not say |
| `zone` | The time zone of times that do not say it, such as `Asia/Jakarta` or `+07:00`. Without it, UTC |

With a header `Idempotency-Key`, a delivery that is repeated after a broken connection is counted once. It has 8 to 64 letters, digits, dashes or underscores. Each record gets the key together with its number in the delivery, so the repeat has to hold the same records in the same order. The server remembers the last 100,000 records that had a key.

One record is one event. A file or an answer that holds many events in one object has to be unwrapped before it is delivered, for example `jq -c '.Records[]'` for the files of CloudTrail. Delivered whole with a named format, such a record ends up under **Not understood**. [Connect clouds, identity services and gateways](../integration.md#connect-clouds-identity-services-and-gateways) shows this for AWS, Google Cloud, Azure, Keycloak, Kong and others.

```sh
tail -F /var/log/app.log | while IFS= read -r line; do
  printf '%s\n' "$line" | curl -sS --retry 5 --data-binary @- \
    -H "Authorization: Bearer <API_KEY>" "https://soc.example.com:8443/api/v1/ingest?format=syslog&host=web-1"
done
```

This is only an example; an agent does it better, because it remembers its position and collects lines.

## Searching events

`GET /events` takes `from`, `to`, `source`, `agent`, `host`, `dataset`, `category`, `action`, `outcome`, `src`, `dst`, `ip`, `user` and up to ten other fields as `field.<name>`. A `*` at the end is a wildcard. `q` searches the text of the original record, which reads the events one after the other and takes longer. So does a search for a field that has no index of its own; at most three such searches run at once. A search that takes more than 25 seconds ends with 503 `slow`: choose a shorter time, a host or an address.

## Live events

`GET /events/live` sends new events as server-sent events. It takes the filters of the search, but no time. Each event is a `data:` line with the event as JSON. Every 10 seconds the server sends `event: skipped` with the number of events that were left out because the reader was too slow. It also checks then that the person or key may still read. At most 50 streams are open at once, and 5 for each person or key (429 `too_many_viewers`). After 30 minutes the stream ends, and the client connects again.

## Fetching decisions

`GET /enforce/blocklist?format=` writes the blocked addresses and networks as `plain` (default), `haproxy`, `nginx` (`deny ...;` lines) or `nftables`. The `nftables` form empties the sets `blocked4` and `blocked6` of the table `inet tameng` and fills them again, so the table and the two sets have to exist already, with `flags interval` because networks go in as well. Agents cannot fetch this list.

`GET /enforce/decisions?since=<last>` also has accounts and sessions, and answers only what has changed since the number `last` of the answer before. An entry with `active: false` has ended. `full: true` means that the list replaces everything that the enforcer knew: it is the answer to `since=0`, to a number that the server never gave, and when more than 10,000 things have changed.

## Health and metrics

These addresses are outside of `/api/v1`.

| Address | Needs | Answer |
|---|---|---|
| `/healthz` | nothing | 200 while the process runs |
| `/readyz` | nothing | 200 when the database can be written and the server is not shutting down, otherwise 503 |
| `/statusz` | nothing | The same, and 503 while a problem is critical. It does not say which |
| `/metrics` | a key with the role `viewer` or higher, or `enforcer`; a session also works | Prometheus text format |

The names start with `tameng_`.

| Name | Kind | Meaning |
|---|---|---|
| `records_received_total`, `records_refused_total`, `records_dropped_total` | counter | Records accepted into the queue; refused because the queue was full or the sender is not allowed; syslog messages that were lost |
| `events_processed_total`, `events_repeated_total`, `events_failed_total` | counter | Events that went through all rules; delivered again and counted once; records that were not understood |
| `alerts_total`, `decoder_panics_total`, `enrichment_failures_total`, `store_failures_total` | counter | Alerts; failures inside a decoder or a correlation; events stored without enrichment; writes that had to be repeated |
| `queue_bytes`, `queue_limit_bytes`, `queue_corrupted_bytes_total` | gauge, gauge, counter | What waits in the queue; its size; bytes of it that were damaged |
| `engine_groups`, `engine_entries`, `engine_evicted_total` | gauge, gauge, counter | What the rules remember; groups forgotten too early |
| `checkpoint_age_seconds` | gauge | Time since the state was stored, once there was a first checkpoint |
| `event_delay_seconds` | histogram | From the arrival of a record to the end of its processing |
| `http_request_seconds` | histogram | Requests to the interface, with the labels `method` and `route`; the route is the pattern, never an identifier |
| `memory_bytes`, `cpu_seconds_total`, `disk_free_bytes`, `disk_size_bytes` | gauge, counter, gauge, gauge | The server itself and the disk of the data |
| `source_last_event_timestamp_seconds`, `source_silent` | gauge | For each source, the first 500: the last event, and 1 when it is silent for longer than it may be |
| `agents` | gauge | Label `state`: `connected`, `away` or `disabled` |
| `feed_last_success_timestamp_seconds`, `feed_indicators` | gauge | For each enabled feed |
| `problems` | gauge | Label `level`: `critical` or `warning` |
| `open_incidents` | gauge | Label `severity` |

Labels hold names of sources, such as `syslog:192.0.2.1` or `agent:web-1`, and of feeds. They never hold users or identifiers of incidents.

## All routes

<!-- begin routes, written by make docs -->

| Method | Path | For | What it does |
|---|---|---|---|
| POST | `/api/v1/login` | everybody | Log in and get a session cookie |
| POST | `/api/v1/logout` | viewer, analyst, responder, admin | End the session |
| GET | `/api/v1/me` | viewer, analyst, responder, admin, ingest, enforcer, gateway, agent | Who the credentials belong to |
| POST | `/api/v1/me/password` | viewer, analyst, responder, admin | Change the own password |
| POST | `/api/v1/me/totp` | viewer, analyst, responder, admin | Propose a secret for the second factor |
| PUT | `/api/v1/me/totp` | viewer, analyst, responder, admin | Confirm the second factor with a code |
| DELETE | `/api/v1/me/totp` | viewer, analyst, responder, admin | Remove the second factor |
| GET | `/api/v1/users` | admin | List users |
| POST | `/api/v1/users` | admin | Create a user with a first password |
| PUT | `/api/v1/users/{id}` | admin | Change the role, or lock out; what is not sent stays as it is |
| POST | `/api/v1/users/{id}/password` | admin | Set a new first password |
| DELETE | `/api/v1/users/{id}/totp` | admin | Remove the second factor of somebody who has lost it |
| DELETE | `/api/v1/users/{id}` | admin | Remove a user |
| GET | `/api/v1/keys` | admin | List API keys |
| POST | `/api/v1/keys` | admin | Create an API key; it is shown once |
| DELETE | `/api/v1/keys/{id}` | admin | Revoke an API key |
| GET | `/api/v1/overview` | viewer, analyst, responder, admin | The state of everything at a glance |
| GET | `/api/v1/series` | viewer, analyst, responder, admin | A counter over time |
| GET | `/api/v1/sums` | viewer, analyst, responder, admin | A counter added up for each label |
| GET | `/api/v1/events` | viewer, analyst, responder, admin | Search events, newest first |
| GET | `/api/v1/events/top` | viewer, analyst, responder, admin | The most frequent values of a field |
| GET | `/api/v1/events/histogram` | viewer, analyst, responder, admin | Matching events over time |
| GET | `/api/v1/events/live` | viewer, analyst, responder, admin | New events as server-sent events |
| GET | `/api/v1/events/{id}` | viewer, analyst, responder, admin | One event with all fields and the original record |
| GET | `/api/v1/alerts` | viewer, analyst, responder, admin | List alerts |
| GET | `/api/v1/alerts/{id}` | viewer, analyst, responder, admin | One alert with its events |
| GET | `/api/v1/incidents` | viewer, analyst, responder, admin | List incidents, the most urgent first |
| GET | `/api/v1/incidents/{id}` | viewer, analyst, responder, admin | Everything about one incident |
| PATCH | `/api/v1/incidents/{id}` | analyst, responder, admin | Assign, judge, escalate or close |
| POST | `/api/v1/incidents/{id}/notes` | analyst, responder, admin | Add a note |
| GET | `/api/v1/incidents/{id}/report` | viewer, analyst, responder, admin | Export a report |
| GET | `/api/v1/rules` | viewer, analyst, responder, admin | List rules with their results |
| GET | `/api/v1/rules/{id}` | viewer, analyst, responder, admin | One rule with text, versions and tests |
| POST | `/api/v1/rules/check` | analyst, responder, admin | Check rules and run their tests without saving |
| POST | `/api/v1/rules/replay` | analyst, responder, admin | Try rules on stored events |
| POST | `/api/v1/rules` | analyst, responder, admin | Save own rules, in the Sigma format |
| PUT | `/api/v1/rules/{id}/enabled` | analyst, responder, admin | Switch a rule on or off |
| DELETE | `/api/v1/rules/{id}` | analyst, responder, admin | Remove an own rule |
| GET | `/api/v1/coverage` | viewer, analyst, responder, admin | ATT&CK techniques with rules and alerts |
| GET | `/api/v1/exceptions` | viewer, analyst, responder, admin | List exceptions from rules |
| POST | `/api/v1/exceptions` | analyst, responder, admin | Keep a rule quiet for something harmless |
| DELETE | `/api/v1/exceptions/{id}` | analyst, responder, admin | Remove an exception |
| GET | `/api/v1/decoders` | viewer, analyst, responder, admin | List built-in and own decoders |
| POST | `/api/v1/decoders` | analyst, responder, admin | Save an own decoder |
| POST | `/api/v1/decoders/try` | analyst, responder, admin | See what becomes of a line |
| DELETE | `/api/v1/decoders/{id}` | analyst, responder, admin | Remove an own decoder |
| GET | `/api/v1/actions` | viewer, analyst, responder, admin | List measures |
| GET | `/api/v1/actions/kinds` | viewer, analyst, responder, admin | Which measures exist |
| POST | `/api/v1/actions` | analyst, responder, admin | Propose a measure, or carry it out with the right role |
| POST | `/api/v1/actions/{id}/approve` | responder, admin | Let a proposal run, with a note if you like |
| POST | `/api/v1/actions/{id}/reject` | responder, admin | Refuse a proposal |
| POST | `/api/v1/actions/{id}/undo` | responder, admin | Take a measure back |
| GET | `/api/v1/policies` | viewer, analyst, responder, admin | List response policies |
| POST | `/api/v1/policies` | admin | Create or change a response policy |
| DELETE | `/api/v1/policies/{id}` | admin | Remove a response policy |
| GET | `/api/v1/allowlist` | viewer, analyst, responder, admin | List what may never be hit |
| POST | `/api/v1/allowlist` | responder, admin | Protect a network, user or machine, and take back what hits it now |
| DELETE | `/api/v1/allowlist/{id}` | responder, admin | Remove a protection |
| GET | `/api/v1/decisions` | viewer, analyst, responder, admin | List what enforcers refuse |
| GET | `/api/v1/channels` | viewer, analyst, responder, admin | List notification channels |
| POST | `/api/v1/channels` | admin | Create or change a notification channel |
| POST | `/api/v1/channels/{id}/test` | admin | Send a test message |
| DELETE | `/api/v1/channels/{id}` | admin | Remove a notification channel |
| GET | `/api/v1/vulnerabilities` | viewer, analyst, responder, admin | Holes of installed packages, the most urgent first |
| GET | `/api/v1/vulnerabilities/summary` | viewer, analyst, responder, admin | How many holes are open, where, and how fresh the lists are |
| GET | `/api/v1/vulnerabilities/export` | viewer, analyst, responder, admin | The same list as CSV, at most 10,000 rows |
| POST | `/api/v1/vulnerabilities/{id}/accept` | analyst, responder, admin | Accept the risk of a hole for a while, with a reason |
| DELETE | `/api/v1/vulnerabilities/{id}/accept` | analyst, responder, admin | Take the acceptance back |
| GET | `/api/v1/feeds` | viewer, analyst, responder, admin | List intelligence feeds and their state |
| POST | `/api/v1/feeds` | admin | Create or change a feed |
| POST | `/api/v1/feeds/{id}/sync` | analyst, responder, admin | Fetch a feed now |
| DELETE | `/api/v1/feeds/{id}` | admin | Remove a feed with its indicators |
| GET | `/api/v1/indicators` | viewer, analyst, responder, admin | Search indicators |
| GET | `/api/v1/reputation` | viewer, analyst, responder, admin | What is known here about an address, domain or checksum |
| POST | `/api/v1/reputation/ask` | analyst, responder, admin | Ask the configured reputation services |
| GET | `/api/v1/agents` | viewer, analyst, responder, admin | List agents |
| PUT | `/api/v1/agents/{id}/enabled` | admin | Accept or refuse an agent |
| DELETE | `/api/v1/agents/{id}` | admin | Forget an agent that is refused |
| GET | `/api/v1/enrollments` | admin | List tokens with which agents can join |
| POST | `/api/v1/enrollments` | admin | Create a token with which agents can join; it is shown once |
| DELETE | `/api/v1/enrollments/{id}` | admin | Make a token useless |
| GET | `/api/v1/assets` | viewer, analyst, responder, admin | List machines and services |
| GET | `/api/v1/assets/{id}` | viewer, analyst, responder, admin | One machine with its inventory |
| POST | `/api/v1/assets` | analyst, responder, admin | Add a machine, or change its importance and owner |
| DELETE | `/api/v1/assets/{id}` | admin | Remove a machine from the inventory |
| GET | `/api/v1/sources` | viewer, analyst, responder, admin | List what delivers events |
| PUT | `/api/v1/sources` | analyst, responder, admin | Say after what silence somebody wants to know |
| GET | `/api/v1/system` | viewer, analyst, responder, admin | Health, throughput and problems |
| GET | `/api/v1/system/config` | admin | The configuration in use, without secrets |
| GET | `/api/v1/system/settings` | viewer, analyst, responder, admin | Settings that can be changed here |
| PUT | `/api/v1/system/settings` | admin | Change settings, except the pause of automatic measures |
| POST | `/api/v1/system/pause` | responder, admin | Stop all automatic measures at once, or allow them again |
| POST | `/api/v1/system/backup` | admin | Write a backup on the server |
| GET | `/api/v1/audit` | admin | Who has done what |
| GET | `/api/v1/audit/check` | admin | Check that nobody has changed the audit log |
| GET | `/api/v1/dead-letters` | analyst, responder, admin | Records that could not be understood |
| POST | `/api/v1/dead-letters/retry` | analyst, responder, admin | Process them again, for example with a new decoder |
| DELETE | `/api/v1/dead-letters` | admin | Remove all of them |
| GET | `/api/v1/openapi.json` | everybody | This interface as an OpenAPI document |
| POST | `/api/v1/ingest` | admin, ingest, gateway | Deliver events, one record on each line; JSON arrays are accepted too |
| GET | `/api/v1/enforce/decisions` | admin, enforcer, gateway, agent | What to refuse, or what has changed since a number |
| GET | `/api/v1/enforce/blocklist` | admin, enforcer, gateway | Blocked addresses and networks as text, one on each line |
| POST | `/api/v1/agent/enroll` | everybody | Join with an enrollment token |
| POST | `/api/v1/agent/events` | agent | Deliver observations, one JSON object on each line |
| POST | `/api/v1/agent/hello` | agent | Report the state and fetch work |
| POST | `/api/v1/agent/actions/{id}` | agent | Report what became of a measure |
| POST | `/api/v1/agent/vulnerabilities` | agent | Report all holes of the installed packages |

<!-- end routes -->
