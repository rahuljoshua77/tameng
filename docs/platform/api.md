# API

Everything the dashboard does goes through this API, so everything can be automated. The base is `https://<server>/api/v1`; `GET /api/v1/openapi.json` describes it for tools.

## Signing in

Programs use a key, made under **Settings, API keys**, with the smallest role that is enough. It is shown once.

```sh
curl -sS -H "Authorization: Bearer <API_KEY>" "https://soc.example.com:8443/api/v1/incidents?status=open&limit=5"
```

The dashboard uses a cookie. Requests with a cookie that change something also need the header `X-Tameng`.

## Conventions

- Bodies are JSON, times are RFC 3339 in UTC. Unknown fields are refused.
- Lists take `limit` and `offset` and answer `{"items": [...], "total": n}`. Events take `cursor` instead, from `next` of the page before.
- An error is `{"error": {"code": "...", "message": "..."}}` with a fitting status. The message is written for people.
- 401 means signed out, 403 the wrong role, 409 that somebody else was faster, 422 that the content does not make sense, 429 slow down or that the queue is full, 503 that the server is busy. Senders of events must repeat after 429 and 503, after the seconds in `Retry-After` if it is there.
- Whoever changes something should send back the `revision` that came with it (`version` for a rule). If somebody else has changed it in the meantime, the answer is 409 and nothing is lost. Without a revision, the change replaces what is there.
- A change goes on when the client breaks the connection. Look at the state before you repeat it.
- A client may ask about 100 times a second, and 300 times at once.

## Delivering events

`POST /ingest` takes one record on each line, or a JSON array, also compressed with gzip. A delivery may have 32 MiB, a record 256 KiB. The answer comes when everything is safe on the disk.

| Parameter | Meaning |
|---|---|
| `source` | A name for the source. The name of the key is put before it |
| `format` | The [decoder](rules.md#decoders); without it the format is recognised. `tameng-gateway` needs a key with the role *gateway*, and `tameng-agent` only comes from agents, so that nobody else can speak for them |
| `host` | The machine, if the records do not say |

With a header `Idempotency-Key`, a delivery that is repeated after a broken connection is counted once. It has 8 to 64 letters, digits, dashes or underscores.

One record is one event. A file or an answer that holds many events in one object has to be unwrapped before it is delivered, for example `jq -c '.Records[]'` for the files of CloudTrail. Delivered whole with a named format, such a record ends up under **Not understood**. [Connect clouds, identity services and gateways](../integration.md#connect-clouds-identity-services-and-gateways) shows this for AWS, Google Cloud, Azure, Keycloak, Kong and others.

```sh
tail -F /var/log/app.log | while IFS= read -r line; do
  printf '%s\n' "$line" | curl -sS --retry 5 --data-binary @- \
    -H "Authorization: Bearer <API_KEY>" "https://soc.example.com:8443/api/v1/ingest?format=syslog&host=web-1"
done
```

This is only an example; an agent does it better, because it remembers its position and collects lines.

## Searching events

`GET /events` takes `from`, `to`, `source`, `agent`, `host`, `dataset`, `category`, `action`, `outcome`, `src`, `dst`, `ip`, `user` and up to ten other fields as `field.<name>`. A `*` at the end is a wildcard. `q` searches the text of the original record, which reads the events one after the other and takes longer.

## Fetching decisions

`GET /enforce/blocklist?format=` writes the blocked addresses as `plain` (default), `haproxy`, `nginx` or `nftables`. `GET /enforce/decisions?since=<last>` also has accounts and sessions, and answers only what has changed since the number `last` of the answer before.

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

<!-- end routes -->
