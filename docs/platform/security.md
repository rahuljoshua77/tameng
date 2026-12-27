# Security of the platform

A server that sees every log and can block addresses is a worthwhile target. This page says how it protects itself, and what is left to you.

## Who may do what

| Role | May |
|---|---|
| `viewer` | Look at everything except people, keys and the audit log |
| `analyst` | Also work on incidents, write rules and exceptions, and propose measures |
| `responder` | Also decide about measures, protect targets and pause the automatic response |
| `admin` | Also manage people, keys, policies, feeds, channels and settings |
| `ingest` | A program that delivers events, nothing else |
| `enforcer` | A program that fetches the decisions |
| `gateway` | Both, for the Tameng gateway |
| `agent` | What an agent needs, for itself only |

One table in [`routes.go`](../../internal/soc/api/routes.go) says for each route who may use it. A test calls every route with every role and compares.

## What is built in

| Against | Measure |
|---|---|
| Guessed passwords | PBKDF2-SHA256 with 600,000 rounds; at least 12 characters; five wrong ones lock the account for 15 seconds, then longer, up to 15 minutes; ten attempts a minute for an address; a second factor (TOTP) |
| Stolen sessions | Cookie with `HttpOnly`, `Secure` and `SameSite=Strict`; ends after 2 hours without use and after 12 hours; only its hash is stored |
| Requests from other sites | A header that only the dashboard sends, and a check of the host name against DNS rebinding |
| Script injection | Nothing is written as HTML; a strict content security policy without inline scripts |
| SQL injection | Values are always parameters; names of fields come from a list of allowed characters |
| Reaching into your network through feeds and webhooks | Private, loopback and metadata addresses are refused after the name was resolved, also after a redirect |
| Patterns that take forever | Rules use RE2, whose time grows with the length of the text only |
| Floods | Limits for the size of records, deliveries and unpacked data; a limit of requests for each client; expensive searches run three at a time |
| Forged log lines | syslog only from named networks; each event names the agent or key that delivered it, which the sender cannot change; an automatic block needs a complete connection |
| A changed audit log | Entries form a chain that is sealed with a key. Whoever can write to the database, but does not have `master.key`, cannot change, remove or add an entry unnoticed |
| Secrets in logs | Passwords, tokens and keys are masked before anything is stored |
| Secrets in the database | Encrypted with AES-256-GCM |
| A server that was taken over | Agents do only what their own file allows |
| Code from elsewhere | Two libraries, pinned and verified; the CI checks them against the Go vulnerability database |

## What is left to you

- **The network.** The dashboard belongs into an internal network or behind a VPN, not on the internet.
- **The disk.** Events are not encrypted. Use an encrypted disk if the machine or its backups can be stolen.
- **`master.key`** and the backups must not be stored at the same place.
- **The audit log against an administrator of the machine.** Whoever is root on the server has `master.key` as well and can write a new chain. If you need proof against that person, send the log of the server to another machine, or set `TAMENG_SERVER_KEY` from a store for secrets that they cannot read.
- **Analysts may switch rules off** and write exceptions, because tuning is their work. Each change is in the audit log with its author.
- **The Docker socket** gives an agent full control of the machine. Leave it out where you do not need container events.
- **People.** Everybody with the role *viewer* can read all events. There is no division by department.
- **Logs can lie.** An attacker who has taken over a machine can send false events from it. The events of other machines are not affected.

Report a weakness as [SECURITY.md](../../SECURITY.md) describes.

## Personal data

Unlike the gateway, the platform stores real addresses and user names, because without them nobody could connect events or repair anything.

- Decide how long events are kept. The default is 30 days.
- Do not send content that you do not need: bodies of messages, form fields, names of customers. Masking finds passwords, tokens and keys, **not names, health data or free text**.
- Messages to chat services and webhooks contain the title, the severity and a link, but no address and no user. Only the measure *webhook*, asked for by hand and without an incident, contains its target.
- Asking a reputation service tells it the address, domain or checksum. This happens only when a person presses the button, and can be switched off.
- Feeds are only fetched. Nothing about your events goes to them.
- Reports and exports contain what the incident contains. Mask them before they leave the company.

Collecting logs of employees and customers has legal conditions in most countries, for example under the Indonesian UU PDP or the GDPR. Let the people who are responsible for data protection confirm purpose, time and access before you start.
