# Security of the platform

A server that sees every log and can block addresses is a worthwhile target. This page says how it protects itself, and what is left to you.

## Who may do what

| Role | May |
|---|---|
| `viewer` | Look at everything except people, keys, tokens for agents, the configuration, the audit log and the records that were not understood |
| `analyst` | Also work on incidents and notes, write rules, decoders and exceptions, change the importance of machines, fetch a feed now, set the silence of a source, process unreadable records again, ask reputation services, and propose measures |
| `responder` | Also decide about measures (approve, reject, undo, or carry out at once), protect targets, and pause the automatic response |
| `admin` | Also manage people, keys, tokens and agents, policies, feeds, channels and settings, make backups, and remove records that were not understood. Only an administrator may ask for a measure without an end |
| `ingest` | A program that delivers events, nothing else |
| `enforcer` | A program that fetches the decisions |
| `gateway` | Both, for the Tameng gateway |
| `agent` | What an agent needs, for itself only. Agents get this role when they join, and it cannot be given to a key |

People have one of the first four roles, and each includes the ones before it. API keys can have any role except `agent`. Whoever is changed to another role, or locked out, has to sign in again. There is always at least one active administrator.

One table in [`routes.go`](../../internal/soc/api/routes.go) says for each route who may use it. A test calls every route with every role and compares. [API](api.md) lists the routes with their roles.

## What is built in

| Against | Measure |
|---|---|
| Guessed passwords | PBKDF2-SHA256 with 600,000 rounds and a salt of its own for each password; 12 to 256 characters, at least 6 different ones, without the user name in it. Wrong passwords never lock an account, because then a stranger could lock out the owner. Instead, five wrong ones for one name from one address make that address wait 30 seconds, then longer, up to 15 minutes; an IPv6 network of /64 counts as one address. All addresses together get 30 tries for one name and then one every 30 seconds, but an address from which this name has signed in during the last 30 days is not counted. Ten sign-in attempts a minute for an address. Only a few passwords are checked at once, so that guessing cannot use up the processors, and a name that does not exist takes as long as a wrong password. A second factor (TOTP, each code only once) |
| Stolen sessions | Cookie with `HttpOnly` and `SameSite=Strict`, and `Secure` when the connection is TLS; ends after 2 hours without use and after 12 hours, and when the password or the role changes; only its hash is stored |
| Requests from other sites | A header that only the dashboard sends, a check of `Origin` and `Sec-Fetch-Site`, and a check of the host name against DNS rebinding |
| Script injection | Nothing is written as HTML; a strict content security policy without inline scripts, no framing, no referrer, and `no-store` for every answer of the API |
| SQL injection | Values are always parameters; names of fields come from a list of allowed characters |
| Reaching into your network through feeds and webhooks | Private, loopback and metadata addresses are refused after the name was resolved. A redirect to another host is not followed. Proxy variables are not used |
| Patterns that take forever | Rules use RE2, whose time grows with the length of the text only |
| Floods | Limits for the size of records, deliveries and unpacked data; a limit of requests for each client; expensive searches run three at a time |
| Forged log lines | syslog only from named networks; each event names the agent or key that delivered it, which the sender cannot change; an automatic block needs a complete connection |
| A changed audit log | Entries form a chain that is sealed with a key. Whoever can write to the database, but does not have `master.key`, cannot change, remove or add an entry unnoticed |
| Secrets in logs | After the rules have seen a record, values that follow names such as `password`, `secret`, `token` or `api_key`, `Bearer` and `Basic` credentials, passwords inside addresses (`user:password@host`), and well-known keys (AWS access keys, tokens of GitHub and Slack, JWTs) are replaced by `[REDACTED]`, in the original record and in every field, before anything is stored. Records that were not understood are masked in the same way |
| Secrets in the database | The secrets of feeds, the addresses and secrets of channels and the second factors are encrypted with AES-256-GCM. Passwords and keys of people and programs are stored only as hashes |
| A server that was taken over | Agents do only what their own file allows |
| Code from elsewhere | Two libraries, pinned and verified; the CI checks them against the Go vulnerability database |

## What is left to you

- **The network.** The dashboard belongs into an internal network or behind a VPN, not on the internet.
- **The disk.** Events are not encrypted. Use an encrypted disk if the machine or its backups can be stolen.
- **`master.key`** and the backups must not be stored at the same place. A backup holds everything that the server holds, with all personal data in it, and needs the same care as the server.
- **The first password.** It is printed when the server starts for the first time. In a container it stays in the log. Set `TAMENG_SERVER_ADMIN_PASSWORD`, or change the password at once.
- **Keys in the address of a feed.** An address is stored as written. Put the key of a service into the field for the secret, which is encrypted and sent in a header.
- **The audit log against an administrator of the machine.** Whoever is root on the server has `master.key` as well and can write a new chain. If you need proof against that person, send the log of the server to another machine, or set `TAMENG_SERVER_KEY` from a store for secrets that they cannot read.
- **Analysts may switch rules off** and write exceptions, because tuning is their work. Each change is in the audit log with its author.
- **The Docker socket** gives an agent full control of the machine. Leave it out where you do not need container events.
- **People.** Everybody with the role *viewer* can read all events. There is no division by department.
- **Logs can lie.** An attacker who has taken over a machine can send false events from it. The events of other machines are not affected.

Report a weakness as [SECURITY.md](../../SECURITY.md) describes.

## Personal data

Unlike the gateway, the platform stores real addresses and user names, because without them nobody could connect events or repair anything.

- Decide how long events are kept. The default is 30 days.
- Do not send content that you do not need: bodies of messages, form fields, names of customers. Masking finds passwords, tokens and keys, **not names, health data or free text**. Addresses, user names, e-mail addresses and web addresses are stored as they are.
- Messages to chat services and webhooks contain the title of the rule, the severity, the confidence, the risk, the techniques and a link, but no address and no user. Only the measure *webhook*, asked for by hand and without an incident, sends its reason and its target as they were typed.
- Asking a reputation service tells it the address, domain or checksum, and nothing else. This happens only when a person presses the button, only for public addresses, only when a key for the service is set, and it can be switched off. The answer is kept for 30 days and used again for one day.
- Feeds are only fetched. Nothing about your events goes to them. The countries of addresses come from a file on the server.
- The server makes no other connections to the outside: no update check and no telemetry.
- Reports and exports contain what the incident contains. Mask them before they leave the company.

### How long what is kept

| What | Where | Kept |
|---|---|---|
| Events, with the original record | One file for each day of arrival | `event_days`, 30 days by default |
| Records that were not understood | Not understood, under System health | As events, and at most 20,000 |
| Alerts and incidents, with addresses, user names and machine names, also in titles and notes | State | After an incident was closed, `incident_days`: 365 days by default. Open incidents stay |
| The copies of events that prove an alert | State, with the alert | As the alert. **They outlive the events** |
| Measures with their targets | State | `incident_days` after the request, except those that are still in force |
| Audit log: the address of every sign-in, the name of the account at a failed sign-in (a name that does not exist is not written down, because it may be a password), and each change with its details such as targets of measures and values of exceptions | State | `audit_days`: 365 days by default, at least 30 |
| Sessions with the address and the browser of the person | State | Until they end. A session is valid for 12 hours at most, and expired ones are removed at the next sign-in |
| Machines with their inventory (accounts that can log in, listening ports, packages) | State | Until an administrator removes them |
| Sources, and agents that are refused | State | `incident_days` after their last sign |
| Counters for the charts | State | By minute for 2 days, by hour for `incident_days` |
| Backups | `backup_dir` | The newest `backup_keep`, 7 by default |

Shorter times under **Settings, Storage and defaults** count at once. Backups made earlier keep what they had.

Collecting logs of employees and customers has legal conditions in most countries, for example under the Indonesian UU PDP or the GDPR. Let the people who are responsible for data protection confirm purpose, time and access before you start.
