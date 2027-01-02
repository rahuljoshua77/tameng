# Architecture of the platform

```mermaid
flowchart LR
  subgraph Sources
    A[Agents<br/>logs, files, processes, connections, Docker]
    G[Tameng gateway]
    S[syslog]
    H[HTTP API]
    F[Files on the server]
  end
  subgraph Server["tameng server, one process"]
    Q[(Queue<br/>on disk)]
    P[Decode, enrich,<br/>match, mask]
    E[(Events<br/>one file per day)]
    C[Correlate<br/>and learn]
    I[Alerts and<br/>incidents]
    R[Policies,<br/>approval, guards]
    N[Notifications]
    D[(State<br/>SQLite)]
  end
  T[Threat intelligence] --> P
  A & G & S & H & F --> Q --> P --> E
  P --> C --> I --> R
  I --> N
  I & R --- D
  R -->|decisions| B[Gateways, firewalls,<br/>proxies, agents]
  U[Dashboard and API] --- D
  U --- E
```

## The way of an event

1. **Receive.** A record is written to a queue on the disk and flushed (`fsync`) before the sender gets its confirmation. A crash after that loses nothing. When the queue is full, senders are told to wait instead of being silently dropped. Only UDP syslog cannot wait; lost messages are counted and reported. Records come in through five doors:

   | Door | How | Limits |
   |---|---|---|
   | HTTP | `POST /api/v1/ingest`, one record on each line or a JSON array, also with gzip | A record 256 KiB, a delivery 32 MiB and 100,000 records |
   | Agents | `POST /api/v1/agent/events` | The same |
   | Syslog | UDP, TCP, or TCP with TLS, from named networks only | Packets of 64 KiB, 1,000 connections |
   | Files of the server | Followed across rotation | Lines of 200 KiB, 1,000 files |
   | Gateways | The same door as HTTP, with a key of the role *gateway* | The same |

   The queue is limited by `queue_mb`. [Configuration](configuration.md#server) and [API](api.md#delivering-events) have the details.
2. **Decode.** A [decoder](rules.md#decoders) turns the record into an event with common names that follow the Elastic Common Schema, such as `source.ip` and `user.name`. Times are converted to UTC. An event that claims to be more than a minute in the future, or more than 30 days in the past, gets the time of arrival instead; the field `event.time_corrected` says so and `event.original_time` keeps the claim. A source whose times are always several minutes late or ahead is reported as a problem. What no decoder understands goes to **Not understood** (the API calls these dead letters), from where it can be processed again.
3. **Recognise repeats.** Each record from an agent or a log file has a stable key, and so has a delivery with an `Idempotency-Key`. A delivery that is repeated after a broken connection is not counted twice. The server remembers the last 100,000 keys, also across a restart.
4. **Enrich.** The inspection that the gateway uses looks at web requests in access logs for attacks. Addresses, domains, URLs and checksums are compared with threat intelligence, and the country of an address is added from a [file of yours](configuration.md#server). The importance of a machine counts later, when an incident is assessed. A failure here costs these additions, never the event.
5. **Match.** All rules run on all processors at once. Each condition is first tried with a cheap test on fixed texts.
6. **Mask.** After the rules have seen the original, passwords, tokens and keys are replaced before anything is stored.
7. **Store and correlate** at the same time. Correlation runs in the order of arrival, in a single goroutine, so the same input leads to the same result.
8. **Open or extend an incident.** Alerts about the same outside address, the same user on the same machine, or the same machine within an hour belong together.
9. **Respond.** Policies propose measures or carry them out, within [fixed limits](response.md#limits-that-no-policy-can-lift).

## Detection

| Kind | How it decides | Example |
|---|---|---|
| Pattern | One event fits a rule | A reverse shell on a command line |
| Counting | So many events, or different values, within a time | 10 failed logins from one address in 5 minutes; 8 different accounts |
| Sequence | Rules that fire in an order for the same address, user or machine | Scan, then password guessing, then a login |
| Unusual | A value that is new, or a number far above what is usual, after a time of learning | A login from a country that is new for this user |
| Intelligence | Something in the event is on a feed | A login from an address that a feed reports |
| Silence | A source that was active sends nothing | An agent was stopped |

Each alert says why it exists in a sentence with numbers, and links to the events behind it. There is no score that nobody can explain, and no trained model.

**Severity, confidence and risk** are three things. Severity says how bad it would be. Confidence says how sure the rule is. Risk, from 1 to 100, orders the work: severity, weighted with the confidence, plus the importance of the machine. Several rules that agree raise the confidence, but each further one counts half, because they look at the same events. The incident page shows the calculation.

**Memory is limited.** A correlation keeps a limited number of groups, and values per group. When it has to forget one too early, the health page says so.

## What survives a crash

| What | How |
|---|---|
| Records that were confirmed | In the queue until their results are stored. A file of the queue is removed only after the database was synced to the disk |
| Events | Stored with a key, so that processing them again changes nothing |
| Counters of running correlations and what baselines have learned | Saved every `checkpoint_seconds`, ten by default, together with the position in the queue. After a crash, what came later is processed again from the queue |
| Alerts, incidents, measures | One transaction each |

SQLite runs in WAL mode with `synchronous=NORMAL`: a commit survives the end of the process, but a power cut can lose the last ones. That does no harm, because the queue still holds the records until the database was synced. When the process ends normally, the last state is saved first.

A test kills the server while it works and compares the result with a run that was not disturbed.

## Data

```mermaid
erDiagram
  USERS ||--o{ SESSIONS : has
  AGENTS ||--o| ASSETS : reports
  SOURCES }o--o| AGENTS : "read by"
  RULES ||--o{ RULE_VERSIONS : has
  RULES ||--o{ EXCEPTIONS : "kept quiet by"
  RULES ||--o{ ALERTS : raises
  INCIDENTS ||--o{ ALERTS : groups
  ALERTS ||--o{ EVIDENCE : "is proved by"
  EVIDENCE }o--|| EVENTS : copies
  INCIDENTS ||--o{ INCIDENT_ENTITIES : "is about"
  INCIDENTS ||--o{ INCIDENT_NOTES : has
  INCIDENTS ||--o{ INCIDENT_HISTORY : has
  POLICIES ||--o{ ACTIONS : asks
  INCIDENTS ||--o{ ACTIONS : "is answered by"
  ACTIONS ||--o| DECISIONS : "takes effect as"
  FEEDS ||--o{ INDICATORS : contains
  CHANNELS ||--o{ OUTBOX : sends
```

Two kinds of files, both SQLite: `db/tameng.db` with the state, and one file of events for each day, `db/events/YYYYMMDD.db`, named after the day of arrival in UTC. Removing old events means deleting a file. The evidence of an alert is copied into the state, so it is still there when the events of that day are gone.

The state has 34 tables, 32 of them from the first migration, `removed_ids` from the second and `schema_migrations`; the diagram shows the main ones. A file of events has one table, `events`, with the columns that are searched most and the rest as JSON. One connection writes, up to eight read, and a search that has to read every event waits for one of three places.

Numbered migrations in [`internal/soc/store/migrations`](../../internal/soc/store/migrations) bring an older database up to date at the start; `schema_migrations` lists those that were applied, with a checksum, and a migration that was changed afterwards stops the server. A newer database is refused by an older program. The numbers of things that were removed, such as users, feeds and policies, are never used again. `audit` is a chain: each entry is sealed together with the one before it (HMAC-SHA256, with a key that is derived from the master key), and the two ends of the chain are sealed as well. A trigger refuses to change an entry. The page **Audit log** checks the chain each time it is opened, and names the first entry that does not fit.

A change and its entry in the audit log are one transaction. So the entries have the order of the changes, also when two people change the same thing at once, and there is no change without its entry. The settings and the pause of automatic measures are the exception: their change and their entry are two transactions, one after the other under a lock, and a crash of the server between the two leaves such a change without an entry. A change goes on when the client breaks the connection.

A backup writes a consistent copy of each database into a new directory while the server works (`VACUUM INTO`), under a temporary name that is changed when it is complete, and removes the oldest ones beyond `backup_keep`. It does not contain `master.key`. `tameng server restore` tries the copy before it replaces anything, and moves the present database aside. A day of events with a damaged file does not stop the server: it is put aside, a new file is started, and the page about the system names the day.

## Where the code is

| Package under `internal/soc` | Task |
|---|---|
| `event`, `parse` | The common event, masking, decoders |
| `sigma`, `rules`, `detect` | Reading rules, the built-in ones, running and correlating them |
| `queue`, `ingest`, `tail` | The queue, the pipeline, following files |
| `store` | Everything that is kept |
| `intel`, `enrich` | Feeds, reputation, context |
| `incident`, `respond` | Grouping and risk; policies, guards, notifications |
| `api`, `ui` | The interface for programs and for people |
| `agent`, `wire` | The agent and what it says to the server |
| `server`, `demo` | Putting it together, self-monitoring; the invented company |

The gateway lives beside it and is described in [its own architecture](../architecture.md). `internal/platform` is the only connection between the two: findings go to the server, decisions come back. Each works without the other.

## Limits of this design

- One server. A second one cannot share the database; a data directory is locked by the first process that opens it. If the server is down, agents, gateways and log files keep what they have and deliver it later, and gateways keep their blocks. Nothing is detected in the meantime.
- Searching for a text reads the events one after the other, because there is no full-text index. [Performance](performance.md) says how long that takes.
- The agent looks at processes and connections every few seconds. What lives shorter is only seen with auditd, Sysmon or Falco, which it reads.
