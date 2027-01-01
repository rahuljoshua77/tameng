# Architecture of the gateway

For people who want to maintain, review or extend the gateway. The server and the agent have [a page of their own](platform/architecture.md).

![Visitors, web servers that ask, and logs reach Tameng. Clean requests pass to the application, blocked addresses go to a firewall, incidents to you](images/how-it-works.svg)

| Package | Responsibility |
|---|---|
| `inspect` | Undoes stacked encodings, then checks payloads, protocol structure and responses. Keeps no state about visitors. |
| `behaviour` | Remembers visitors, the normal shape of every route, and who owns each record. |
| `decide` | Turns evidence into an action. Every threshold lives here. |
| `brain` | Groups evidence into incidents, ranks them, runs the AI panel and learns from the operator. |
| `heal` | Virtual patches and circuit breakers. |
| `peers` | Shares blocks with other instances, encrypted and by pseudonym. |
| `ai` | OpenRouter client, prompts and validation of answers. |
| `logs` | Follows access logs, system logs and firewall logs, and turns their lines into events. |
| `guard` | Ties it together: the reverse proxy, the answers for web servers that ask, events from logs, block lists, puzzles for browsers and decoys. |
| `admin` | Dashboard and operator API. |
| `notify` | Signed webhook messages. |
| `journal` | Daily log with encrypted evidence. |
| `core` | What all packages share: the attack-method catalogue (`catalog.json`), signals, masking of personal data, pseudonyms and encryption. |
| `config` | Reads and checks the configuration. Unknown keys are errors. |
| `remote` | Keeps local copies of the lists and rules that others publish, so that Tameng works with the last good copy when a source is down. |
| `edge` | Hands blocked addresses to Cloudflare or AWS WAF. |
| `firewall` | Lets the kernel of this machine drop blocked addresses. |
| `platform` | Sends findings to a Tameng server and asks which addresses it wants refused. |
| `system` | The few things that differ between operating systems. |
| `lab` | Sample site, attack scenarios and a replay harness that runs on simulated time. |

## Detection

**Reading a request the way an application might.** Every value is decoded until nothing changes, in at most five rounds, and then also read in the ways that applications and databases read it: `+` as a space, invalid UTF-8 as the character it imitates, comments and unset shell variables removed, look-alike letters replaced. A value has to be harmless in every one of them.

**Hiding in the structure.** A gateway and an application that parse the same body differently leave a gap to hide in. So whatever cannot be read as its declared type is also inspected as plain text, both values of a repeated key are inspected, and compressed or UTF-16 bodies are unpacked first. What only makes sense as a trick, such as a multipart body without a boundary or a compression that cannot be undone, is a finding of its own.

**Proof and hints.** Syntax that does not occur in ordinary text, such as a closed quote followed by `union select`, is enough to refuse a request. A mere word such as `java.lang.Integer` is only a hint, because people also write about programs. A single hint is recorded. But somebody who sends many *different* kinds of hints within a day is trying things out. The fourth kind is slowed down, and from about the fifth the request is refused. An established visitor needs three more. Repeating the same hint adds nothing, so a page that always sends the same odd value stays usable.

**Known vulnerabilities.** `known.json` describes the requests that exploit published vulnerabilities, by path, field and value. An operator's file uses the same format and is followed while Tameng runs ([your own rules](rules.md)). A test runs every built-in rule against a request made from the rule itself, and against ordinary texts that it must not touch.

**Large bodies.** The first 256 KB (`inspect_bytes`) are inspected before the application sees anything. The rest is inspected while it streams through, so an attack behind a megabyte of junk is still found, and in enforce mode the connection to the application is cut at that point. An upload is not held back and needs no extra memory. Of an uploaded file the beginning is read: 2 KB, or 256 KB for XML and other markup. `max_body_bytes` (20 MB by default) is the largest body that is passed on at all.

**Scrambled data.** Telemetry and encrypted fields contain short matches by pure chance. In text that looks random, short matches lose most of their weight and long ones keep it.

**Expensive requests.** A body made of almost-matches can cost seconds of processor time. A request that turns out to be expensive continues in one of a few slots, so at least half of the processors stay free for everybody else. A request that is still not finished after a fixed amount of work is refused.

**Slow scans.** Automated attackers throttle themselves to stay under rate limits, and some stop when they see a 429. Tameng therefore keeps a CUSUM over the *distinct* resources a visitor tries. Failures push it up and successes pull it down. Time is not part of the formula.

**Other people's records (BOLA).** Attack agents often prove this flaw with three records or fewer, so the second foreign record is already refused. Ownership belongs to an account, reported by the application in `X-Tameng-Account` or read from the `sub` claim of a JWT. Sessions change at every login, so without an account the finding is only recorded.

Whoever reads a record first counts as its owner, because nothing else tells the gateway. That can be the attacker. So an account loses its recent claims once it has touched two records of others, and an account that collected far more records than anyone else gives way to the next reader. An attacker who reads no more than 25 records that nobody has opened yet (or four times the average number per account, if that is more), and none that is known, stays unnoticed.

**Decoys.** When someone asks for a secret file that does not exist, Tameng answers with invented credentials. You can also [hide some yourself](autonomous-attackers.md#what-you-can-do), in an app or a script. Anyone who uses them later is recognised at once, from any address. A secret file that really does exist is withheld and reported as P1.

**Responses.** The answer to a doubtful request is read before it is sent. System files, private keys and similar content are withheld. For ordinary visitors three things apply as well: an error answer with a stack trace or a database message is replaced with a neutral page of the same status, the page of a web shell is withheld, and so is the source code of a program. Everything else is only recorded, because a leak in the answer to a regular user is a fault of the application and not of the user.

**Suspicious addresses.** Being on a [list of reported addresses](rules.md#suspicious-addresses) is worth 0.3, which is less than what is needed even to record a request. It adds to other evidence and does not apply to regular users.

**Scans from many addresses.** A scanner that changes its address after every few requests stays below each single limit. What it cannot hide is that many newcomers ask for pages that never existed, each for different ones, while people with a dead link all ask for the same page. When 20 such pages have been asked for by at least four unsuccessful newcomers within six hours, a newcomer who already missed a page and asks for another one that nobody has opened is refused, or gets a puzzle. One request per address still gets through.

**Logs.** A line of a log becomes a request again, so one set of rules and one memory serve all sources. A login becomes `SSH /login`, a refused connection `PORT /22`. Nothing can be refused afterwards, so only the visitor can be blocked, and that takes [several attacks](logs.md#what-leads-to-a-block).

**Puzzles.** Behaviour that a program would show, but a person might as well, leads to a page that the browser solves by itself: it searches for a number whose SHA-256 begins with 16 zero bits (17 or 18 for a visitor with more against them). The result is a signed cookie, valid for 12 hours and bound to the address and the browser, that the gateway checks without remembering anything and removes before the application sees it. A puzzle proves a browser and not good intentions, so it never replaces a refusal, and access to the records of others never leads to one.

**Search engines.** Whoever claims to be Googlebot, Bingbot, Applebot, YandexBot, Baiduspider, PetalBot or Amazonbot is looked up: the name of the address must belong to the search engine, and that name must lead back to the address. Genuine ones may follow dead links; false ones are refused. If the name server does not answer, nothing changes. `verify_crawlers` switches the check off.

**Attackers that adapt.** A refusal is remembered with the field it was about, so whoever changes a value until it passes is judged more strictly each time. Fields that only ever receive a few words are learned, and code in them stands out without any pattern. One text in many spellings is recognised as one text. Visitors who share an address that nobody else uses, an account or a stolen decoy become one *campaign*, whose earlier stages count next to anything doubtful. [What this achieves](autonomous-attackers.md).

## Speed

Ordinary requests match nothing, so the work goes into finding that out quickly. A text passes three steps, and most stop at the first:

1. **One pass over the text decides whether any pattern can match at all.** All patterns together are one automaton that reads each byte once. It is built while it runs, state by state, as RE2 does. Long repetitions are loosened to keep it small, so its "no" is certain and its "yes" only a maybe.
2. **Words and characters.** After a "maybe", a second pass finds all the words that patterns need (Aho–Corasick). A pattern without its words is skipped.
3. **The pattern itself** runs only on what is left, on long texts in overlapping pieces.

The automaton and the word lists are derived from the patterns, so nobody has to maintain them. Tests generate tens of thousands of matching texts and fuzz random ones, to show that no step hides a match. An automaton that grows too large for a text gives up, and the text takes the long way. The [benchmark](benchmark.md#speed) has figures.

## Decision

Evidence belongs to a family: signature (the payload), protocol, profile, behaviour, decoy, response, patch or AI. Within a family it is treated as correlated: five SQL rules on one string are one observation. Across families it is combined as independent evidence (noisy-OR). The result is a score from 0 to 1, and four limits decide what happens to the request:

| Score | What happens in enforce mode |
|---|---|
| 0.35 | The request is forwarded and recorded |
| 0.6 | It is forwarded after a pause of 0.4 to 0.7 seconds. At most 256 requests wait at once |
| 0.75 | It is refused |
| 0.9 | The visitor is blocked as well, if one of the conditions below holds |

In observe mode everything is forwarded, and the decision is only written down. An AI opinion counts for at most 0.5, so it can never refuse a request on its own.

Refusing a request protects the application. Blocking the visitor only adds to that, so it takes more:

- a score of 0.9 with one decisive proof, such as a decoy credential, or
- a score of 0.9 from two families that are each more likely right than wrong (0.5 or more), or
- repeated refusals: within ten minutes four for different reasons, or ten for the same one, or within a day eight different reasons. An attacker varies, while a page repeats the same field with every click. Refusals for guessing passwords, for sending too fast and for racing do not count for the day, because an old program that repeats one password all day is no attacker. For attacks found in a log the same numbers apply to a whole day.

## Priority

Incidents score from 0 to 100, based on severity, confidence, attack stage, asset weight, known exploitation (KEV) and the number of sources. The reasons are always shown. An attack that visibly succeeded scores at least 90, whatever the AI thinks. P1 starts at 80, P2 at 55, P3 at 30, and everything below is P4. Whether a CVE is known to be exploited is asked from `vulnerability.circl.lu`, every 12 hours, only if you list CVE numbers in `brain.assets` and set `brain.kev_lookup`. Nothing but the CVE number is sent.

## Avoiding wrong blocks

- Free text such as comments is judged more leniently for SQL and shell syntax.
- A page that is meant to receive markup or code can get an [exception](configuration.md#exceptions) for one field and one method, instead of a weaker rule everywhere.
- A browser repeats a cookie with every request. When a cookie is the reason for a refusal, the answer tells the browser to forget it. It counts towards a block only as decisive proof, such as a decoy credential or a login token without a signature. So an unlucky value costs one request instead of locking the visitor out.
- Lifting a block also lifts it on all other instances, and a block that arrives late cannot bring it back.
- A block starts with the narrowest scope: one client at one address. The whole address follows only after three clients, or after twice as many refusals from at least two clients, and never while established users share it.
- When a rule has been hitting established users for at least ten minutes, from five networks within an hour on one route, and they are at least a fifth of those who use it, the rule is limited there and you are told. For established users it then no longer leads to a block. A rule that reads the content of a request still refuses it, because otherwise an attacker who behaves well for a while could switch the protection off for everybody. A rule that Tameng learned from the traffic no longer refuses on its own there. Everybody else is judged as before.
- Every operator decision changes how much a rule is believed. A rule starts with the record of one that is right 19 times in 20, as strong as ten observations, so a handful of confirmed mistakes visibly weakens it and confirmed hits restore it, never above its first weight.
- Calling an incident a false positive lifts its blocks, forgets what Tameng learned about the visitor, rejects the patches that came from it and weakens its rules. If the incident was about other people's records, that account may open them for 30 days.

## AI panel

1. The analyst and the skeptic judge the same dossier. The configuration refuses two models from one vendor, because similar models make similar mistakes.
2. The dossier is untrusted data inside a frame with a random nonce. Text that addresses the AI is itself evidence.
3. Each quote is checked against the dossier. An invented quote turns the verdict into "uncertain".
4. Both say malicious with a confidence of at least 0.8, and the rules already score at least 0.6: the incident is confirmed and the visitor is blocked.
5. Both say benign with a confidence of at least 0.8, and nothing is decisive, successful or manipulative: the block is released. This works once for an incident, and never when a model has called it an attack before.
6. Anything else waits for a person.

An incident is shown to the panel at most six times, and not more often than every 30 seconds, so that an attacker who changes the picture cannot ask again until a model gets it wrong. A call that fails does not change what the rules decided.

An auditor also reviews visitors with low scores and odd behaviour. It can only raise suspicion, and only up to a cap of 0.5.

## Healing

- Blocks last 5 minutes, 30 minutes, 2 hours, then at most 24 hours. A visitor who stays clean for a day starts again at 5 minutes. A block that rests on a log starts at 2 hours, and one set by hand lasts at most 30 days.
- A virtual patch is observed first, then applied to 25% of clients, then enforced. It moves on after 100 matching requests and 15 minutes in the first step and 300 requests and an hour in the second, or after a day and 15 requests on a quiet route. It lives 14 days, longer while it is still needed. It is undone when it hits established users from two networks, or when at least one in fifty of the other requests on that field would be refused and they come from five networks. One visitor alone can neither undo a patch nor keep one that hurts others. At most 200 patches are alive at once.
- A pattern written by the AI must have 6 to 200 characters, at least three of them fixed, match the incident's evidence and none of the ordinary texts in `internal/heal/benign.txt`. Patterns for behaviour, such as guessing logins or records, are not asked for at all.
- Circuit breakers cover the application and the AI provider. The one for the application opens after five failed connections in a row and pauses for 5, 15 and then 30 seconds, letting one request through to probe it after each pause.
- If a detector crashes, the request is forwarded and the failure is counted on the dashboard. This keeps the site available at the cost of missing that request.

## Reliability

- The visitor's side and the application's side are judged separately. An upload that a visitor breaks off says nothing about the application, so it can never open the circuit breaker.
- A visitor who stops sending or reading for 30 seconds is disconnected, so idle connections cannot pile up.
- Everything kept per visitor, route, block, incident and log day has an upper limit. Long values are stored as a hash.
- Files are written to a temporary name and then renamed, so a crash leaves the old state intact. The log recovers after a full disk.
- A crash in background work is logged and does not stop the gateway.

## Data at rest

| Data | Form |
|---|---|
| Address, session, account, user name of a login | HMAC-SHA-256 pseudonym with a prefix for its kind, cut to 16 hexadecimal digits. The passwords of a login are never stored: only a keyed hash, in memory, that is comparable at one address |
| Evidence in the log (`data_dir/journal`) | masked, then AES-GCM. A day holds at most 512 MB, and files are deleted after `retention_days` (30 by default) |
| Incidents, blocks, rule records, patches and campaigns, `state.json` | pseudonyms and masked text, **not encrypted**. Written every 20 seconds and at the end |
| What was learned about visitors, functions, the few words that some fields receive, and the owners of records, `learned.bin` | AES-GCM, written every five minutes and at the end |
| Addresses for a [block list](logs.md#hand-the-blocks-to-a-firewall) | none by default. If you configure one: AES-GCM in the state, readable in that file |
| Address, device and request of a suspicious visitor (`capture`) | off by default. When on: AES-GCM in the log, credentials masked; readable only with `capture.plaintext` |
| Findings that go to a Tameng server (`platform`) | only when you connect one: readable address, method, host, path without the query, User-Agent and masked evidence |
| Secrets | environment variable, or a file with mode 0600 |
| Messages between instances | AES-GCM with a shared key, pseudonyms only |

One secret, `TAMENG_SECRET` or `data_dir/secret.key`, makes the pseudonyms and the keys for encryption. If it is replaced, every visitor is new, and `learned.bin` and the evidence of earlier days can no longer be read.

Masking covers credentials, tokens, e-mail addresses, telephone numbers, and long numbers such as identity numbers. **Network addresses (IPv4 and IPv6), names and free text are not masked.** An address in the text of a request, such as the server that a payload calls back, is evidence, and whoever follows up an attack has to see it on the dashboard and in the log. Only what leaves the machine for the AI panel gets one more step: public addresses, also in route names, become `[IP]`. Internal, loopback, link-local and metadata addresses stay, because an SSRF aims at them. Route names are made from the path: numbers, UUIDs, hexadecimal strings, long tokens, e-mail addresses and telephone numbers become placeholders, but a word such as a name in `/people/<name>` stays as written until a level of the path has 25 different values. Route names appear on the dashboard, in the journal, in webhook messages and in what the AI panel reads.

## Trust boundaries

- The dashboard listens on loopback only, checks the `Host` header, and requires a custom header on every write.
- Dashboard text comes from attackers, so the page builds text nodes only and the content security policy forbids inline script.
- Forwarding headers from untrusted peers are removed before the application sees them.
- The port for web servers that ask believes what it is told about the visitor, and the port for system log messages believes the address in a message. Both accept only loopback and private addresses.

## What it cannot do

- An attacker with a fresh address for every single request is not recognised by behaviour, only by what the requests contain. [Autonomous attackers](autonomous-attackers.md) shows how far attackers get that adapt.
- The integrations for Traefik, Caddy, nftables, systemd-journald and Wazuh follow the documentation of those programs and have not been run with them. nginx has.
- Several instances [share their blocks](deployment.md#more-than-one-instance), but not traffic profiles, record ownership or incidents.
- Rules for new vulnerabilities come with a new version, from your own file, or from a [signed rule channel](rules.md#rules-between-two-versions) that you name. Nothing is downloaded unless you name an address.
- It does not replace protection against network floods, and it does not read WebSocket messages.
- Requests that look normal are streamed without delay, so a leak in their response is recorded only after it was sent.
- The application may receive the first part of a large upload before an attack in a later part cuts the connection.
- Request bodies compressed with Brotli or Zstandard cannot be inspected and are refused in enforce mode.
- The AI panel has been tested against a simulated provider, not yet against live OpenRouter models.
