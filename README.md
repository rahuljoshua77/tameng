<div align="center">

<img src="docs/images/logo.svg" width="128" height="128" alt="Tameng logo: a shield">

# Tameng

**Threat detection and response in one program: machines, networks, clouds and websites, from the log line to the block that ends by itself.**

[![CI](https://github.com/rahuljoshua77/tameng/actions/workflows/ci.yml/badge.svg)](https://github.com/rahuljoshua77/tameng/actions/workflows/ci.yml)
[![Virus scan](https://github.com/rahuljoshua77/tameng/actions/workflows/virus-scan.yml/badge.svg)](https://github.com/rahuljoshua77/tameng/actions/workflows/virus-scan.yml)
[![Go 1.26](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

[Get started](docs/platform/getting-started.md) · [Architecture](docs/platform/architecture.md) · [Rules](docs/platform/rule-catalogue.md) · [Deploy](docs/platform/deployment.md) · [Performance](docs/platform/performance.md) · [Status](docs/platform/status.md)

</div>

*Tameng* is Indonesian for shield. It collects events from your machines, network sensors, clouds and applications, finds attacks in them, puts what belongs together into one incident with its evidence, and helps you to respond. One program, no database to install, and nothing leaves your network.

![Machines, websites, networks and clouds report to Tameng. It collects, detects, connects and responds. Incidents go to people, decisions to gateways, firewalls and agents](docs/images/platform.svg)

## Three parts, one binary

| | What it does | Start it |
|---|---|---|
| **Server** | Collects, detects, correlates, coordinates the response, shows the dashboard | `tameng server run` |
| **Agent** | Watches a machine: logs, important files, processes, connections, containers. Carries out what its own configuration allows | `tameng agent run` |
| **Gateway** | Sits in front of a web application, inspects every request and refuses attacks. Works alone or reports to the server | `tameng protect http://127.0.0.1:3000` |

## Quick start

With Go 1.21 or newer. An older version than 1.26 downloads the one that `go.mod` names, from the Go project, during the first build.

```sh
git clone https://github.com/rahuljoshua77/tameng.git
cd tameng && make build
./bin/tameng server run -demo
```

Without Go, on Linux or macOS, [`scripts/install.sh`](scripts/install.sh) installs a released binary after checking its sum. It installs the one file and nothing else:

```sh
curl -fsSL https://raw.githubusercontent.com/rahuljoshua77/tameng/main/scripts/install.sh | sh
tameng server run -demo
```

This runs the whole platform with the logs of an invented company, an ordinary day with ten attacks in it. The terminal prints the address and the first password. Everything is deleted when you stop it.

![Overview: events, open incidents by risk, what arrives, and whether detection can be trusted](docs/images/soc-overview.png)

For real use, start with [Getting started](docs/platform/getting-started.md): a server, the first agent, the first source without an agent. How AWS, Google Cloud, Keycloak, Kong and others deliver their logs is in [Connect clouds, identity services and gateways](docs/integration.md#connect-clouds-identity-services-and-gateways).

| To see it on your own data at once | |
|---|---|
| `tameng rules try /var/log/auth.log` | Runs a log through all rules and prints what they find. Stores and changes nothing |
| `tameng demo -play` | The gateway in front of a sample shop, with visitors and attacks |
| `tameng doctor` | Says what Tameng finds on this machine and what to do next. Changes nothing |
| `tameng readiness` | Says what enforce mode would have refused so far, and which of it looks like a mistake |

One Linux machine without a server: `sudo tameng watch -install` blocks whoever attacks it, from now on and after every start, also at the ports of containers. `tameng blocks` shows who is blocked, `tameng block` and `tameng unblock` add or lift one. [How it works and how to take it back](docs/logs.md#protect-a-machine).

## Check before you trust it

| Check | How |
|---|---|
| The download is whole | The installer compares it with `SHA256SUMS` of the release, and installs nothing when they differ |
| The binary was built here, from this code | `gh attestation verify <file> --repo rahuljoshua77/tameng`, with the [GitHub CLI](https://cli.github.com). Releases after 0.5.1 carry this proof |
| No known malware | [ClamAV scans](https://github.com/rahuljoshua77/tameng/actions/workflows/virus-scan.yml) the code and the binaries on every change, the published ones every week, and a release is not published when it finds something |
| What many other engines say | Look up a sum from `SHA256SUMS` at `https://www.virustotal.com/gui/file/<sum>`. The notes of a scanned release link to these reports |
| You want to see it yourself | `scripts/virus-scan.sh` runs the same scan on your clone, with Docker |

A virus scan finds known malware only, so a clean result is not proof that software is safe. The code is open to read. Tameng detects attacks, so its rules and tests contain patterns of attacks, and another antivirus program may warn about them in a clone.

## See an attack

One address scans ports, guesses a password over SSH and gets in. Three sources saw a part of it. Tameng makes one incident of it, says why it is critical, and shows the lines that prove it:

![An incident: what happened, why it has this risk, the timeline, the measures and what to do next](docs/images/soc-incident.png)

| Scenario in the tests | What gives it away | What follows |
|---|---|---|
| SSH brute force that succeeds | 10 failures in 5 minutes, then a login | critical incident, address blocked |
| Port scan | many different ports from one address | a proposal, because the sender may be forged |
| Directory enumeration | many different paths that do not exist | address blocked |
| SQL injection, cross-site scripting | the request, judged by the gateway's own inspection | address blocked |
| Password spraying | one address, many accounts | critical incident, address blocked |
| Scan, guessed password, login | three rules in this order | one critical incident over several sources |
| Privilege escalation | a service account uses sudo, a second user with number 0 | advice, a person decides |
| Suspicious process | a reverse shell on a command line | advice, a person decides |
| Match with a threat feed | a login from a listed address | an incident, and never a block |

`go test ./internal/soc/server -run TestScenarios -v` plays all of them through the real interface, from the delivery to the block and its end. An ordinary day with 4,955 events runs beside it and must stay silent.

## What it detects

| Area | Sources | Examples |
|---|---|---|
| Linux | system and audit log, journal, processes, files, [what the kernel reports](docs/platform/kernel.md) | reverse shells, new root users, removed logs, cron jobs and SSH keys as a way back in, root through a hole, programs that exist only in memory |
| Malware | files, and on Linux every program that starts ([how](docs/platform/malware.md)) | 33 built-in rules and your own YARA rules; the agent can keep a program from starting or put a file into quarantine |
| Windows | Security, System, Sysmon, PowerShell, Defender | passwords read from memory, backups deleted, encoded commands, services from unusual places |
| Web and APIs | gateway, access logs of nginx, Apache, Caddy, Traefik, HAProxy, Envoy, Istio, Kong, IIS, Cloudflare, CloudFront, Akamai and the load balancers of AWS, Azure and Google Cloud | injection, enumeration, scanners, objects read one after the other |
| Logins | SSH, sudo, Windows, [Keycloak](docs/platform/keycloak.md), your own application | brute force, slow guessing, spraying, a country that is new for a user; in Keycloak also password resets used to take over accounts, administration reached from outside, rights given |
| Network | firewall logs, Suricata, Zeek, connections | scans, tunnels in DNS, ports of attack tools, large uploads |
| Containers | Docker, Falco, Kubernetes audit log | privileged pods, shells in pods and containers, secrets read, rights given |
| Cloud | AWS CloudTrail, audit log of Google Cloud, Azure, Microsoft Entra, GitHub, Okta, Google Workspace | logging stopped, keys created, access opened to the world, many secrets read, an account that tries out what it may do |
| Databases | PostgreSQL, MySQL | statements that empty tables, run programs or read files; injection that causes errors |

The [catalogue](docs/platform/rule-catalogue.md) has all rules with their ATT&CK techniques. They are written in Sigma, each comes with tests, and [your own](docs/platform/rules.md) are checked and tried on past events before they are saved.

## What is different

- **It knows which holes matter.** Agents report the packages with holes; the server ranks them by the [catalogue of exploited vulnerabilities](docs/platform/vulnerabilities.md) of CISA and the scores of FIRST, raises an incident for what is being attacked in the wild, and raises the risk of attacks on a machine that is exposed.
- **It says how sure it is, and why.** Severity, confidence and risk are three numbers, and each incident shows how they came about. No score that nobody can explain.
- **An automatic response with a leash.** Only single addresses, only for a while, only on strong evidence, and never your own networks, addresses with a recent login, or addresses that many people share. No policy can switch this off. [All limits](docs/platform/response.md#limits-that-no-policy-can-lift).
- **A threat feed is a hint.** A match alone never blocks anybody.
- **Agents that do not obey blindly.** The server can only ask for what the file on the machine allows. By default that is nothing.
- **It notices when it is blind.** A silent source, a full queue, a feed that fails and rules that forget are problems on the dashboard, and an alert.
- **Confirmed is safe.** Every record is on the disk before the sender hears "yes". A test kills the server in the middle of its work and compares the result.
- **Little to trust.** One Go binary with two libraries, pinned and checked against the Go vulnerability database. The dashboard loads nothing from elsewhere.

## The gateway

A reverse proxy for web applications that remembers. It inspects requests the way an application reads them, learns who owns which records, notices scans that take days, and corrects its own mistakes. 51 methods of autonomous penetration-testing agents are [catalogued](docs/attack-map.md). The [checklist of such an agent](docs/drill.md) and [ten attackers that adapt to every answer](docs/autonomous-attackers.md) run against it with every change.

```sh
tameng protect http://127.0.0.1:3000            # only observes
tameng protect -enforce http://127.0.0.1:3000   # refuses attacks
```

It also runs [inside Caddy or a Go program](docs/integration.md#or-run-it-inside-the-server), limits the rate of one endpoint, and can keep an automated attacker busy in [a maze](docs/maze.md) instead of refusing it.

![The dashboard of the gateway](docs/images/overview.png)

| | |
|---|---|
| [Connect an application](docs/integration.md) | Servers, Kong, frameworks, operator API and webhook |
| [Connect clouds and other systems](docs/integration.md#connect-clouds-identity-services-and-gateways) | AWS, Google Cloud, Azure, Keycloak, Kong, Okta and GitHub deliver their logs to the platform |
| [How it works](docs/architecture.md) | Scores, behaviour, healing |
| [Attack scenarios](docs/scenarios.md) and [pentest checklist](docs/drill.md) | What becomes of 12 attacks and 47 checks, also where it fails |
| [Autonomous attackers](docs/autonomous-attackers.md) | How far programs get that plan with a language model, and what you can do |
| [Deployment](docs/deployment.md) and [configuration](docs/configuration.md) | Docker, Kubernetes, systemd, every setting |
| [Logs and firewalls](docs/logs.md) | Protect a single machine without a server; lists for nftables, Apache, HAProxy and ipset |
| [Blocks to a CDN or cloud](docs/logs.md#hand-the-blocks-to-a-cdn-or-cloud) | Cloudflare IP lists and AWS WAF IP sets. The blocked addresses leave your network and are stored by that provider |
| [Waiting room and sign-in](docs/doors.md) | When too many come at once, and a second door for administrators |
| [The maze](docs/maze.md) | An automated attacker that gives itself away gets an endless site of invented pages instead of a refusal. Off by default |
| [Rate limit of one endpoint](docs/rules.md#limit-the-rate-of-an-endpoint) | A login, a code by SMS or an export; also per value, such as one telephone number from any number of addresses |
| [Signed rules between two versions](docs/rules.md#rules-between-two-versions) | Rules that others publish, checked against a key and fetched every hour |
| [Inside Caddy or a Go program](docs/integration.md#or-run-it-inside-the-server) | Module for Caddy and package `embed`, with bodies and answers inspected |

### AI panel

The gateway can ask two AI models from different vendors for a second opinion: one argues that an incident is an attack, the other looks for an innocent explanation. This is optional and runs through [OpenRouter](https://openrouter.ai).

```sh
export OPENROUTER_API_KEY=<API_KEY>
./bin/tameng check-ai
```

| Role | Task | Default model |
|---|---|---|
| Analyst | Judges the most urgent incident first | `anthropic/claude-haiku-5.5` |
| Skeptic | Looks for the innocent explanation | `google/gemini-4-hydrogen` |
| Patch author | Proposes a pattern for a virtual patch | `anthropic/claude-sonnet-5.6` |
| Auditor | Looks for attacks among visitors who seem normal | same as the analyst |

These limits are enforced in code, not in a prompt:

- An AI opinion counts for at most 0.5, and refusing starts at 0.75.
- The analyst and the skeptic must come from different vendors. If they disagree, a person decides.
- A verdict that quotes evidence which does not exist is discarded.
- The AI cannot release a block that rests on decisive proof, on an attack that succeeded, or on traffic that tried to instruct the AI.
- The default budget is $2 a day. When it runs out, or OpenRouter is down, the rules carry on.

Every call asks for zero data retention. Also set your OpenRouter account to **ZDR only**, because an account may otherwise allow retention for safety reasons.

## Results

**The platform**, on an Apple M3 laptop, with the senders on the same machine ([method and all figures](docs/platform/performance.md)):

| | |
|---|---|
| Steady load, 10,000 events a second | all processed, 99% within 250 ms, 0.9 processors, 538 MB |
| 200,000 events at once | safe on the disk after 0.4 s, processed at 23,355 a second |
| From the delivery of an attack to its alert, among 1,000 events a second | 6 ms in the middle, 97 ms at most |
| Pages of the dashboard, 20 people, 540,000 stored events | 0.4 to 1.5 ms in the middle; a search for a text takes 3 s |
| Lost | 0 of 540,715 |

**The gateway**, with the public data of the [WAF Comparison Project](https://github.com/openappsec/waf-comparison-project), in enforce mode without the AI. The rules were tuned on one half of the data; these are the figures of the first run on the other half ([method, other products, and where Tameng is weaker](docs/benchmark.md)):

| Requests | Refused |
|---|---|
| 36,960 attacks | **99.66%** |
| 529,100 ordinary requests to 341 real sites | **0.47%**, and none at all on 297 of the sites |

A false alarm costs more than one request, because a visitor who is refused repeatedly is blocked for a while. When every site has a single visitor, 1.59% of all 1,040,242 ordinary requests are refused, 90% of them on 14 of the 692 sites. The observe mode finds such pages before anybody is refused.

On ordinary requests the gateway took less time than CrowdSec's virtual patches in the same program, 120 against 152 microseconds for a page, and more on long texts, 1,805 against 829 microseconds for 100 KB.

All of these are the author's own measurements, not an independent test.

## To do: high priority

**The agent in a container does not see the whole machine.** The DaemonSet for Kubernetes mounts only `/etc` and `/var/log` of the node, and the agent of Compose only `/var/log` and the Docker socket. **There is no list of packages and so no vulnerability management, and the search for malware sees only `/etc` (Kubernetes) or nothing of the machine (Compose)**. Nothing on the dashboard says so. Where you need them, install the agent on the machine itself, for example [with systemd](docs/platform/deployment.md).

The plan, in this order:

1. **Say it.** An agent in a container that finds no list of packages reports that as a problem, instead of waiting quietly.
2. **Full view as a choice.** A second Kubernetes overlay and a second Compose profile mount, read-only under `/host`, what the agent needs and nothing else: `/etc`, `/usr/lib/os-release`, `/var/lib/dpkg`, `/lib/apk/db` or `/var/lib/rpm` for the packages, and `/tmp`, `/var/tmp`, `/dev/shm`, `/var/www`, `/srv`, `/home`, `/root` and `/var/spool/cron` for the search. Not `/` as a whole, which would open the secrets of other pods to the agent. The default stays as narrow as it is today.
3. **RPM systems.** The image has no `rpm` program, so mounts alone give no list on Red Hat, Rocky and Alma. The agent reads the SQLite database of RPM itself (version 9 and later). Older versions stay with the agent on the machine.
4. **Try it for real** on nodes with Ubuntu, Alpine and Rocky, in CI where possible. Done means: the packages of the node, not of the image, appear with their holes, and a harmless test file in `/tmp` of the node is reported.

The price of step 2 is that the container can read the files of people on the node, which is why it is a choice and not the default. Node systems without a package database, such as Container-Optimized OS or Bottlerocket, stay without a list of packages.

## Work in progress

- **One server.** No cluster and no automatic takeover. While the server is down, agents and gateways keep their events, but nothing is detected.
- **It reads sensors, it does not replace them.** No packet inspection. Suricata, Zeek, Falco, Sysmon and auditd fit in.
- **Cloud** means the audit logs of AWS, Google Cloud, Azure, GitHub, Okta and Google Workspace. Only their documented formats were tried, not live accounts.
- **No single sign-on** (OIDC, SAML, LDAP), no e-mail, no division by department.
- Searching for a text reads the events one after the other.
- The gateway does not replace protection against network floods, does not read WebSocket messages, and refuses bodies compressed with Brotli or Zstandard. [All of its limits](docs/architecture.md#what-it-cannot-do).

[Status](docs/platform/status.md) is the complete list.

## Privacy

The platform stores real addresses and user names, because nobody could repair anything without them; the gateway stores pseudonyms for its visitors. Passwords, tokens and keys are masked before anything is stored, **names and free text are not**: not in the evidence of the platform, and not in the gateway's route names or in the requests that its optional capture keeps. Network addresses in the text of a request are not masked in the evidence, because the server that an attack calls back is evidence. Messages to chat services contain no address and no user. The AI panel receives fragments of evidence in which public addresses are replaced by `[IP]`, route names and counts, never raw traffic. Events are deleted after 30 days by default; incidents and the audit log are kept for 365 days. Check your legal obligations before you collect logs or send anything to a provider. [More](docs/platform/security.md#personal-data).

## Documentation

| Platform | |
|---|---|
| [Getting started](docs/platform/getting-started.md) and [dashboard](docs/platform/dashboard.md) | From the demonstration to the first real source; every page with pictures |
| [Architecture](docs/platform/architecture.md) and [design decisions](docs/platform/decisions.md) | How it works, and why it is built this way |
| [Configuration](docs/platform/configuration.md) and [deployment](docs/platform/deployment.md) | Every setting; systemd, Docker, Kubernetes, sizing |
| [Operations](docs/platform/operations.md) and [security](docs/platform/security.md) | Backup, upgrades, troubleshooting; roles, hardening, personal data |
| [Rules](docs/platform/rules.md) and [catalogue](docs/platform/rule-catalogue.md) | Writing and tuning; what is built in |
| [Vulnerabilities](docs/platform/vulnerabilities.md) | Holes of installed packages on all machines, ranked by what attackers really use |
| [Threat intelligence](docs/platform/threat-intelligence.md), [malware](docs/platform/malware.md), [the kernel](docs/platform/kernel.md) and [response](docs/platform/response.md) | Feeds and their weight; files and programs; measures, policies, limits |
| [API](docs/platform/api.md) | All routes |
| [Performance](docs/platform/performance.md) and [status](docs/platform/status.md) | What was measured; what is verified and what is not |

| Gateway | |
|---|---|
| [Dashboard tour](docs/dashboard.md) | Every page, with pictures |
| [Attack map](docs/attack-map.md) | 51 methods, their status and permanent fixes |
| [Own rules and lists](docs/rules.md) | Known vulnerabilities, old endpoints, rate limits, suspicious addresses, signed rule channels |
| [The maze](docs/maze.md) | Who enters, what is in it, and who never does |
| [Benchmark](docs/benchmark.md) | Detection and false alarms on public data |

[Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md)

## License

[Apache License 2.0](LICENSE). The programs for the kernel in `internal/soc/kernel/programs.go` can also be used under GPL-2.0, because the kernel asks for a licence that fits its own. The bundled B612 typeface is under the SIL Open Font License, for the [gateway dashboard](internal/admin/ui/fonts/OFL.txt) and for the [platform dashboard](internal/soc/ui/static/fonts/OFL.txt).
