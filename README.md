<div align="center">

# Tameng

**Threat detection and response in one program: machines, networks, clouds and websites, from the log line to the block that ends by itself.**

[![CI](https://github.com/rahuljoshua77/tameng/actions/workflows/ci.yml/badge.svg)](https://github.com/rahuljoshua77/tameng/actions/workflows/ci.yml)
[![Go 1.26](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

[Get started](docs/platform/getting-started.md) · [Architecture](docs/platform/architecture.md) · [Rules](docs/platform/rule-catalogue.md) · [Deploy](docs/platform/deployment.md) · [Performance](docs/platform/performance.md) · [Status](docs/platform/status.md)

</div>

*Tameng* is Indonesian for shield. It collects events from your machines, network sensors, clouds and applications, finds attacks in them, puts what belongs together into one incident with its evidence, and helps you to respond. One program, no database to install, and nothing leaves your network.

![Machines, websites, networks and clouds report to Tameng. It collects, detects, connects and responds. Incidents go to people, decisions to gateways, firewalls and agents](docs/images/platform.svg)

> **Status: ready to try, not yet proven in production.** Everything described here exists and is tested, with ten attack scenarios from the log line to the block, under load, with crashes, and in the browser. It has not yet run at a real company for weeks, and several integrations were tested against simulated services only. [Status](docs/platform/status.md) lists what is verified, what is not, and what is missing.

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

This runs the whole platform with the logs of an invented company, an ordinary day with ten attacks in it. The terminal prints the address and the first password. Everything is deleted when you stop it.

![Overview: events, open incidents by risk, what arrives, and whether detection can be trusted](docs/images/soc-overview.png)

For real use, start with [Getting started](docs/platform/getting-started.md): a server, the first agent, the first source without an agent.

| To see it on your own data at once | |
|---|---|
| `tameng rules try /var/log/auth.log` | Runs a log through all rules and prints what they find. Stores and changes nothing |
| `tameng demo -play` | The gateway in front of a sample shop, with visitors and attacks |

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
| Linux | system and audit log, journal, processes, files | reverse shells, new root users, removed logs, cron jobs and SSH keys as a way back in |
| Windows | Security, System, Sysmon, PowerShell, Defender | passwords read from memory, backups deleted, encoded commands, services from unusual places |
| Web and APIs | gateway, access logs of nginx, Apache, Caddy, Traefik | injection, enumeration, scanners, objects read one after the other |
| Logins | SSH, sudo, Windows, your own application | brute force, slow guessing, spraying, a country that is new for a user |
| Network | firewall logs, Suricata, Zeek, connections | scans, tunnels in DNS, ports of attack tools, large uploads |
| Containers | Docker, Falco, Kubernetes audit log | privileged pods, shells in pods and containers, secrets read, rights given |
| Cloud | AWS CloudTrail | logging stopped, keys created, access opened to the world |
| Databases | PostgreSQL, MySQL | statements that empty tables, run programs or read files; injection that causes errors |

The [catalogue](docs/platform/rule-catalogue.md) has all rules with their ATT&CK techniques. They are written in Sigma, each comes with tests, and [your own](docs/platform/rules.md) are checked and tried on past events before they are saved.

## What is different

- **It says how sure it is, and why.** Severity, confidence and risk are three numbers, and each incident shows how they came about. No score that nobody can explain.
- **An automatic response with a leash.** Only single addresses, only for a while, only on strong evidence, and never your own networks, recent logins or addresses that many people share. No policy can switch this off. [All limits](docs/platform/response.md#limits-that-no-policy-can-lift).
- **A threat feed is a hint.** A match alone never blocks anybody.
- **Agents that do not obey blindly.** The server can only ask for what the file on the machine allows. By default that is nothing.
- **It notices when it is blind.** A silent source, a full queue, a feed that fails and rules that forget are problems on the dashboard, and an alert.
- **Confirmed is safe.** Every record is on the disk before the sender hears "yes". A test kills the server in the middle of its work and compares the result.
- **Little to trust.** One Go binary with two libraries, pinned and checked against the Go vulnerability database. The dashboard loads nothing from elsewhere.

## The gateway

A reverse proxy for web applications that remembers. It inspects requests the way an application reads them, learns who owns which records, notices scans that take days, and corrects its own mistakes. 50 methods of autonomous penetration-testing agents are [catalogued](docs/attack-map.md). The [checklist of such an agent](docs/drill.md) and [ten attackers that adapt to every answer](docs/autonomous-attackers.md) run against it with every change.

```sh
tameng protect http://127.0.0.1:3000            # only observes
tameng protect -enforce http://127.0.0.1:3000   # refuses attacks
```

![The dashboard of the gateway](docs/images/overview.png)

| | |
|---|---|
| [Connect an application](docs/integration.md) | Servers, frameworks, operator API and webhook |
| [How it works](docs/architecture.md) | Scores, behaviour, healing |
| [Attack scenarios](docs/scenarios.md) and [pentest checklist](docs/drill.md) | What becomes of 12 attacks and 47 checks, also where it fails |
| [Autonomous attackers](docs/autonomous-attackers.md) | How far programs get that plan with a language model, and what you can do |
| [Deployment](docs/deployment.md) and [configuration](docs/configuration.md) | Docker, Kubernetes, systemd, every setting |
| [Logs and firewalls](docs/logs.md) | Protect a single machine without a server |
| [Next to other gateways](docs/comparison.md) | What ModSecurity, Coraza, SafeLine and CrowdSec do better |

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

## Limitations

- **No time in production yet**, and no community that reports attackers. Wazuh, CrowdSec, Suricata and ModSecurity have years of both.
- **One server.** No cluster and no automatic takeover. While the server is down, agents and gateways keep their events, but nothing is detected.
- **Not run with the real thing yet:** the agent on Linux and Windows machines, the container images and Kubernetes files, and the feeds and reputation services with real accounts. They were tested with their documented formats and simulated services.
- **It reads sensors, it does not replace them.** No packet inspection, no kernel sensor, no malware scanner, no scan for vulnerable packages. Suricata, Zeek, Falco, Sysmon and auditd fit in.
- **Cloud** means AWS CloudTrail. Azure and Google Cloud can be delivered as JSON, but have no rules.
- **No single sign-on** (OIDC, SAML, LDAP), no e-mail, no division by department.
- Searching for a text reads the events one after the other.
- The gateway does not replace protection against network floods, does not read WebSocket messages, and refuses bodies compressed with Brotli or Zstandard. [All of its limits](docs/architecture.md#what-it-cannot-do).

[Status](docs/platform/status.md) is the complete list.

## Privacy

The platform stores real addresses and user names, because nobody could repair anything without them; the gateway alone stores pseudonyms. Passwords, tokens and keys are masked before anything is stored, **names and free text are not**. Messages to chat services contain no address and no user. The AI panel receives masked fragments, route names and counts, never raw traffic. Events are deleted after 30 days by default. Check your legal obligations before you collect logs or send anything to a provider. [More](docs/platform/security.md#personal-data).

## Documentation

| Platform | |
|---|---|
| [Getting started](docs/platform/getting-started.md) and [dashboard](docs/platform/dashboard.md) | From the demonstration to the first real source; every page with pictures |
| [Architecture](docs/platform/architecture.md) and [design decisions](docs/platform/decisions.md) | How it works, and why it is built this way |
| [Configuration](docs/platform/configuration.md) and [deployment](docs/platform/deployment.md) | Every setting; systemd, Docker, Kubernetes, sizing |
| [Operations](docs/platform/operations.md) and [security](docs/platform/security.md) | Backup, upgrades, troubleshooting; roles, hardening, personal data |
| [Rules](docs/platform/rules.md) and [catalogue](docs/platform/rule-catalogue.md) | Writing and tuning; what is built in |
| [Threat intelligence](docs/platform/threat-intelligence.md) and [response](docs/platform/response.md) | Feeds and their weight; measures, policies, limits |
| [API](docs/platform/api.md) | All routes |
| [Performance](docs/platform/performance.md) and [status](docs/platform/status.md) | What was measured; what is verified and what is not |

| Gateway | |
|---|---|
| [Dashboard tour](docs/dashboard.md) | Every page, with pictures |
| [Attack map](docs/attack-map.md) | 50 methods, their status and permanent fixes |
| [Own rules and lists](docs/rules.md) | Known vulnerabilities, old endpoints, suspicious addresses |
| [Benchmark](docs/benchmark.md) | Detection and false alarms on public data |

[Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md)

## Acknowledgements

Tameng is an independent defence. The regression tests of the [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) and the exploit requests of the [CrowdSec hub](https://github.com/crowdsecurity/hub) showed where it had gaps; its rules were written independently. Built with the help of [Claude Code](https://claude.com/claude-code).

## License

[Apache License 2.0](LICENSE). The bundled B612 typeface is under the [SIL Open Font License](internal/admin/ui/fonts/OFL.txt).
