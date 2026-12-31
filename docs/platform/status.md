# Status

What works, how that is known, and what is missing. The four groups are meant literally:

- **Verified**: a test or a measurement in this repository runs it from end to end, with the real program on both sides wherever that is possible.
- **Not fully verified**: it is written and tested in parts, but has never met the real thing.
- **Partly there**: useful, but less than the name may promise.
- **Not there**.

## Verified

| | How |
|---|---|
| Delivery over HTTP, files, syslog (UDP, TCP) and from an agent; repeated deliveries count once | `TestDelivery`, `TestSyslog`, `TestWithServer`, `TestDeliveryAgainstAllOdds` |
| Nothing confirmed is lost, also when the process is killed in the middle | `TestCrash` compares with a run that was not disturbed; the load test counts what was sent and what arrived |
| Decoding, times, masking of secrets | Examples for each of the 20 formats, 40 seconds of random input without a crash |
| Every built-in rule | At least one test that fires; the rules also ran over recorded logs of others, [see below](#recorded-logs-of-others) |
| Counting, sequences, unusual values, silence | Tests of the engine, and through the server |
| Ten attack scenarios, from the line to the alert, the incident, the notification, the block and its end | `TestScenarios`, through the real interface |
| Work on incidents: assign, note, escalate, close with a result, export. Overview, list, rule and audit log agree afterwards | `TestWorkOnIncidents` |
| An ordinary day stays silent | `TestOrdinaryDay`: 4,955 invented events, no alert |
| All limits of the automatic response | `respond_test.go`: own network, recent logins, shared addresses, forged senders, feeds alone, limits per hour |
| Roles | `TestEveryRouteWithEveryRole` calls all routes with every role |
| Sessions, lock after wrong passwords, second factor, audit chain | `api_test.go`, `store_test.go` |
| Backup, restart, recovery, refusal of a newer database, start with own rules that no longer work | `TestBackupAndRestart`, `TestMigrationsAreGuarded`, `TestStartWithBrokenOwnRules` |
| Dashboard: all 17 pages, about 55 actions in a real browser, three widths | Headless Chrome against the running server; no errors in the console |
| Gateway and server: findings go there, blocks come back, also after the server was away | `TestGatewayAndServer`, `TestServerIsAway` |
| Malware: the rules | `TestSamples` has at least one example for every rule. `TestLikeYARA` compares the engine with YARA itself on thousands of random rules |
| Malware: files while they are written, programs kept from starting, quarantine and back | `TestOnAccess` with a real kernel, `TestMalware` |
| What the kernel reports: short programs, connections, programs without a file, access to the memory of others, shells on a connection, modules | `TestSensor` and `TestKernel` with real kernels, on amd64 and arm64 |
| Speed under load | [Performance](performance.md) |

## Not fully verified

| | What is missing |
|---|---|
| Agent on Linux and Windows | It was built for both and ran on macOS. The programs that it calls (`nft`, `usermod`, `loginctl`, `journalctl`, `wevtutil`) were replaced by stand-ins in the tests |
| Container images, Compose, Kubernetes, systemd units | Checked by the tools that read them (`kustomize`, `docker compose config`), never started |
| auditd rules | Written after the documentation, never loaded |
| Feeds and reputation services | Tested against servers that answer in the documented format, never with a real account |
| Suricata, Zeek, Falco, osquery, Kubernetes, CloudTrail, Sysmon | Decoders follow the documented formats and examples; no live sensor was connected |
| Relays for AWS and Google Cloud, the `http-log` plugin of Kong, the scripts for Okta and GitHub | Written after the documentation of each provider in [Connect clouds, identity services and gateways](../integration.md#connect-clouds-identity-services-and-gateways). Their records are covered by the decoder tests; the functions and plugin settings were never run against a live account |
| Slack, Prometheus alerts, Grafana dashboard | The format and the names of the metrics are checked; not loaded into the real product |
| CI workflow | Runs for the first time when the repository is pushed |
| Working for weeks | The longest run was a few minutes under load |
| AI panel of the gateway | Tested against a simulated provider |

## Partly there

| | |
|---|---|
| Sigma | Everything that can be decided on a stream. Rules of SigmaHQ need fields that Tameng maps, which is the case for common Windows, Sysmon, web server and process events, not for all products |
| Scenarios of CrowdSec | Can be expressed as correlations. Its YAML files are not read |
| Cloud and services | AWS, Google Cloud, Azure, Microsoft Entra, GitHub, Okta, Google Workspace: decoders after the documentation, a few rules each. They deliver through a relay that you set up, because the server fetches nothing from a cloud by itself. [Keycloak](keycloak.md): events and admin events, nine rules for the common and critical problems |
| Setup of a machine | About 30 checks on Linux, 4 on macOS, none on Windows. Common advice, not the text of a standard |
| Vulnerable packages | Debian, Ubuntu, Alpine, Rocky and Alma, through the API of OSV. Tried with real images of Debian 12 and Alpine 3.18. Programs that did not come as a package are not seen |
| Databases | The logs of PostgreSQL and MySQL. No connection to a database |
| Endpoint | On Linux from 5.8 the kernel reports everything. On older ones the agent looks every few seconds, and what lives shorter needs auditd |
| Measures on machines | Linux only. Windows and macOS are only watched |
| Suspending accounts, ending sessions | Tameng keeps the list; the application has to ask for it and act |
| Reports | Markdown and JSON, no PDF |
| Text search | Without an index, so it reads |

## Not there

- A cluster, or a second server that takes over
- Single sign-on with OIDC, SAML or LDAP, so not with Keycloak or Okta either
- Fetching logs from a cloud by itself (S3, Pub/Sub, event hubs, the API of Okta). A relay delivers them
- Division by department or customer
- E-mail as a channel
- Encryption of stored events (use an encrypted disk)
- Inspection of packets
- Models that learn by themselves. What is unusual is decided by simple statistics that an alert can explain

## Before a production use

These are the open points that somebody has to close, in this order:

1. Run the agent on each Linux distribution and Windows version that you use, first without `allow`, then try each measure on a machine that nobody needs.
2. Start the container or the unit that you want to use, and recover a backup in it once.
3. Connect each feed and reputation service with a real key, and look at the first entries.
4. Let it run beside your present tools for some weeks, with policies that only propose. Close every incident with a result, so that you know the rate of false alarms at your place.
5. Have somebody else test the security of the server. So far only its author has.

If a law or a contract asks for uninterrupted monitoring, one server is not enough.

## Recorded logs of others

To see how the rules behave on logs that nobody wrote for them, the samples of [Loghub](https://github.com/logpai/loghub) were read once before anything was changed:

| Sample | Lines | First run | Afterwards |
|---|---:|---|---|
| OpenSSH server | 2,000 | 17 alerts, all about password guessing, which the sample is full of | the same |
| Linux system log | 2,000 | 0 alerts, although it contains password guessing. The old way in which PAM writes failures was not understood | 17 alerts, after the decoder was corrected |
| Apache error log | 2,000 | 0 alerts | the same |

The second line is why this page exists: tests that one writes oneself show only the mistakes that one expects.

## What the tests of the platform itself found

- Go 1.24.5, with which the project began, had 47 published weaknesses in its standard library that this program could reach. With go1.26.12 the check against the [Go vulnerability database](https://pkg.go.dev/vuln/) finds none.
- The list of the latest events took seconds with 400,000 events while others searched. It now follows an index and takes milliseconds.
- A person could not block an address by hand when a policy had already proposed the same. The proposal is now carried out.
- An own rule that a newer version no longer accepts would have kept the server from starting. It is now switched off and reported.
