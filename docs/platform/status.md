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
| Decoding, times, masking of secrets | Examples for the built-in decoders (`TestDecode` and its neighbours), and the seed cases of the fuzz tests on every run. `make fuzz` (30 seconds each for the decoders and for the Sigma parser) is run by hand and is not part of the CI |
| Every built-in rule | `TestBuiltinRules`: each of the 140 rules that alert has a description, a response, a confidence, an entity, an ATT&CK technique and tactic (the rules about Tameng itself need none), at least one test that fires and one that stays silent; 315 tests in all. The 44 rules that only select events are tested through those above them. The rules also ran over recorded logs of others, [see below](#recorded-logs-of-others) |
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
| The container image and the platform server in Compose | The CI job `image` builds the image, runs it, and starts `deploy/platform/docker-compose.yml` with `up --wait`, so the server has to become ready in its container. Restoring a backup in the container is not part of it |
| Malware: the rules | `TestSamples` has at least one example for every one of the 33 rules (CI job `samples`). `TestLikeYARA` compares the engine with YARA itself on thousands of random rules, in the same job |
| Malware: files while they are written, programs kept from starting, quarantine and back | `TestOnAccess` as root with a real kernel (CI job `kernel`), `TestMalware` |
| What the kernel reports: short programs, connections, programs without a file, access to the memory of others, shells on a connection, modules | `TestSensor` and `TestKernel` as root on real kernels (CI job `kernel`: Ubuntu 22.04 and 24.04 on amd64, Ubuntu 24.04 on arm64) |
| Speed under load | [Performance](performance.md) |

## Not fully verified

| | What is missing |
|---|---|
| [Vulnerabilities](vulnerabilities.md) of the fleet | Tests with invented lists and an invented report cover the ranking, the alert and the page's routes. No real fleet has reported to it, the dashboard page was not tried in a browser, and the download of the real lists was not run from the server |
| Agent on Linux and Windows | The tests of the agent run on Linux in the CI, and its kernel sensor and the checks of files while they are written run as root against real kernels (see above). It was built for Windows and has not run there; it ran on macOS. The programs that it calls (`nft`, `usermod`, `loginctl`, `journalctl`, `wevtutil`) were replaced by stand-ins in the tests, so no measure was carried out for real on Linux or Windows |
| Kubernetes, systemd units, the agent container, the Compose file of the gateway | Checked by the tools that read them (`kustomize`, `docker compose config`, `systemd-analyze verify`), never started |
| auditd rules | Written after the documentation, never loaded |
| Feeds and reputation services | Tested against servers that answer in the documented format, never with a real account |
| Suricata, Zeek, Falco, osquery, Kubernetes, CloudTrail, Sysmon | Decoders follow the documented formats and examples; no live sensor was connected |
| Relays for AWS and Google Cloud, the `http-log` plugin of Kong, the scripts for Okta and GitHub | Written after the documentation of each provider in [Connect clouds, identity services and gateways](../integration.md#connect-clouds-identity-services-and-gateways). Their records are covered by the decoder tests; the functions and plugin settings were never run against a live account |
| [Keycloak](keycloak.md) | The decoder and the nine rules were tried against Keycloak 26.8.4 in a container, and some lines in the tests (marked "real" in `parse_test.go`) were taken from that run, with names and identifiers replaced. No test starts Keycloak, and no other version was tried. The sample log in `docs/platform/examples` is invented |
| Slack, Prometheus alerts, Grafana dashboard | The format and the names of the metrics are checked; not loaded into the real product |
| CI workflow | `.github/workflows/ci.yml` has the jobs `test`, `race`, `checks` (rules, false positives, generated documents, service files, vulnerabilities), `kernel`, `samples` and `image`. Their results are on GitHub, not in this repository |
| Working for weeks | The longest run was a few minutes under load |
| AI panel of the gateway | Tested against a simulated provider |

## Partly there

| | |
|---|---|
| Sigma | Everything that can be decided on a stream. Refused with a reason: the modifier `expand`, aggregations after `\|`, `lt`, `lte`, `eq` and `neq` in correlations, and the statuses `deprecated` and `unsupported`. Rules of SigmaHQ need fields that Tameng maps, which is the case for common Windows, Sysmon, web server and process events, not for all products. See [Writing and tuning rules](rules.md#matching) |
| Scenarios of CrowdSec | Can be expressed as correlations. Its YAML files are not read |
| Cloud and services | AWS, Google Cloud, Azure, Microsoft Entra, GitHub, Okta, Google Workspace: decoders after the documentation, a few rules each. They deliver through a relay that you set up, because the server fetches nothing from a cloud by itself. [Keycloak](keycloak.md): events and admin events, nine rules for the common and critical problems |
| Setup of a machine | About 30 checks on Linux, 4 on macOS, none on Windows. Common advice, not the text of a standard |
| Vulnerable packages | Debian, Ubuntu, Alpine, Rocky and Alma, through the API of OSV. Tried with real images of Debian 12 and Alpine 3.18. Programs that did not come as a package are not seen. Only holes that an update closes are listed. See [Vulnerabilities](vulnerabilities.md) |
| Databases | The logs of PostgreSQL and MySQL. No connection to a database |
| Endpoint | On Linux from 5.8 with BTF, on amd64 and arm64, the [kernel](kernel.md) reports every program and connection. On other Linux systems the agent looks at `/proc` every two seconds, and what lives shorter needs auditd. On Windows it reads the event log (with Sysmon, programs and connections); on macOS it does not see programs and connections at all |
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
2. Start the unit, the Kubernetes files or the container that you want to use (the CI only starts the server in Compose), and recover a backup in it once.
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
