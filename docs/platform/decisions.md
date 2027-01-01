# Design decisions

What was decided, why, and what it costs. The sources are the documentation of the projects named.

## 1. One program instead of several services

**Decision.** Collecting, detecting, storing and the dashboard run in one process. The agent and the gateway are the same binary with another command.

**Why.** Wazuh needs [an indexer, a server and a dashboard](https://documentation.wazuh.com/current/getting-started/architecture.html), and CrowdSec [separates agent, local API and remediation](https://docs.crowdsec.net/docs/concepts/). That scales further, but each part can fail alone, and each connection between them has to be secured and watched. The [measurements](performance.md) show that one process on a laptop handles more events than a small or medium company produces.

**Cost.** No high availability and no scaling over several machines. The way out is a second, independent server for another site or department.

## 2. SQLite instead of a database server

**Decision.** State and events are SQLite files, through [modernc.org/sqlite](https://pkg.go.dev/modernc.org/sqlite), a translation of SQLite to Go. One file of events for each day.

**Why.** Nothing to install, to update or to secure. One writer and many readers fit this work exactly. A backup is a set of files that is made while the server runs, and a restore puts them back. The driver needs no C compiler, so one binary runs everywhere.

**Alternatives.** PostgreSQL would allow several servers and costs an installation. OpenSearch gives full-text search and costs gigabytes of memory. ClickHouse is made for this, but for amounts far beyond the aim.

**Cost.** Text search reads instead of looking up. The driver is the largest dependency of the project.

## 3. Sigma as the format for rules

**Decision.** Rules are written in [Sigma](https://github.com/SigmaHQ/sigma-specification), including its correlations. Two additions live under keys that Sigma ignores: `baseline` and `tameng` (confidence, response, tests).

**Why.** People know it, thousands of rules exist, and a rule does not lock anybody in. What Tameng cannot decide on a stream is refused with an explanation, because a rule that silently does something else is worse than none.

**Cost.** Sigma rules for a certain product need events with the names that Sigma expects. Tameng maps the common ones of Windows, Sysmon and web servers, not all.

## 4. Our own names follow the Elastic Common Schema

**Decision.** `source.ip`, `user.name`, `event.outcome` and so on.

**Why.** It is documented, and many programs already write it. The logs of [Suricata](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html) and [Zeek](https://docs.zeek.org/en/v8.2.1/about/architecture.html) are translated to the same names, so one rule covers all of them.

## 5. A queue on the disk before everything else

**Decision.** A sender gets its confirmation when the record is on the disk.

**Why.** Load comes in bursts, and attackers can cause them. Wazuh describes [a queue in memory that drops events when it is full](https://documentation.wazuh.com/current/user-manual/manager/wazuh-server-queue.html). Here a full queue slows down the senders, who have their own store on the disk.

**Cost.** Each batch waits for the disk once, which takes a few milliseconds. Deliveries that arrive at the same time share one flush.

## 6. Correlate in one goroutine, match in many

**Decision.** Decoding and matching run in parallel. Counting and sequences run in one goroutine, in the order of arrival.

**Why.** The result does not depend on chance, can be tested and can be repeated after a crash. Matching takes most of the time, so little is lost.

## 7. Response with fixed limits

**Decision.** Only blocking a single address and calling a webhook may happen without a person. Protected networks, recent logins and agents, addresses that many users share, forged addresses, and evidence that comes only from a feed stop an automatic block. These checks are in the code, not in the policy.

**Why.** An automatic response is a tool for attackers too: whoever can make a log line appear could block a customer or the administrator. A block has an end, and a mistake then repairs itself.

**Cost.** Some attacks wait for a person that another product would stop by itself. A port scan is one of them, because the address of a single packet can be forged.

## 8. The agent decides what it allows

**Decision.** The server can only ask for what the configuration file on the machine permits. By default that is nothing.

**Why.** A central server that can do anything on every machine is the best target in the company.

## 9. Two libraries, and nothing from a CDN

**Decision.** `modernc.org/sqlite` and `go.yaml.in/yaml/v3`, pinned and verified by checksum. The dashboard is plain JavaScript without a framework and without a build step. The CI refuses a third direct dependency.

**Why.** A security product should not become the way in. What is not there needs no updates.

## 10. The newest Go

**Decision.** `go.mod` asks for the toolchain go1.26.12.

**Why.** The Go [vulnerability database](https://pkg.go.dev/vuln/) lists 47 problems of the standard library in Go 1.24.5 that this program could reach, among them in TLS and HTTP. With 1.26.12 the check finds none.

**Cost.** An older Go downloads this version by itself at the first build, from the Go project and verified by checksum.
