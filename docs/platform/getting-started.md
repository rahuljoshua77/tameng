# Getting started with the platform

The platform is a server that collects events from machines, networks, clouds and applications, finds attacks in them and coordinates the response. It is the same program as the gateway: one file, no database to install.

## Look at it first

```sh
make build
./bin/tameng server run -demo
```

This starts a server on https://127.0.0.1:8443 with the logs of an invented company: an ordinary working day, and ten attacks that happen again and again. Everything behind it is real. The logs take the same way as yours would, through the queue, the rules, the incidents and the response. The terminal prints the address and the first password.

The browser warns about the certificate, because the server made it itself. Compare the fingerprint with the one in the terminal, or use [your own certificate](configuration.md#tls).

The terminal prints the first password only when `TAMENG_SERVER_ADMIN_PASSWORD` is not set. The demonstration keeps its data in a temporary directory and deletes it at the end.

## Use it for something real

**1. Start the server** where the other machines can reach it:

```sh
export TAMENG_SERVER_LISTEN=0.0.0.0:8443
export TAMENG_SERVER_PUBLIC_URL=https://soc.example.com:8443
./bin/tameng server check && ./bin/tameng server run
```

Sign in as `admin` with the printed password. You have to choose your own (at least 12 characters), and should add a second factor under **Settings, My account**. Without `TAMENG_SERVER_ADMIN_PASSWORD` the first password is printed once; in a container it ends up in the log, so set the variable there. Without a file the server keeps its data in `tameng-data` in the current directory, and stores the key for its secrets there; set `data_dir` for a real installation. [Deployment](deployment.md) shows systemd, Docker and Kubernetes.

**2. Add a machine.** Under **Endpoints**, choose **Add a machine**. The page shows the commands with a token that works for a limited time:

```sh
sudo tameng agent join -server https://soc.example.com:8443 -fingerprint <FINGERPRINT> <TOKEN>
sudo tameng agent run -server https://soc.example.com:8443 -fingerprint <FINGERPRINT>
```

`run` does not remember what `join` was told: name the server again, or put `server` and `fingerprint` in a file for `-config`, as the [systemd unit](../../deploy/systemd/tameng-agent.service) does. Leave out `-fingerprint` when a known authority has signed the certificate.

The agent reads the usual logs, watches important files, processes and connections, and reports. It changes nothing unless its own configuration [allows it](response.md#what-an-agent-may-do).

**3. Add what has no agent.**

| Source | How |
|---|---|
| Firewalls, switches, other servers | syslog over UDP, TCP or TLS, see [`syslog`](configuration.md#server). Name the networks that may send in `syslog.from`; without it the server does not start |
| Suricata, Zeek, Falco, osquery | An agent reads their files: `{"path": "/var/log/suricata/eve.json", "format": "suricata"}` |
| Keycloak | An agent reads its log, see [Keycloak](keycloak.md) |
| Kubernetes audit log | A file that an agent or the server reads, or `POST /api/v1/ingest` |
| AWS CloudTrail and load balancers, Google Cloud audit logs, Azure and Entra | A small relay (a Lambda function, a Cloud Function or a script) that delivers to `POST /api/v1/ingest`. The server does not fetch from clouds. See [AWS](../integration.md#aws), [Google Cloud](../integration.md#google-cloud) and [Azure](../integration.md#azure-and-microsoft-entra) |
| Kong | Its `http-log` plugin delivers to `POST /api/v1/ingest`, see [Kong](../integration.md#kong) |
| Okta, GitHub, Google Workspace | A script, see [other systems](../integration.md#other-systems) |
| Your own application | `POST /api/v1/ingest`, one JSON object on each line |
| The Tameng gateway | `TAMENG_PLATFORM_URL` and a key with the role *gateway*, see [Gateway](configuration.md#gateway) |

```sh
curl -sS https://soc.example.com:8443/api/v1/ingest -H "Authorization: Bearer <API_KEY>" \
  --data-binary '{"@timestamp":"2026-12-27T08:00:00Z","event":{"category":"authentication","action":"login","outcome":"failure"},"user":{"name":"alice"},"source":{"ip":"203.0.113.9"},"service":{"name":"shop"}}'
```

A key for `/api/v1/ingest` needs the role *ingest*; make one under **Settings, API keys**. [Connect clouds, identity services and gateways](../integration.md#connect-clouds-identity-services-and-gateways) has the steps for each system.

**4. Check that something arrives.** **System health, Sources** lists each source with the number of its events, the data it has sent, the records that were not understood and its last event. Give important sources a time after which silence is reported, because a source that has gone quiet detects nothing. Records that no decoder understands are under **System health, Not understood**.

**5. Decide what may happen by itself.** At first nothing does. One policy comes along, and it only *proposes* to block attackers. Look at its proposals for a week or two, and only then make it automatic. [Response](response.md) explains the limits that no policy can lift.

## Try your own logs without a server

```sh
./bin/tameng rules try /var/log/auth.log
```

This runs a log through all rules, prints what they found and stores nothing. A `-` instead of a file reads the standard input, `-format` names the format when it is not recognised, and `-rules FILE` adds rules of your own. `tameng rules test FILE...` checks rules and runs their tests.

## Read on

| | |
|---|---|
| [Architecture](architecture.md) | How an event becomes an incident, and what is guaranteed |
| [Dashboard](dashboard.md) | Every page, with pictures |
| [Design decisions](decisions.md) | Why it is built this way, with the alternatives |
| [Configuration](configuration.md) | Every setting of the server, the agent and the gateway link |
| [Deployment](deployment.md) | systemd, Docker, Kubernetes, TLS, how much disk |
| [Operations](operations.md) | Watching it, backup and recovery, upgrades, troubleshooting |
| [Security](security.md) | Roles, hardening, personal data |
| [Rules](rules.md) and [rule catalogue](rule-catalogue.md) | Writing, testing and tuning; what is built in |
| [Threat intelligence](threat-intelligence.md) | Feeds, reputation services, and how much they count |
| [Response](response.md) | Measures, policies, approval, undoing |
| [API](api.md) | All routes, and how to use them |
| [Performance](performance.md) | What was measured, and how to repeat it |
| [Status](status.md) | What is verified, what is not, and what is missing |
