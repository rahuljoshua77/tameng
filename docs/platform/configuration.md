# Configuration of the platform

The file holds what belongs to the machine: addresses, directories, certificates. Everything that people change while the server runs is on the dashboard and in the database: rules, policies, feeds, channels, users, retention.

Unknown keys are errors, so that a typo cannot silently switch something off. `tameng server check` and `tameng agent check` validate a file without starting anything. A variable in the environment wins over the file. A change needs a restart.

Lists in variables, such as `TAMENG_SERVER_SYSLOG_FROM`, are separated by commas or spaces. Where a list names networks, a single address is allowed too, and so is IPv6.

## Server

`tameng server run -config /etc/tameng-server/server.json`, or `TAMENG_SERVER_CONFIG`. Without a file the defaults work on one machine.

| Key | Default | Variable | Meaning |
|---|---|---|---|
| `listen` | `127.0.0.1:8443` | `TAMENG_SERVER_LISTEN` | Address of the dashboard and the API |
| `public_url` | none | `TAMENG_SERVER_PUBLIC_URL` | How people and agents reach it, with `https://` or `http://`. Used for links in messages and for the names in a certificate that the server makes. Browsers, agents and gateways may use only this host name, `localhost` or an IP address; the answer to any other name is 421. Without it every name is accepted |
| `data_dir` | `tameng-data` | `TAMENG_SERVER_DATA_DIR` | Databases, queue, keys, certificate, see [Data directory](#data-directory). Only one server may use a directory |
| `tls.cert`, `tls.key` | none | `TAMENG_SERVER_TLS_CERT`, `..._KEY` | PEM files, see [TLS](#tls) |
| `tls.off` | `false` | `TAMENG_SERVER_TLS_OFF` | Plain HTTP. Only on a loopback address, or with `trusted_proxies` |
| `trusted_proxies` | none | `TAMENG_SERVER_TRUSTED_PROXIES` | Reverse proxies whose `X-Forwarded-For` is believed |
| `syslog.udp`, `syslog.tcp` | none | `TAMENG_SERVER_SYSLOG_UDP`, `..._TCP` | Addresses that take syslog, such as `0.0.0.0:5514` |
| `syslog.tls` | `false` | | TLS for the TCP address, with the certificate of the server. Not possible with `tls.off` |
| `syslog.from` | none | `TAMENG_SERVER_SYSLOG_FROM` | Networks that may send. Needed with syslog, because anybody else could write into your log |
| `files` | none | | `{"path", "format"}`; logs on the server itself, see [Files of the server](#files-of-the-server). `format` is optional |
| `queue_mb` | `2048` | | How much may wait for processing on the disk, from 64 to 1,048,576. When it is full, senders are turned away |
| `protected_networks` | none | `TAMENG_SERVER_PROTECTED_NETWORKS` | Never blocked, whatever a policy or a person says. Put your offices, monitoring and payment providers here |
| `geo_csv` | none | `TAMENG_SERVER_GEO_CSV` | A CSV file with the country of address ranges: `first address,last address,country`, or `network,country`. The lookup is done on the server; no address is sent anywhere. No such file is included, because the free ones have licences of their own |
| `intel.private_networks` | none | `TAMENG_SERVER_INTEL_PRIVATE_NETWORKS` | Private networks that feeds and webhooks may reach, for an own MISP server. Everything else private is refused |
| `intel.crowdsec_url`, `intel.abuseipdb_url`, `intel.virustotal_url` | the services | | Other addresses, for example of a proxy. The key of the service is sent to that address |
| `vulnerabilities.kev_url`, `vulnerabilities.epss_url` | none | `TAMENG_SERVER_KEV_URL`, `TAMENG_SERVER_EPSS_URL` | The two public lists that rank the holes of packages, see [Vulnerabilities](vulnerabilities.md). Nothing is fetched without them |
| `backup_dir` | none; a backup by hand goes to `backups` in the data directory | `TAMENG_SERVER_BACKUP_DIR` | Where backups go. Better another disk. Required when `backup_every_hours` is set |
| `backup_every_hours` | `0` | | `0` means only by hand |
| `backup_keep` | `7` | | At least 1. Older ones are removed |
| `checkpoint_seconds` | `10` | | How often the state of running correlations is saved, 1 to 300 |

| Secret | Meaning |
|---|---|
| `TAMENG_SERVER_KEY` | Encrypts secrets in the database: keys of feeds, second factors, addresses and secrets of channels. At least 32 characters. Without it, `master.key` is made in the data directory with the rights `600`; the server does not start when others can read it. The same key also seals the audit log. **Keep a copy apart from the backups**, a backup is not complete without it |
| `TAMENG_SERVER_ADMIN_PASSWORD` | First password of `admin`, used only while there is no user yet. It has to meet the [password rules](security.md#what-is-built-in), and `admin` has to change it at the first login all the same. Without it one is printed at the first start, which puts it into the log of a container: set this variable there, or change the printed password at once |
| `TAMENG_CROWDSEC_KEY`, `TAMENG_ABUSEIPDB_KEY`, `TAMENG_VIRUSTOTAL_KEY` | Keys of the [reputation services](threat-intelligence.md#reputation-services) |

`TAMENG_LOG=json` writes the log of the server and the agent as JSON.

```json
{
  "listen": "0.0.0.0:8443",
  "public_url": "https://soc.example.com:8443",
  "data_dir": "/var/lib/tameng-server",
  "tls": {"cert": "/etc/tameng-server/tls.crt", "key": "/etc/tameng-server/tls.key"},
  "syslog": {"tcp": "0.0.0.0:6514", "tls": true, "from": ["10.0.0.0/8"]},
  "files": [{"path": "/var/log/suricata/eve.json", "format": "suricata"}],
  "protected_networks": ["192.0.2.0/24"],
  "backup_dir": "/backup/tameng",
  "backup_every_hours": 24
}
```

### Data directory

| Path in `data_dir` | Content |
|---|---|
| `db/tameng.db` | The state: users, rules, incidents, measures, audit log, settings |
| `db/events/YYYYMMDD.db` | The events that arrived on one day (UTC). Removing old events means deleting such a file |
| `queue/*.q` | The queue, in files of about 64 MiB |
| `master.key` | The key for secrets, when `TAMENG_SERVER_KEY` is not set |
| `tls.crt`, `tls.key` | The certificate that the server made itself |
| `files.json` | How far each file of `files` was read |
| `vuln/` | The lists of [vulnerabilities](vulnerabilities.md), fetched or copied there by hand |
| `lock` | Keeps a second server away |
| `backups/` | Backups by hand, when `backup_dir` is not set. A backup is a directory `tameng-YYYYMMDD-HHMMSS` |

### Syslog

UDP takes packets of up to 64 KiB. When more arrive than can be put into the queue, messages are lost and counted; the health page says so. TCP takes messages with a length in front, or one on each line (RFC 6587), from up to 1,000 connections at once. A connection without a message for 15 minutes is closed. When the queue is full, the sender has to wait. Messages from other addresses than `syslog.from` are refused and counted as refused.

### Files of the server

`files` follows logs on the machine of the server, also across rotation. The path has to be complete and may contain `*`, `?` or `[`; at most 1,000 files are followed. A line may have 200 KiB, and the rest is cut off. The same holds for the log files of the agent. On Linux and macOS a link is followed only if root or the owner of the file it leads to has made it, so that whoever may write where a log lies cannot have another file read. When the server has never followed files before (there is no `files.json`), reading begins at the end of each file, so that old lines do not raise alarms. A file that is added to the configuration later, or appears later, is read from its beginning. Times without a zone count in the time zone of the server. Without `format` the format is recognised.

### TLS

Without files the server makes a certificate at the first start and prints its fingerprint. It is valid for three years and names `localhost`, the host name of the machine, its addresses and the host of `public_url`. Agents and gateways that are given this fingerprint accept exactly this certificate and no other, which is as safe as a known authority. People see a warning in the browser. For them, use a certificate of your own. A renewed file is picked up without a restart, at the first connection after a minute has passed, and the health page warns two weeks before the end.

The certificate that the server made is not renewed by itself. To make a new one, stop the server, remove `tls.crt` and `tls.key` in the data directory and start it again. Then every agent and gateway needs the new fingerprint.

`tameng server fingerprint` prints the fingerprint again. TLS 1.2 is the oldest version that is accepted.

### Settings on the dashboard

Under **Settings, Storage and defaults**, for administrators. They are kept in the database, count at once and need no restart. Old data is removed once an hour.

| Setting | Default | Allowed |
|---|---|---|
| Events are kept for | 30 days | 1 to 3,650 days |
| Alerts, incidents and measures are kept for | 365 days | As long as events, up to 3,650 days |
| Audit log is kept for | 365 days | 30 to 3,650 days |
| Report silence of a new source after | not watched | 0 to 43,200 minutes; 0 means not watched |
| People may ask reputation services | yes | |

Events are removed by the day of their arrival, so an event stays between the set time and one day more. An incident is removed only after it was closed and the time has passed, together with its alerts and the copies of events that prove them. An open incident stays. [Personal data](security.md#personal-data) says what else is kept for how long.

Other things that people change while it runs are also not in the file: rules, decoders, exceptions, policies, protected targets, feeds, channels, users, keys, tokens for agents, the pause of automatic measures and the time of silence of each source.

## Agent

`tameng agent run -config /etc/tameng-agent/agent.json`, or `TAMENG_AGENT_CONFIG`.

| Key | Default on Linux | Variable | Meaning |
|---|---|---|---|
| `server` | none | `TAMENG_AGENT_SERVER` | Address of the server; https is required |
| `fingerprint` | none | `TAMENG_AGENT_FINGERPRINT` | Of its certificate, if no known authority has signed it |
| `name` | name of the machine | `TAMENG_AGENT_NAME` | |
| `data_dir` | `/var/lib/tameng-agent` | `TAMENG_AGENT_DATA_DIR` | Identity, positions in the logs, events that wait |
| `logs` | the usual ones | | `{"path", "format"}`: system and audit log, nginx, Apache, PostgreSQL, MySQL, Suricata. Missing files are no problem. An own list replaces the default |
| `journal` | `auto` | | systemd journal: `auto` reads it when there is no text file for logins |
| `integrity.paths` | `/etc`, programs, SSH keys, cron, `/var/www` | | Files and directories that are watched |
| `integrity.ignore` | files that change by themselves | | |
| `integrity.every_seconds` | `60` | | |
| `integrity.root` | none | | In a container: where the files of the machine are mounted, such as `/host` |
| `processes`, `connections` | `true` | | Look at new processes, and at listening ports and connections |
| `kernel` | `true` | | Linux: the kernel reports every program that starts and every connection. See [what the kernel reports](kernel.md) |
| `setup` | `true` | | Check every six hours how the machine is set up: accounts, SSH, rights of files, kernel, open services. Each check is reported once, and again when it changes. `tameng agent audit` shows it at once, without a server, see below |
| `packages.watch` | `true` | | Report packages that are installed, updated or removed |
| `packages.vulnerabilities` | none | | The address of a service with the API of OSV, such as `https://api.osv.dev`. Once a day the agent asks it for holes that an update closes. **The names and versions of your packages are sent there** |
| `malware.enabled` | `true` | | Look for malware in files, and on Linux in every program that starts |
| `malware.paths` | web directories, `/tmp`, `/dev/shm`, `/root`, cron, systemd units | | What is looked through as a whole. On Linux, files there are also looked at right after they are written, if the agent has CAP_SYS_ADMIN |
| `malware.ignore` | Linux: `/var/www/*/cache/*`, `/root/.cache/*`, `/root/go/*`; otherwise none | | Files and directories that are left out |
| `malware.every_hours` | `24` | | How often everything is looked through. Files that did not change are skipped, unless the rules did |
| `malware.max_mb` | `32` | | Of a larger file only the beginning is read |
| `malware.rules` | none | | Your own files with YARA rules, or directories with such, next to the built-in ones |
| `malware.prevent` | `false` | | Linux: a program that a rule calls high or critical does not start. Files of the system itself are never refused. Needs CAP_SYS_ADMIN |
| `docker_socket` | `/var/run/docker.sock` | | Empty means not watched. Access to this socket is as good as root |
| `windows_channels` | on Windows: Security, System, Sysmon, PowerShell, Defender | | Event log channels |
| `allow` | nothing | `TAMENG_AGENT_ALLOW` | What the server may ask for: `block_ip`, `kill_process`, `lock_user`, `isolate_host`, `quarantine_file` |
| `spool_mb` | `512` | | How much is kept while the server cannot be reached |

`TAMENG_AGENT_TOKEN` lets an agent join by itself at the first start, for containers.

`tameng agent scan PATH...` looks for malware once, without a server and without changing anything; `-rules` adds your own YARA rules. See [malware](malware.md).

`tameng agent audit [-root DIR] [-vulnerabilities URL]` runs the checks of `setup` once, without a server, and prints what failed with how to fix it. `-root` says where the files of the machine are (default `/`), for example `/host` in a container. With `-vulnerabilities`, such as `-vulnerabilities https://api.osv.dev`, it also asks that service about the installed packages. **The names and versions of your packages are sent there**, as with `packages.vulnerabilities`.

Programs that end within a second are seen only when the kernel [reports them](kernel.md). On a Linux where the agent cannot have that, load [`deploy/auditd/tameng.rules`](../../deploy/auditd/tameng.rules); on Windows, install Sysmon.

## Gateway

The [gateway](../configuration.md) works alone. To make it a part of the platform, create an API key with the role *gateway* and set:

| Variable | Key in `tameng.json` | Meaning |
|---|---|---|
| `TAMENG_PLATFORM_URL` | `platform.url` | Address of the server |
| `TAMENG_PLATFORM_FINGERPRINT` | `platform.fingerprint` | Of its certificate |
| `TAMENG_PLATFORM_KEY` | | The API key |
| | `platform.send` | `findings` (default) or `all` requests |
| | `platform.block` | `true`: refuse what the server has decided to block. An address in `allow_networks` of the gateway is never refused for this. In observe mode a block of the server is ignored: nothing is refused and nothing is counted |

The gateway alone stores addresses as pseudonyms. The server needs the real ones to connect them with other sources, so think about this before switching it on, and see [personal data](security.md#personal-data).
