# Logs, firewalls and web servers

Tameng does not need to stand in the way of the traffic. It can also read what other programs have written down, answer a web server that asks, and hand the blocked addresses to a firewall. The same rules, the same memory and the same dashboard serve all of it, so whoever guesses passwords over SSH is not welcome on the website either.

| Way in | What Tameng sees | What it can stop |
|---|---|---|
| [In front of the application](integration.md) | Whole requests and answers | The request itself, a leaking answer, the visitor |
| [A web server asks](integration.md#or-let-your-web-server-ask) | Address, headers, cookies | The request itself, the visitor |
| Logs | The first line of a request, logins, refused connections | The visitor, from then on |

They can be combined. Do not feed Tameng the log of a server that stands behind it: it has seen those requests already.

## Look at old logs

```sh
tameng logs /var/log/nginx/access.log /var/log/auth.log
zcat /var/log/nginx/access.log.*.gz | tameng logs -
```

This prints who would have been blocked and why. It changes nothing, sends nothing anywhere, and shows addresses only in your terminal. Try it with the invented log in this repository:

```console
$ tameng logs testdata/sample.log
1608 lines, 1608 of them say something about a visitor: 1563 requests, 33 logins, 12 refused connections
From 2026-12-26 08:00 to 2026-12-26 16:21, 95 addresses, 3 of them would have been blocked

ADDRESS       VERDICT  WHAT                               REQUESTS  LAST SEEN    STRONGEST SIGN
203.0.113.10  block    SQL injection                      25        12-26 15:59  sqli.union: 1' union select
203.0.113.30  block    Brute force and password spraying  15        12-26 16:03  login.spray: failed logins on 29 different accounts
203.0.113.20  block    Hidden endpoint discovery          28        12-26 16:14  scan.discovery: tried 24 different resources, most of them failed
203.0.113.40  watch    Port scan                          5         12-26 15:38  scan.ports: tried 11 closed ports
```

`-list plain` prints the addresses alone, the other [formats](#hand-the-blocks-to-a-firewall) in theirs. `-n 100` shows more than the first 25 visitors. A log that holds no line in a known format ends with an error.

## Protect a machine

```sh
tameng doctor                  # what is here, what is missing, what to do next; changes nothing
sudo tameng watch -firewall    # blocks attackers until you stop it
sudo tameng watch -install     # the same from now on and after every start (systemd)
```

There is nothing to configure. Whoever attacks a service of the machine is dropped by the kernel before the packet reaches any program or container, and open connections stop as well. This needs Linux with nftables. Without `-firewall`, `tameng watch` only shows who would be blocked, on every system.

| | |
|---|---|
| `sudo tameng blocks` | Who is blocked, why and for how long |
| `sudo tameng unblock IP` | Lets somebody in again, at once |
| `sudo tameng block IP -for 2h -why TEXT` | Blocks somebody yourself, for 24 hours unless `-for` says otherwise, at most 720 hours |
| `sudo tameng watch -install -allow 198.51.100.0/24` | Never blocks this network; can be repeated |
| `sudo tameng watch -remove` | Takes back the service and all blocks. The files stay |

These commands talk to the Tameng that runs on this machine. They look for it in the folders `tameng-data`, `data` and `/var/lib/tameng-watch`; name another one with `-data FOLDER`. A folder that belongs to root needs `sudo`.

**You do not lock yourself out.** The address from which you are logged in by SSH when you start or install it, the addresses of the machine itself, its name servers, `allow_networks` and `trusted_proxies` are never dropped. If your address changes and you do get blocked, wait: every block ends by itself, even when Tameng is no longer running. A block lasts 5 minutes the first time, then 30 minutes, 2 hours and 24 hours for somebody who comes back; one that was made from a log starts at 2 hours, and one made by hand lasts as long as you say. The steps begin again 24 hours after a block has ended.

`-install` writes `/etc/tameng/watch.json`, `/var/lib/tameng-watch` and the service `tameng-watch`. The service may change the firewall and read logs, and nothing else. An existing `watch.json` is kept. When the program does not stand under `/usr` or `/opt`, a copy goes to `/usr/local/bin/tameng`, because a service cannot start a program from a home folder. `-remove` leaves `watch.json` and `/var/lib/tameng-watch` in place.

Without file names, Tameng looks for the usual logs of nginx, Apache, Caddy, Traefik, logins, mail and the firewall, and for the system log of systemd. It reads the system log through `journalctl` only when neither `/var/log/auth.log` nor `/var/log/secure` can be read. It starts at the end of each file: what happened before does not get anybody blocked. A file that appears later is read from its beginning. The dashboard works as always, on a free port when `127.0.0.1:9797` is taken: `tameng doctor` prints where.

Lines about the machine itself (loopback) and about a proxy that is named in `trusted_proxies` are skipped. `-syslog 127.0.0.1:5514` also takes system log messages by UDP.

For a permanent service, name them in the configuration:

```json
{
  "listen": "off",
  "mode": "enforce",
  "logs": { "files": ["/var/log/nginx/access.log", "journald"], "syslog": "127.0.0.1:5514" }
}
```

`"listen": "off"` means that no traffic goes through Tameng. Leave it out to do both. The user `tameng` must be allowed to read the files: `sudo usermod -aG adm,systemd-journal tameng` on Debian and Ubuntu.

### What is understood

| Source | Lines |
|---|---|
| nginx, Apache, Caddy, Traefik | combined and common format, with or without the host in front; the JSON formats of Caddy and Traefik, and JSON logs of nginx with the usual names |
| HAProxy, Envoy, Istio, Kong, IIS | their usual access logs; Envoy, Istio and Kong also as JSON, for Kong the lines of its `file-log` and `http-log` plugins. [How to connect Kong](integration.md#kong) |
| Cloudflare, CloudFront, Akamai | Logpush of requests and firewall events, standard logs, DataStream 2 |
| Load balancers of AWS, Azure and Google Cloud | access logs of ALB, Application Gateway, Front Door and Cloud Load Balancing |
| sshd, Dropbear | failed and successful logins |
| Dovecot, Postfix, Exim, Courier, vsftpd, ProFTPD, Pure-FTPd | failed logins |
| OpenVPN, Asterisk, Gitea, Forgejo, Proxmox, Webmin, phpMyAdmin, WordPress, Vaultwarden | failed logins, from the system log |
| UFW, iptables, nftables, pfSense, OPNsense, Cisco ASA, FortiGate | refused TCP connections |
| Any of these by syslog | RFC 3164 and RFC 5424 over UDP |

Lines that say nothing about a visitor are skipped. The Rules page shows for every log when it last said something, and why it cannot be read.

### What leads to a block

One attack in a log is no reason: the request is over, and a single pattern can be wrong. Four different ones within a day are, or ten of the same kind, or behaviour that no person shows, such as eight failed logins with different names. The first block lasts two hours, the next one a day. An address that many people share is not blocked because of a log.

A port scan is only recorded. The first packet of a connection can carry any sender, so whoever sends a dozen of them in the name of somebody else would get that address blocked. It counts neither for nor against the visitor who really has the address.

Requests are only taken from lines that a web server wrote. In the system log that means the names `nginx`, `apache`, `apache2`, `httpd`, `caddy`, `traefik`, `envoy`, `istio-proxy`, `kong` and `haproxy`: every other program there may repeat what a visitor typed.

UDP senders can claim any address, so `logs.syslog` accepts only loopback and private addresses. Protect that port, because whoever can write to it can get others blocked. For the same reason, prefer `real_ip` settings in your web server to a log that contains what visitors claim.

## Hand the blocks to a firewall

On the machine itself, `"firewall": true` is enough. Tameng then keeps its own nftables table, `inet tameng_firewall`, and touches no other. It needs `CAP_NET_ADMIN`, puts the table back within a minute when somebody else empties the firewall, and removes it when it stops. For everything else there are files:

```json
{ "blocklists": [{ "file": "/var/lib/tameng/blocked.nft", "format": "nftables" }] }
```

The file is replaced as a whole within five seconds after a change, and only then.

| Format | For |
|---|---|
| `plain` | One address in each line: ipset, HAProxy, a CDN, your own script |
| `nginx` | `deny` lines to `include` in a server; nginx needs a reload after a change |
| `apache` | `Require not ip` lines to `Include` inside `<RequireAll>` |
| `haproxy` | For `http-request deny if { src -f FILE }` |
| `ipset` | Two sets, `tameng4` and `tameng6`, for `ipset restore` |
| `nftables` | A complete table, `inet tameng`, that drops the addresses |
| `json` | With the end of each block and the method |

[`deploy/firewall`](../deploy/firewall/tameng-firewall.path) contains two systemd units that load the nftables file whenever it changes.

- Blocks while observing are not exported, and neither are addresses that several visitors share. For IPv6 the network of the customer (/64) is listed.
- Blocks end by themselves, and disappear from the file. The kernel holds at most 60,000 addresses; if there are more, those whose blocks end last stay.
- **Privacy.** Tameng otherwise stores pseudonyms only. With `firewall` or a block list it keeps the addresses of blocked visitors, encrypted in its state and readable in the firewall or that file. An address can be personal data, so have your legal or compliance team agree first.

Firewalls that fetch lists by themselves, such as those of Palo Alto, Fortinet and OPNsense, take the `plain` file. Publish it with your web server, for the address of the firewall only.

### Compared with Fail2ban

Both read the same invented log of 100,000 lines in one container (Debian 12, 4 processors, arm64), measured on 30 December 2026, three runs each:

| | Fail2ban 1.0.2 | Tameng |
|---|---:|---:|
| Processor time for the log, `fail2ban-regex` and `tameng logs` | 1.23 to 1.32 s | 1.17 to 1.29 s |
| Memory for that | 68 MB | 58 MB |
| Memory while waiting for lines | **21 MB** | 35 MB |
| From the lines of an attack to the block, one run | 0.18 s | 0.18 s |

So for SSH alone Tameng is not lighter: it takes 14 MB more while it waits, about as much as its program file. For that it also recognises attacks on websites, remembers for days what an address did, and reads the [logs above](#what-is-understood) without a filter for each. Fail2ban understands more services and can run any command as an action.

## Hand the blocks to a CDN or cloud

Whoever is blocked should not even reach the machine:

```json
{ "connectors": [
    { "type": "cloudflare", "account": "0123...", "list": "4567..." },
    { "type": "aws-waf", "region": "ap-southeast-1", "scope": "REGIONAL",
      "ipv4": { "name": "tameng4", "id": "..." }, "ipv6": { "name": "tameng6", "id": "..." } } ] }
```

- **Cloudflare:** create an IP list, and a rule that blocks what is in it: `ip.src in $tameng`. `account` and `list` are the numbers of the account and of the list, 32 hexadecimal digits each. The token comes from `TAMENG_CLOUDFLARE_TOKEN` and needs *Account Filter Lists: Edit* and nothing else.
- **AWS WAF:** create the IP sets, and a rule in the web ACL that blocks them. `ipv4` and `ipv6` name the sets (`name` and `id`); one of the two is enough. The keys come from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (and `AWS_SESSION_TOKEN`), and the account needs `wafv2:GetIPSet` and `wafv2:UpdateIPSet` for these sets. For CloudFront use the region `us-east-1` and the scope `CLOUDFRONT`.
- **The whole list is replaced**, so give Tameng a list of its own. Changes arrive within 30 seconds, at most 10,000 addresses.
- The same addresses are left out as in a file, and the same applies to privacy: blocked addresses leave your network and are stored by that provider.
- **After setting it up**, block a test address such as `192.0.2.1` on the dashboard and look whether it appears in the list of the provider within 30 seconds. If it does not, the log of Tameng says what the provider answered.

## Wazuh, Splunk and other SIEMs

Every decision is one line of JSON in `data_dir/journal/events-DATE.jsonl`, with pseudonyms instead of addresses. The fields are `time`, `ref`, `event` (`request`, `verdict`, `patch`, `operator` or `system`), `client`, `session`, `route`, `status`, `action`, `enforced`, `observed`, `score`, `method`, `rules`, `incident`, `note` and `evidence_enc`, the evidence masked and encrypted. With [capture](configuration.md#capture-for-follow-up), `capture_enc` holds addresses, device and request, or `capture` when you chose plain text. The file of one day stops at 512 MiB, and what is left out is counted in `tameng_journal_dropped_total`. `tameng journal FILE` reads a file with the evidence decrypted. [`deploy/wazuh/tameng_rules.xml`](../deploy/wazuh/tameng_rules.xml) turns them into alerts and shows the lines for the agent. The rules follow the documentation of Wazuh and have not been run in a Wazuh installation yet.

The gateway watches what comes in over the network. Files, processes, packages and the setup of a machine are the work of the [Tameng agent](platform/getting-started.md), or of Wazuh if you have it.
