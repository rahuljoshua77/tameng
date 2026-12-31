# Writing and tuning rules

Rules are written in [Sigma](https://github.com/SigmaHQ/sigma-specification). The [catalogue](rule-catalogue.md) lists the built-in ones; their text is a good starting point and can be read on the dashboard under **Detection rules**.

## A first rule

An application writes a line whenever somebody enters a voucher that does not exist. One is a typing error. Ten different ones from one address are an attempt to guess them.

```yaml
title: Refused voucher
id: shop-voucher-refused
name: voucher_refused
level: informational
detection:
  selection:
    event.action: voucher-refused
  condition: selection
---
title: Somebody guesses vouchers
id: shop-voucher-guessing
description: Many different vouchers were refused for one address.
tags: [attack.credential_access, attack.t1110]
falsepositives: [A partner that checks old vouchers in bulk]
level: medium
correlation:
  type: value_count
  rules: [voucher_refused]
  group-by: [source.ip]
  timespan: 10m
  condition: {gte: 10, field: voucher.code}
tameng:
  confidence: 0.8
  response: [Block the address for an hour., Check whether a voucher was accepted afterwards.]
  tests:
    - name: ten different ones
      fires: true
      events: [{"@repeat": 10, event.action: voucher-refused, voucher.code: 'V{n}', source.ip: 203.0.113.9}]
    - name: the same one again and again
      fires: false
      events: [{"@repeat": 30, event.action: voucher-refused, voucher.code: V1, source.ip: 203.0.113.9}]
```

Under **Detection rules, New rule**, the page checks the text while you write, runs the tests, and can try the rule on the events of the last days before it is saved. On the command line, for example in the CI of your own repository of rules:

```sh
tameng rules test rules/*.yml
```

## What a rule contains

| Key | Meaning |
|---|---|
| `title`, `id` | Needed. The identifier has 3 to 80 letters, digits, dots, dashes and underscores, and stays the same for ever |
| `description`, `references`, `falsepositives` | Shown next to every alert. Write for a tired person at three in the morning |
| `tags` | [ATT&CK](https://attack.mitre.org/) as `attack.t1110.001` and `attack.credential_access` |
| `level` | How bad it would be: `informational`, `low`, `medium`, `high`, `critical` |
| `logsource`, `detection` | Which events it means, as in Sigma |
| `correlation` | Counting and sequences, as in Sigma |
| `baseline` | What is unusual, see [below](#what-is-unusual) |
| `tameng.confidence` | 0.05 to 0.99: how often an alert is right. An automatic measure needs at least 0.75 |
| `tameng.entity` | Fields that tell one alert from another. The same rule for the same values extends the alert instead of raising a new one |
| `tameng.response` | What to do, step by step |
| `tameng.tests` | Records with `fires: true` or `false`. Saving fails when a test fails |

### Tests

`lines` are original log lines, `events` have the fields directly. `format` names the decoder when it cannot be recognised. `repeat` repeats all records, `every` is the time between two of them, and `{n}` becomes the number of the round. `'@12 …'` before a line, or `"@repeat": 12` in an event, repeats only this one. Write at least one test that must stay silent.

### Matching

All modifiers of Sigma for strings, numbers, networks, encodings and times work: `contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `gt`, `gte`, `lt`, `lte`, `exists`, `fieldref`, `cased`, `neq`, `base64`, `base64offset`, `wide`, `windash`, `expand` and the parts of a time. Regular expressions are [RE2](https://github.com/google/re2/wiki/Syntax), without backreferences and lookarounds.

A rule with something that Tameng does not support is refused with the reason. It is never accepted and then quietly wrong.

### Correlations

| Type | Fires when |
|---|---|
| `event_count` | at least `gte` events of the rules happen within `timespan` for the same `group-by` |
| `value_count` | at least `gte` different values of `field` appear |
| `temporal` | all the rules match, in any order |
| `temporal_ordered` | all the rules match in this order |

A correlation can build on other correlations. That is how [`chain-break-in`](../../internal/soc/rules/chains.yml) finds a scan, then guessed passwords, then a login. With `generate: true` the rules below it still alert by themselves. `timespan` is seven days at most. `lt` and `eq` are refused, because they cannot be decided while events still arrive.

### What is unusual

```yaml
baseline:
  type: new_value                      # a value that this user never had
  rules: login_succeeded
  field: source.geo.country_iso_code
  group-by: [user.name]
  learn: 14d                           # only watch for so long
```

`type: volume` compares the number of events in each `bucket` with the same time on earlier days, and fires when it is `factor` standard deviations above it and at least `minimum`. The alert says what was usual and what was seen. Nothing is reported while a group is still being learned.

## Decoders

A decoder turns a line into fields. If no built-in one fits, describe your own under **Detection rules, Decoders**:

```yaml
name: my-app
pattern: '^(?P<time>\S+) login (?P<result>ok|bad) user=(?P<user__name>\S+) ip=(?P<source__ip>\S+)$'
time: time
dataset: my-app.auth
category: authentication
action: login
outcome: {field: result, success: [ok], failure: [bad]}
sample: '2026-12-27T08:00:00Z login bad user=alice ip=203.0.113.9'
```

Two underscores in the name of a group stand for a dot. With `category: authentication`, `action: login` and an outcome, all built-in rules about logins work for your application at once. Give the source the format `custom:my-app`, or set `auto: true` to try the decoder on every line that nothing else has recognised.

These are built in:

<!-- begin decoders, written by make docs -->

| Name | Reads |
|---|---|
| `suricata` | Suricata EVE JSON |
| `zeek` | Zeek logs in JSON format |
| `falco` | Falco alerts in JSON format |
| `kubernetes-audit` | Kubernetes API server audit log |
| `cloudtrail` | AWS CloudTrail records |
| `github-audit` | GitHub audit log of an organisation or enterprise |
| `azure` | Azure activity log, Microsoft Entra sign-ins and directory changes |
| `okta` | Okta System Log |
| `keycloak` | Keycloak events and admin events: the log listener, the JSON log and the Admin REST API |
| `google-workspace` | Google Workspace activities |
| `gcp-audit` | Google Cloud audit logs, as exported by Cloud Logging |
| `osquery` | osquery results, differential and snapshot |
| `docker-events` | Docker engine events (docker events --format json) |
| `docker-log` | Docker json-file container logs |
| `windows` | Windows events as XML (wevtutil) or JSON (Winlogbeat, NXLog, Get-WinEvent) |
| `tameng-gateway` | Decisions of the Tameng gateway |
| `tameng-agent` | Observations of the Tameng agent |
| `auditd` | Linux audit records |
| `web-access` | Access logs of nginx, Apache, Caddy, Traefik, HAProxy, Envoy, Istio, Kong and IIS, and of Cloudflare, CloudFront, Akamai and the load balancers of AWS, Azure and Google Cloud |
| `nginx-error` | Error log of nginx |
| `apache-error` | Error log of Apache 2.4 |
| `postgresql` | PostgreSQL server log |
| `mysql` | MySQL and MariaDB error log |
| `syslog` | System log lines: SSH, sudo, su, cron, accounts, PAM, mail, firewall and others |
| `json` | Any JSON object; names that follow the Elastic Common Schema are understood |
| `text` | Any text |

<!-- end decoders -->
