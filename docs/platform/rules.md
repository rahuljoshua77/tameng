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
      events: [{'@repeat': '10', event.action: voucher-refused, voucher.code: 'V{n}', source.ip: 203.0.113.9}]
    - name: the same one again and again
      fires: false
      events: [{'@repeat': '30', event.action: voucher-refused, voucher.code: V1, source.ip: 203.0.113.9}]
```

Under **Detection rules, New rule**, the page checks the text while you write, runs the tests, and can try the rule on the events of the last days before it is saved. That trial reads at most 2 million events or 50 seconds, and says when it stopped early. It raises no alert.

## On the command line

```sh
tameng rules test rules/*.yml                       # for example in the CI of your own repository of rules
tameng rules try [-format F] [-rules FILE] LOG...   # what the rules find in a log
```

`rules test` reads the files, checks the rules and runs their tests together with the built-in rules. The files are joined, so together they may hold 256 KiB at most. It prints notes for what is missing (see [Tests](#tests)), a last line with the number of rules, tests and failed tests, and ends with an error when a test has failed.

`rules try` runs a log through all built-in rules, and through those in `-rules FILE`, and prints the alerts. Nothing is stored and no server is needed. `LOG` is a file, or `-` for the standard input. `-format` names the decoder when it cannot be recognised. The first lines say how many lines were read, how many were not understood, and how they were read (`read as: keycloak.events 29`). Times in the log are kept, so an old log is judged by its own times. Decoders of your own are not used here, only the built-in ones.

## What a rule contains

| Key | Meaning |
|---|---|
| `title`, `id` | Needed. The identifier has 3 to 80 letters, digits, dots, dashes and underscores, and stays the same for ever. Nobody can save a rule under the identifier of a built-in rule |
| `name` | A short name for other rules to refer to, such as `login_failed`. A correlation or a baseline refers to a rule by `id` or by `name` |
| `status` | `stable`, `test` or `experimental`. Any other value is refused. Without a `tameng.confidence`, `experimental` lowers the guess by 0.1 |
| `description`, `references`, `falsepositives` | Shown next to every alert. Write for a tired person at three in the morning. Say what harmless thing can cause the alert |
| `tags` | [ATT&CK](https://attack.mitre.org/) as `attack.t1110.001` and `attack.credential_access`. The tables are those of ATT&CK 20.2; a withdrawn identifier leads to its successor, and `attack.defense_evasion` becomes `stealth` or `defense-impairment`, as the techniques say |
| `level` | How bad it would be: `informational`, `low`, `medium`, `high`, `critical`. An `informational` rule never alerts: it is a building block for other rules. Without a `level`, a rule is `medium` |
| `logsource` | Which events it means: `category`, `product` and `service`, each one optional. Other keys are refused, except `definition`, which is ignored. Without a `logsource` the rule looks at every event |
| `detection` | What a single event looks like, see [Matching](#matching). `timeframe` is accepted and ignored |
| `correlation` | Counting and sequences, see [Correlations](#correlations) |
| `baseline` | What is unusual, see [below](#what-is-unusual) |
| `tameng.confidence` | 0.05 to 0.99: how often an alert is right. An automatic measure needs at least 0.75. Without it the guess is 0.2, 0.35, 0.5, 0.7 or 0.8 for `informational` up to `critical` |
| `tameng.entity` | Fields that tell one alert from another. The same rule for the same values extends the alert instead of raising a new one. Without it, a correlation and a baseline use their `group-by`, and a single rule `source.ip`, `user.name` and `host.name` |
| `tameng.response` | What to do, step by step |
| `tameng.tests` | Records with `fires: true` or `false`. Saving fails when a test fails |

One file can hold several rules, divided by `---`, and is read up to 256 KiB. Sigma keys that Tameng does not use, such as `modified`, `related`, `license`, `scope` and `fields`, are allowed. A key at the top that nobody knows is not an error, but `rules test` and the dashboard say "nobody reads it; check the spelling". Inside `correlation`, `baseline`, `tameng` and the tests, an unknown key is an error that names the keys that exist: a rule with `group_by` instead of `group-by` would otherwise count everybody together.

### Tests

| Key | Meaning |
|---|---|
| `name`, `fires` | The name, and whether the rule must raise an alert on these records |
| `lines` | Original log lines, decoded as they would be in real life |
| `events` | Records with the fields directly: `{event.action: login, source.ip: 203.0.113.9}`. The keys `event.category`, `event.action`, `event.outcome`, `event.dataset`, `host.name`, `message`, `log.category`, `log.product` and `log.service` set what their name says; all others become fields |
| `format` | The decoder, when the lines cannot be recognised |
| `repeat` | Repeats all records, at most 5000 times |
| `every` | The time between two records, a duration such as `500ms`, `5s`, `2m` or `24h`. It is not written like `timespan`: there is no `d`. Default `1s` |

In `lines` and in the values of `events`, `{n}` becomes the number of the record. `'@12 …'` before a line, or `'@repeat': '12'` in an event, repeats only this record, and `'@every': 24h` in an event sets the time before each of its records. Every test starts at the same time and runs on its own memory, together with all enabled rules, because correlations build on them; the date inside a record does not count. The test passes or fails by the alert of the rule itself. The dashboard also lists the other rules that fired.

Write at least one test that must stay silent. `rules test` and the dashboard also note a rule that has no test that fires or none that does not, no ATT&CK technique and no `response`. The built-in rules must have all of them.

### Matching

A selection is a map, and all of its fields have to fit. A list of maps means "one of them". A list of plain words is searched in the whole event, the message and every field. Several values for one field mean "one of them"; add the modifier `all` to ask for every one. A value `null` means that the field is empty or missing. `*` and `?` are wildcards in a value, `\*` and `\?` are the characters themselves. Texts are compared without regard to case, unless `cased` is given.

These modifiers work, after the name of a field and divided by `|`:

| Modifier | Meaning |
|---|---|
| `contains`, `startswith`, `endswith` | Part of the text, as in Sigma. Without one of them the whole value has to fit |
| `all`, `neq`, `cased` | Every value has to fit; none of the values may fit; case matters |
| `re` | A regular expression, [RE2](https://github.com/google/re2/wiki/Syntax), without backreferences and lookarounds. Add `i`, `m` or `s` for its flags: `CommandLine\|re\|i` |
| `cidr` | The address lies in a network: `source.ip\|cidr: 10.0.0.0/8` |
| `lt`, `lte`, `gt`, `gte` | A number, such as `source.bytes\|gte: 500000000` |
| `exists` | `true` or `false`, whether the field is there |
| `fieldref` | The value is the name of another field, whose content is compared |
| `base64`, `base64offset`, `wide`, `utf16le`, `utf16be`, `utf16`, `windash` | Look for the value in encoded form (`windash`: also with the other dashes of Windows) |
| `minute`, `hour`, `day`, `week`, `month`, `year` | A part of the time of the event, followed by a comparison: `timestamp\|hour\|gte: 22`. The time is the one of the event, whatever the field is called |

Only one of `re`, `cidr`, `lt`, `lte`, `gt`, `gte`, `exists` and `fieldref` can stand in one field. The `condition` may use `and`, `or`, `not`, brackets, and `1 of selection*`, `all of them` and `any of them`; `them` leaves out the selections whose names begin with `_`. A list of conditions means "one of them".

Names of Sigma such as `Image`, `CommandLine`, `ParentImage`, `User`, `TargetFilename`, `DestinationIp` and the names of web logs (`c-ip`, `cs-method`, `cs-uri-stem`, `sc-status`) are translated to the fields of Tameng, which follow the Elastic Common Schema (`process.executable`, `process.command_line`, `source.ip`, `url.path`). The fields that a decoder keeps as they were, such as `TargetUserName` of Windows or `eventName` of CloudTrail, can be used by their own names. Open an event under **Events** to see all of its fields.

A rule with something that Tameng does not support is refused with the reason, and never accepted and then quietly wrong. This is refused: the modifier `expand` (write the values out), a condition with `| count()` and other aggregations (write a correlation), a `taxonomy` other than `sigma`, and a regular expression with a lookaround.

### Correlations

| Type | Fires when |
|---|---|
| `event_count` | at least `gte` (or more than `gt`) events of the rules happen within `timespan` for the same `group-by` |
| `value_count` | at least `gte` different values of `field` appear. `field` can name several fields; their values then count together |
| `temporal` | all the rules match, in any order. With `condition: {gte: 2}` it is enough that two of them do |
| `temporal_ordered` | all the rules match in this order |

`rules` is one rule or a list, by `id` or `name`, at most 64. `group-by` lists the fields that tell the groups apart; an event that lacks one of them is not counted. `timespan` is written like `30s`, `5m`, `1h`, `1d` or `1w`, and is seven days at most, because the events are kept in memory. The conditions `lt`, `lte`, `eq` and `neq` are refused, because they cannot be decided while events still arrive. `aliases` names the field that each rule uses, for rules whose events call it differently. A line "message repeated 5 times" counts five times in `event_count`.

A correlation can build on other correlations. That is how [`chain-break-in`](../../internal/soc/rules/chains.yml) finds a scan, then guessed passwords, then a login. A rule that a correlation in the same file uses is a building block and does not alert by itself, unless the correlation says `generate: true`. In the dashboard, where rules are saved one by one, your own correlation does the same to your own rules that it uses; never to a built-in rule. If you switch off a rule that others use, it stops alerting, but the others still count what it finds.

If a rule is right in general and wrong for one value, do not change it: write an [exception](response.md#exceptions).

### What is unusual

```yaml
baseline:
  type: new_value                      # a value that this user never had
  rules: login_succeeded
  field: source.geo.country_iso_code
  group-by: [user.name]
  learn: 14d                           # only watch for so long
```

`rules` names the rules that select the events, and `group-by` the fields that tell the groups apart; both are needed. `learn` is how long a group is only watched before the first alert, and is 7 days if left out. For `new_value`, `field` is needed too. A value that was not seen for 60 days is forgotten, and so is a group.

`type: volume` compares the number of events in each `bucket` (10 seconds to 1 hour, 5 minutes if left out) with the same time on earlier days, and fires when it is `factor` standard deviations above it (at least 2, 6 if left out) and at least `minimum` events (50 if left out). The alert says what was usual and what was seen. Nothing is reported while a group is still being learned.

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

Two underscores in the name of a group stand for a dot. With `category: authentication`, `action: login` and an outcome, all built-in rules about logins work for your application at once. Give the source the format `custom:my-app`, or set `auto: true` to try the decoder on every line that nothing else has recognised. Decoders with `auto` are tried before the built-in ones.

| Key | Meaning |
|---|---|
| `name`, `pattern`, `sample` | Needed. The name has 3 to 41 lower-case letters, digits and dashes, and is not the name of a built-in decoder. The pattern is [RE2](https://github.com/google/re2/wiki/Syntax) of 8 to 4000 characters. The sample has to fit the pattern, so that the decoder can be tested before it is saved |
| `auto` | Try it on records without a format. The pattern then has to begin with `^` |
| `time`, `layout` | The group that holds the time. It is read in the usual forms (RFC 3339, `2026-12-27 08:00:00`, seconds since 1970). For another form, give a Go `layout` such as `02/Jan/2006:15:04:05 -0700` |
| `dataset`, `category`, `action` | What the event is called. Without `dataset` it is `custom.` and the name |
| `outcome` | `field` names a group; its value, compared without regard to case, is looked up in `success` and `failure` |
| `log` | `category`, `product` and `service`, for rules that have a `logsource` |
| `fields` | Fields with a fixed value, added to every event |
| `about` | A line for people |

A group called `host__name` sets the machine. A key that is not in this table is refused.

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
