# Your own rules and lists

Tameng comes with 196 rules for published vulnerabilities. Add your own when a vulnerability in something you run is published, when you want to switch off an old part of the application, or when you want to know who still uses it.

## Write a rule

Put a list of rules in a file, for example `rules.json`:

```json
[
  {
    "id": "CVE-2099-0001",
    "title": "The report module runs a template from the request",
    "when": [
      {"in": "path", "match": "^/reports/render"},
      {"in": "any", "name": "template", "match": "\\$\\{"}
    ]
  },
  {
    "id": "old-export",
    "title": "The old export was switched off in May",
    "when": [{"in": "path", "match": "^/export/v1/"}]
  },
  {
    "id": "beta-client",
    "title": "Who still uses the beta client?",
    "method": "content-discovery",
    "confidence": 0.4,
    "when": [{"in": "header", "name": "x-beta-client"}]
  }
]
```

Check it, then name it in the configuration. The check says for each rule whether it only records, refuses, or blocks the visitor, and whether it replaces or switches off a built-in rule:

```sh
tameng check-rules rules.json
```

```json
{ "rules_file": "/etc/tameng/rules.json" }
```

Tameng reads the file again within five seconds of a change. If the new version has a mistake, the last good one stays in force, and the Rules page of the dashboard shows the reason. A file with a mistake at the start stops Tameng from starting. The file holds at most 2,000 rules, and a key that is not in the tables below makes it invalid.

## Fields of a rule

| Key | Meaning |
|---|---|
| `id` | 3 to 60 letters, digits, dots, dashes or underscores, beginning with a letter or a digit. Incidents show it as `known.<id>` |
| `title` | What the rule is for, in words an operator understands at night |
| `when` | 1 to 8 conditions. All of them must hold |
| `confidence` | 0.35 to 0.97. Below 0.6 the request is only recorded, from 0.6 it is slowed down by 0.4 to 0.7 seconds, from 0.75 it is refused, and from 0.9 the visitor is blocked as well. Default: 0.85. In observe mode nothing is slowed down or refused |
| `method` | A method from the [attack map](attack-map.md). It decides the severity and the advice. Default: `nday` |
| `limit` | Turns the rule into a rate limit, see [below](#limit-the-rate-of-an-endpoint). The rule then speaks only when the visitor sends more matching requests than this allows |
| `off` | `true` switches off the built-in rule with this `id`. Leave out everything else |

Every rule, built in or yours, also has a switch on the [Protection page](dashboard.md#protection) of the dashboard. All of them are on until you switch them off.

## Conditions

| Key | Meaning |
|---|---|
| `in` | `path`, `query`, `header`, `cookie`, `body`, `file` (name of an uploaded file), `method`, or `any` for query, body, cookies and headers |
| `name` | Exact name of the field or header, in any case. `.role` means a field called `role` at any depth, such as `user.role` in JSON |
| `names` | Instead of `name`: a regular expression for the name |
| `match` | A regular expression for the value. Without it, the field only has to be there |

- Values are compared **in lower case and after decoding**, in every form the application might read. Write `select`, not `SELECT` or `%73elect`.
- The expressions use [RE2](https://github.com/google/re2/wiki/Syntax) and have at most 500 characters. RE2 has no lookahead and no backreferences. In return no pattern can make Tameng hang.
- A rule that would fit almost every request is refused: at least one condition besides `method` needs three fixed characters, in its name or in its expression.
- A rule that only looks at the content, with no condition on the path, a file name or a field name, is also tried on the ordinary texts that Tameng carries to test its own rules. If it matches one of them, it is refused, and the message names the text.
- To replace a built-in rule, write one with the same `id`.

Start a new rule with a confidence of 0.4 and look at what it records. Raise it when only attacks appear.

## Limit the rate of an endpoint

The general limit (`rps` and `burst` in the [configuration](configuration.md)) is the same for every path and only slows a visitor down. For one endpoint that is too little: a login or a code by SMS should allow a few requests a minute, a page of search results many. Add `limit` to a rule and it counts the requests it describes:

```json
[
  {
    "id": "login-rate",
    "title": "Login: more than 10 attempts a minute",
    "when": [{"in": "path", "match": "^/api/login"}, {"in": "method", "match": "^post$"}],
    "limit": {"max": 10, "per": "1m"}
  },
  {
    "id": "sms-code",
    "title": "Codes by SMS: 5 an hour for one address",
    "when": [{"in": "path", "match": "^/api/otp/send"}],
    "limit": {"max": 5, "per": "1h", "by": "address"},
    "confidence": 0.92
  }
]
```

| Key | Meaning |
|---|---|
| `max` | Matching requests that are allowed within the window, 1 to 1,000,000 |
| `per` | The window, from `1s` to `24h` |
| `by` | `client` (default): an address with one browser or program. `address`: all clients of one address, which also stops somebody who changes the browser with every request. Use it for endpoints that people do not share, because an office or a mobile carrier is one address. `value`: one value of the field that `of` names, whoever sends it |
| `of` | With `value`: the name of the field, such as `phone`, or `.phone` at any depth. Only fields of the query and of the body are read, and at most ten values of one request |

- **Codes by SMS and passwords need `value`.** An attacker with a thousand addresses stays below every limit for one of them, but there is only one telephone that they flood and one account that they guess:

  ```json
  { "id": "otp-target", "title": "Codes for one telephone: 5 an hour",
    "when": [{"in": "path", "match": "^/api/otp/send"}],
    "limit": {"max": 5, "per": "1h", "by": "value", "of": "phone"} }
  ```

  Spellings of one telephone number count as one, with or without a country code, spaces and dashes, and so do `name+1@` and `name+2@`. The values are kept in memory as hashes only. The owner of the number has to wait as well, so choose a limit that a person does not reach. Such a rule cannot block: a confidence of 0.9 or more makes the file invalid.
- The count slides: ten requests at the end of one minute and ten at the start of the next are twenty within seconds, and count as such. Requests that are refused count as well, so whoever keeps on sending stays out until they stop.
- `confidence` says what follows, as for every rule. The default, 0.85, refuses the request with **429 Too Many Requests** and a `Retry-After` header. The visitor is not blocked, however often they try, and may come back when the window allows it. Below 0.75 the request is only slowed down or recorded, from 0.9 the visitor is blocked as well. The method is `rate-burst` unless you name another.
- A limit counts each endpoint on its own. A rule that fits many paths counts them together; write one rule for each endpoint that needs its own limit.
- Networks in `allow_networks` are not counted. The counts live in memory: a restart clears them, and reading a changed rule file does not. At most 200,000 counts are kept; when that is full, the least active of a few take the place of new ones.
- The [platform](platform/rules.md) can count per endpoint as well, over the log of the web server: a correlation of type `event_count` with `group-by: [source.ip, url.path]`.

## Suspicious addresses

`suspect_lists` names files, or addresses on the web, with addresses that others have reported:

```json
{ "suspect_lists": ["/var/lib/tameng/blocklist.txt", "https://www.spamhaus.org/drop/drop.txt"] }
```

One address or network per line. Plain lists, Spamhaus DROP and the CSV export of CrowdSec all work. Comments after `#` or `;` are ignored. A list may hold up to a million entries. Private and loopback addresses are skipped, and so are networks larger than a /8 (IPv4) or a /19 (IPv6), because a list that names half the internet is wrong.

An address on the web must use `https`, or `http` on this machine or your own network. It is fetched every six hours. If that fails, Tameng tries again after a minute, then after longer pauses, never longer than six hours. Nothing is sent there but the request itself. The last good copy is kept in `data_dir/remote`, so an outage or a page of errors changes nothing. Check the licence of each list first.

**A listed address is never blocked for being listed.** It adds 0.3 to the evidence, which is less than what is needed to record a request. It makes other evidence weigh more, and in enforce mode a page opened from it first shows a puzzle that a browser solves by itself. Set `challenge` to `"off"` if you do not want that. Visitors whom Tameng already knows as regular users are not affected. Mobile carriers and companies put thousands of people behind one address, and lists are often out of date by the time you read them.

If a list becomes unreadable or suddenly empty, the entries already known stay in use. The content of local files is followed while Tameng runs. A new address on the web needs a restart.

### CrowdSec

[CrowdSec](https://www.crowdsec.net) collects reports of attackers from many thousands of installations, and has parsers for hundreds of programs. If it runs on your side, Tameng uses what it knows:

```sh
sudo cscli bouncers add tameng        # prints a key, for TAMENG_CROWDSEC_BOUNCER_KEY
```

```json
{ "crowdsec": { "url": "http://127.0.0.1:8080" } }
```

Its decisions, those of the community included, are read every five minutes and treated like any other list: as a hint, never as a reason to block. Tried with CrowdSec from its own container image. A change of `crowdsec` needs a restart.

## Rules between two versions

A hole is published on Tuesday, and the next version of Tameng comes in three weeks. A rule channel closes the gap: somebody publishes a file with rules, and every gateway that names it has them within an hour.

```json
{ "rule_channels": [{ "url": "https://example.com/tameng/rules.json", "key": "+ZIcvX...TxQ=" }] }
```

- The file is **signed**. Whoever can change it but does not have the private key can neither add nor remove a rule, nor bring back an older issue.
- It can add rules and replace built-in ones. It cannot switch a rule off: a file with an `off` entry is refused as a whole. Your own `rules_file` comes first.
- Each rule is tried on ordinary texts before it is used, and one that begins to hit regular users [loses its power to refuse](architecture.md), like any other.
- If a file is wrong, the last good one stays in force. The Rules page shows the reason.
- The address must use `https`, or `http` on this machine or your own network. It is fetched at the start and then every hour, and retried as a list is. A new channel needs a restart.

To publish one, for your own installations or for others:

```sh
tameng channel-key channel.key                                        # once; prints the public key
TAMENG_CHANNEL_KEY=$(cat channel.key) tameng sign-rules rules.json > signed.json
```

`channel.key` holds the private key and is written with mode 0600; the command refuses to overwrite a file. `sign-rules` takes the time as the version, so each issue is newer than the one before, and a gateway refuses a file whose version is older than the one it already uses.

The signed file is JSON with three keys: `format` (`tameng-rules/1`), `payload` and `signature`, both in Base64. The payload is JSON with `version`, `issued` and `rules`. The signature is Ed25519 over the line `tameng-rules/1`, a line break and the payload. The key in `rule_channels` is the public key, 32 bytes in Base64.

[`channel.yml`](../.github/workflows/channel.yml) does the same for [`channel/rules.json`](../channel/rules.json) in this repository. It is empty and not published yet: that needs a key of the maintainer.
