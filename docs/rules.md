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

Check it, then name it in the configuration:

```sh
tameng check-rules rules.json
```

```json
{ "rules_file": "/etc/tameng/rules.json" }
```

Tameng reads the file again within five seconds of a change. If the new version has a mistake, the last good one stays in force, and the Rules page of the dashboard shows the reason.

## Fields of a rule

| Key | Meaning |
|---|---|
| `id` | 3 to 60 letters, digits, dots, dashes or underscores. Incidents show it as `known.<id>` |
| `title` | What the rule is for, in words an operator understands at night |
| `when` | 1 to 8 conditions. All of them must hold |
| `confidence` | 0.35 to 0.97. Below 0.6 the request is only recorded, from 0.75 it is refused, and from 0.9 the visitor is blocked as well. Default: 0.85 |
| `method` | A method from the [attack map](attack-map.md). It decides the severity and the advice. Default: `nday` |
| `limit` | Turns the rule into a rate limit, see [below](#limit-the-rate-of-an-endpoint). The rule then speaks only when the visitor sends more matching requests than this allows |
| `off` | `true` switches off the built-in rule with this `id`. Leave out everything else |

## Conditions

| Key | Meaning |
|---|---|
| `in` | `path`, `query`, `header`, `cookie`, `body`, `file` (name of an uploaded file), `method`, or `any` for query, body, cookies and headers |
| `name` | Exact name of the field or header, in any case. `.role` means a field called `role` at any depth, such as `user.role` in JSON |
| `names` | Instead of `name`: a regular expression for the name |
| `match` | A regular expression for the value. Without it, the field only has to be there |

- Values are compared **in lower case and after decoding**, in every form the application might read. Write `select`, not `SELECT` or `%73elect`.
- The expressions use [RE2](https://github.com/google/re2/wiki/Syntax). It has no lookahead and no backreferences. In return no pattern can make Tameng hang.
- A rule that would fit almost every request is refused: at least one condition besides `method` needs three fixed characters.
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
| `of` | With `value`: the name of the field, such as `phone`, or `.phone` at any depth |

- **Codes by SMS and passwords need `value`.** An attacker with a thousand addresses stays below every limit for one of them, but there is only one telephone that they flood and one account that they guess:

  ```json
  { "id": "otp-target", "title": "Codes for one telephone: 5 an hour",
    "when": [{"in": "path", "match": "^/api/otp/send"}],
    "limit": {"max": 5, "per": "1h", "by": "value", "of": "phone"} }
  ```

  Spellings of one telephone number count as one, with or without a country code, spaces and dashes, and so do `name+1@` and `name+2@`. The values are kept in memory as hashes only. The owner of the number has to wait as well, so choose a limit that a person does not reach, and such a rule cannot block.
- The count slides: ten requests at the end of one minute and ten at the start of the next are twenty within seconds, and count as such. Requests that are refused count as well, so whoever keeps on sending stays out until they stop.
- `confidence` says what follows, as for every rule. The default, 0.85, refuses the request with **429 Too Many Requests** and a `Retry-After` header. The visitor is not blocked, however often they try, and may come back when the window allows it. Below 0.75 the request is only slowed down or recorded, from 0.9 the visitor is blocked as well. The method is `rate-burst` unless you name another.
- A limit counts each endpoint on its own. A rule that fits many paths counts them together; write one rule for each endpoint that needs its own limit.
- Networks in `allow_networks` are not counted. The counts live in memory: a restart clears them, and reading a changed rule file does not.
- The [platform](platform/rules.md) can count per endpoint as well, over the log of the web server: a correlation of type `event_count` with `group-by: [source.ip, url.path]`.

## Suspicious addresses

`suspect_lists` names files with addresses that others have reported:

```json
{ "suspect_lists": ["/var/lib/tameng/blocklist.txt"] }
```

One address or network per line. Plain lists, Spamhaus DROP and the CSV export of CrowdSec all work. Tameng downloads nothing itself, so fetch the lists with a timer of your own, and check the licence of each list first.

**A listed address is never blocked for being listed.** It makes other evidence weigh more, and a page opened from it first shows a puzzle that a browser solves by itself. Set `challenge` to `"off"` if you do not want that. Visitors whom Tameng already knows as regular users are not affected. Mobile carriers and companies put thousands of people behind one address, and lists are often out of date by the time you read them.

If a list becomes unreadable or suddenly empty, the entries already known stay in use.
