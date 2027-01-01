# Benchmark

How many real attacks Tameng stops, how many ordinary requests it refuses by mistake, and how to repeat the measurement.

## Result

| | Requests | Refused |
|---|---|---|
| Attacks, never used for tuning | 36,960 | **99.66%** |
| Ordinary requests to 341 real sites, never used for tuning | 529,100 | **0.47%** |

No ordinary request was refused on 297 of the 341 sites. The figures are for enforce mode without the AI panel. They were measured by the author of Tameng and not by an independent party, so repeat them before you rely on them.

## Method

The requests come from the [WAF Comparison Project](https://github.com/openappsec/waf-comparison-project) by Check Point: 73,924 attack requests, and about a million requests recorded while people used 692 real sites.

- **Two halves.** Every payload and every site belongs to half *a* or half *b*, chosen by a checksum of its number or name. The rules were tuned on half *a* only. The figures above are for half *b*, measured once, after the detection code had been frozen.
- **Attacks.** Each one goes to a gateway of its own, so none is refused because of the one before. Only a 403 counts as stopped.
- **Ordinary requests.** Each site gets one gateway, configured with the hosts of that site as its owner would do. After a refusal the next request comes from a new visitor, so the figure counts mistakes and not their consequences. The section on [one visitor](#when-one-visitor-makes-all-requests) shows the consequences.
- Requests are parsed from bytes and handed to the gateway in one process, without a network.

| Attacks | Before tuning, half *a* | Final, half *b* |
|---|---|---|
| Cross-site scripting | 98.65% | 99.75% of 20,944 |
| Path traversal | 33.21% | 99.90% of 14,156 |
| Command execution | 26.18% | 98.70% of 1,234 |
| SQL injection | 72.27% | 90.61% of 458 |
| Log4Shell | 94.55% | 100% of 110 |
| XML external entities | 94.44% | 100% of 34 |
| Shellshock | 66.67% | 91.67% of 24 |
| **All** | **70.80%** | **99.66% of 36,960** |

Before tuning, the ordinary requests went worse than the attacks. One false alarm often blocked the visitor, and on 45 sites of half *a* together more than half of all requests were refused that way. Many rules had to become narrower before the figures above were possible.

## After the first measurement

The gaps and mistakes that the first run showed were then corrected. From that moment half *b* was no longer unseen, so the mistakes were read on only 171 of its sites. The other 170 stayed unread and show what the corrections are worth elsewhere:

| | First run | After the corrections |
|---|---|---|
| Attacks of half *b* stopped | 99.66% | 99.76% |
| Ordinary requests refused, 171 sites that were read | 0.70% | 0.64% |
| Ordinary requests refused, 170 sites that were not | 0.21% | 0.20% |
| **All 1,040,242 ordinary requests, 692 sites** | | **0.23%**, today 0.24% |

The rules that came later, for published vulnerabilities and for scans from many addresses, cost a little: with the current version 2,474 requests are refused, or 0.238%. Of all 73,924 attacks it stops 73,777, or 99.80%. These figures contain the half that was used for tuning.

**9 of the 692 sites account for 90% of the mistakes, and 603 sites have none.** The largest case is a travel site that keeps a serialised Java object in a cookie: 1,659 refusals. The others are pages that record the screen, send SQL from the browser, or use tokens without a signature.

### When one visitor makes all requests

A visitor who is refused repeatedly is blocked, and then harmless requests are refused as well. When all requests of a site come from one visitor, the share grows:

| | First run | After the corrections |
|---|---|---|
| 170 unread sites | 4.27% | 2.78% |
| All 692 sites | | 1.23%, today 1.59% |

The current version blocks such a visitor sooner, because it also counts attempts that are spread over a long time. 14 sites cause 90% of these refusals, and 602 sites have none.

This is why Tameng starts in observe mode: the few pages that cause this show up there before anybody is refused.

## Next to other products

The project publishes the same two measures for well-known products ([report, 2026](https://www.checkpoint.com/resources/items/report-waf-comparison-project-2026)). Balanced accuracy is the mean of attacks stopped and ordinary requests let through.

| Product | Attacks stopped | Ordinary refused | Balanced accuracy |
|---|---|---|---|
| Check Point CloudGuard, critical profile | 99.47% | 0.563% | 99.45% |
| F5 NGINX App Protect, default | 91.01% | 2.868% | 94.07% |
| F5 BIG-IP Advanced WAF | 79.04% | 2.894% | 88.07% |
| AWS WAF | 79.89% | 6.046% | 86.92% |
| ModSecurity with CRS 4.20 | 92.26% | 18.638% | 86.81% |
| Cloudflare | 63.46% | 0.06% | 81.70% |
| Google Cloud Armor | 91.01% | 56.999% | 67.00% |
| *Tameng, own first run on half b* | *99.66%* | *0.470%* | *99.59%* |

**This is not a ranking.** The differences matter:

- Tameng was tuned on the other half of the same data. Whether the other products were tuned on it is not known.
- Tameng knew which hosts belong to each site and was tested without a network. The report describes how the products were set up.
- The report is published by the vendor whose product leads it.
- The products above have years of use on real sites. Tameng has none.
- A list of known payloads says little about an attacker who adapts to a gateway.

## Tests of other projects

The regression tests of the [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) (CRS) check every single rule with small, often odd fragments. The [CrowdSec hub](https://github.com/crowdsecurity/hub) has one exploit request for each published vulnerability it covers. Half *a* was read and used for tuning, half *b* never was.

| | First run, all | Half *a*, after it was used for tuning | Half *b*, never read |
|---|---|---|---|
| CRS attack fragments refused | 17.7% of 4,211 | 46.2% of 2,037 | **26.8%** of 2,174 |
| CRS harmless texts refused | 5.1% of 1,120 | 8.2% of 575 | **6.6%** of 545 |
| CrowdSec exploit requests refused | 45.5% of 409 | 84.6% of 266 | **72.0%** of 143 |

The same with [`app.strict_paths`](configuration.md) for the whole site, measured in December 2026 with the tests of that day:

| | Half *a*, used for tuning | Half *b*, never read |
|---|---|---|
| CRS attack fragments refused | 81.1% of 2,037 | **47.7%** of 2,174 |
| CRS harmless texts refused | 17.4% of 575 | **19.6%** of 545 |

So strict paths refuse almost twice as many fragments, and three times as many harmless texts of this kind. Use them where nobody writes freely.

**CRS refuses more of these fragments, and that is a real difference.** Many of them are single words or beginnings of an attack that Tameng only records, because they also occur in ordinary text. Others are gaps. The price of the changes is visible too: more harmless test texts are refused than before.

| Set | Result |
|---|---|
| [GoTestWAF](https://github.com/wallarm/gotestwaf) cases, half never used for tuning | 78.5% of 353 attacks stopped, 3 of 69 harmless texts refused |
| The same cases after the gaps were closed | 99.2% stopped, none of 69 harmless texts refused |
| 96 ways to hide a payload in the structure of a request: padding, repeated keys, odd charsets, compression, broken multipart, chunked trailers | none gets through now; 25 of the first 29 did at the beginning |
| Harmless scenarios written by a separate AI agent | 1 of 132 disturbed, see `make eval` |

The first row is the better estimate for payloads that nobody has prepared for. The structural cases follow published research such as [WAFFLED](https://arxiv.org/html/2503.10846v4) and the advisories of other gateways, and run with every `go test`.

## Speed

Three gateways inspect the same requests in turn, in one program without a network, on an Apple M3. Median time per request in microseconds, lower is better:

| Request | No gateway | Tameng | CrowdSec, virtual patches | Coraza with CRS 4.25 |
|---|---|---|---|---|
| Page | 72 | **120** | 152 | 1,317 |
| Search | 71 | **123** | 156 | 1,493 |
| JSON | 70 | **119** | 177 | 1,225 |
| Form | 74 | **145** | 176 | 1,983 |
| Article of 8 KB | 78 | 318 | **230** | 40,015 |
| Text of 100 KB | 258 | 1,805 | **829** | 484,188 |
| Memory | 20 MB | 133 MB | **34 MB** | 96 MB |

- **The three do different work.** CrowdSec was measured with its rules for published vulnerabilities, which do not look for injection in general. Coraza ran the CRS with its default settings. Tameng ran everything it has, including the tracking of visitors.
- Tameng is faster than CrowdSec's virtual patches on ordinary requests and **slower on long texts**.
- Every figure includes a bare proxy, shown in the first column.
- Versions: Coraza 3.9.0, CRS 4.25.0, CrowdSec 1.8.3. ModSecurity and SafeLine were not measured.

## Where it is weaker

- **SQL injection** had the lowest rate of the larger classes in the first run, 90.61%. Rare database functions and statements without a quote got through, mostly in form fields, where words such as "select" are also ordinary text. The rate is now 98.03%.
- **Bare commands** such as `netstat -an`, without anything in front of them, are not refused, because they are also ordinary text.
- **Sites that send code or whole pages,** such as session recorders, page editors and developer tools, cause most of the false alarms. Give those pages an [exception](configuration.md#exceptions).
- The recorded sites are mostly shops, news and other public pages in English. An internal application with unusual formats needs its own weeks in observe mode.

## Repeat it

You need about 2 GB of free space. The recordings come from real sites, so treat them as confidential and delete them afterwards.

```sh
curl -O https://downloads.openappsec.io/waf-comparison-project/malicious.zip
curl -O https://downloads.openappsec.io/waf-comparison-project/legitimate.zip

go run ./cmd/benchmark -half b attacks malicious.zip
go run ./cmd/benchmark -half b -new-visitor -rules ordinary legitimate.zip
```

The program reads the archives without unpacking them, sends nothing over the network and prints no value of any request. The first command takes about a minute, the second about ten on a laptop.

The flags go before `attacks`, `ordinary` or `tests`:

| Flag | Meaning |
|---|---|
| `-half a\|b\|all` | `a` is the half that the rules were tuned on, `b` the other one, `all` (the default) both |
| `-limit N` | For `ordinary`: at most `N` requests of each site, `0` for all |
| `-new-visitor` | For `ordinary`: after a refusal the next request comes from somebody else, so that only the causes count and not their consequences |
| `-rules` | For `ordinary`: list the rules behind the refusals |
| `-level N` | For `tests`: the highest paranoia level of the rules whose tests are used (default `4`) |
| `-strict` | For `tests`: with [`app.strict_paths`](configuration.md#app) for the whole site |
| `-show` | For `tests`: list every test with the wrong outcome |

The tests of the Core Rule Set and the CrowdSec hub need two files that a script makes from their repositories. It needs Ruby 3 or newer, reads the folders and sends nothing. `FOLDER` and `OUTPUT` are existing folders:

```sh
git clone --depth 1 https://github.com/coreruleset/coreruleset FOLDER/crs
git clone --depth 1 https://github.com/crowdsecurity/hub FOLDER/cshub
ruby scripts/convert-tests.rb FOLDER OUTPUT

go run ./cmd/benchmark -half b tests OUTPUT/crs.jsonl
go run ./cmd/benchmark -half b -strict tests OUTPUT/crs.jsonl
go run ./cmd/benchmark -half b tests OUTPUT/cve.jsonl
```
