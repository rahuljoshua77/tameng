# Next to other gateways

ModSecurity with the OWASP Core Rule Set (CRS), Coraza, SafeLine, CrowdSec and Wazuh have protected real sites for years. Tameng has not. This page says what they do better, which weaknesses their own records show, and what Tameng does about each of them.

It was written by the author of Tameng in December 2026 from the public advisories, issues and documentation of those projects. Each claim links to its source, so you can check it.

## What they do better

| | Who | Tameng |
|---|---|---|
| **Years of use** on many sites, reviewed by many people | all of them | None yet. Start in observe mode |
| **Breadth of rules** | CRS, also inside Coraza | Refuses fewer of the odd variants, see [the CRS tests](benchmark.md#tests-of-other-projects) |
| **New rules every week** without a new version | CrowdSec hub | Rules for known vulnerabilities come with each release. In between, [write your own](rules.md); it takes a few lines |
| **Addresses reported by thousands of installations** | [CrowdSec](https://docs.crowdsec.net/docs/central_api/community_blocklist/) | Reads such lists from a file, but has no community of its own |
| **Ready-made parsers** for hundreds of programs, and ready connections to firewalls and CDNs | [CrowdSec hub](https://github.com/crowdsecurity/hub) | [Reads](logs.md#what-is-understood) web servers, SSH, mail, FTP and firewalls, and writes block lists in four formats |
| **Waiting room and sign-in page** | [SafeLine](https://github.com/chaitin/SafeLine) | None. Tameng has a puzzle for browsers, simpler than that of SafeLine |
| **Runs inside the web server** you already have | ModSecurity, Coraza, CrowdSec | A web server can [ask Tameng](integration.md#or-let-your-web-server-ask), but then bodies and answers are not inspected |
| **Watches the machines**: files, processes, packages, compliance | [Wazuh](https://documentation.wazuh.com/) | None. Tameng watches what comes in over the network, and [reports to Wazuh](logs.md#wazuh-splunk-and-other-siems) |

If you need one of these today, use that product. Tameng can also stand behind it: list the other gateway in `trusted_proxies`.

## Their weaknesses, and what Tameng does about them

### A request is read differently from how the application reads it

This is the most common flaw in the advisories of [ModSecurity](https://github.com/owasp-modsecurity/ModSecurity/security/advisories) and [Coraza](https://github.com/corazawaf/coraza/security/advisories). CRS had [CVE-2026-21876](https://github.com/coreruleset/coreruleset/security/advisories), where only the last part of a multipart body was checked for its charset. CrowdSec had [CVE-2026-44982](https://github.com/crowdsecurity/crowdsec/security/advisories), where the body of chunked and HTTP/2 requests was not inspected at all. SafeLine has open reports about [compressed bodies](https://github.com/chaitin/SafeLine/issues/1222) and [unusual methods](https://github.com/chaitin/SafeLine/issues/1363).

**Tameng** inspects every reading when there is more than one, and refuses what only makes sense as a trick. 96 published bypasses of other gateways run as [tests](../internal/lab/differential_test.go) with every change.

### Whatever lies beyond a size limit is not inspected

CrowdSec's Apache module stops at [1 MB](https://docs.crowdsec.net/docs/appsec/quickstart/apache/), and SafeLine has an [open report](https://github.com/chaitin/SafeLine/issues/1355) about its limit.

**Tameng** inspects the rest of a large body while it streams to the application, and cuts the connection when it finds an attack.

### A crafted request keeps the gateway busy

Most of the [CRS advisories](https://github.com/coreruleset/coreruleset/security/advisories) of December 2026 are about patterns that take extremely long on a crafted text. Coraza and ModSecurity had several of the same kind in their parsers.

**Tameng** uses only patterns whose time grows linearly with the text, gives each request a fixed amount of work, and keeps half of the processors free for everybody else.

### Harmless visitors are refused

CRS says so [itself](https://github.com/coreruleset/coreruleset/blob/main/KNOWN_BUGS.md): "There are still false positives for standard web applications in the default install". Its tracker has [about 300 issues](https://github.com/coreruleset/coreruleset/issues) with "false positive" in the title, and [tuning](https://coreruleset.org/docs/concepts/false_positives_tuning) is a job of its own.

**Tameng** separates two kinds of evidence. Syntax that does not occur in ordinary text is refused. A mere word such as `java.lang.Integer` is only noted, and a visitor is stopped after giving about six *different* hints. Refusals can be corrected with one click, and a rule that suddenly hits regular users loses its power to refuse. The [benchmark](benchmark.md) shows the result on a million recorded requests.

### Attacks without a payload are invisible

Reading somebody else's record looks like any other request. Rules that look at one request at a time [cannot see it](https://www.f5.com/company/blog/why-bolas-authorization-gap-requires-a-runtime-strategy).

**Tameng** remembers who owns which record and refuses the second foreign one. It counts slow scans and slow password guessing by what is tried, not by how fast. CrowdSec also finds scans and password guessing, by a rate within a time window that each [scenario](https://github.com/crowdsecurity/hub) sets.

### Blocking an address hits everybody behind it

Mobile carriers put many people behind one address, and [Cloudflare measured](https://blog.cloudflare.com/detecting-cgn-to-reduce-collateral-damage/) that they are blocked more often without having done anything. Lists of addresses make this worse.

**Tameng** blocks one client at an address first, never the whole address while regular users share it. Being on a list is a hint and not a reason to block.

### Nobody looks at the answer

Coraza as a WebAssembly module [cannot inspect response bodies](https://networking-incubator.github.io/coraza-kubernetes-operator/dev/explanation/known-limitations/), and many installations of other gateways leave that part off because it costs time.

**Tameng** reads the beginning of every answer. Stack traces and database errors are replaced with a neutral page, and pages of a web shell or the source code of a program are withheld from everybody.

### A known vulnerability in software you run

This is a strength of CrowdSec, whose [hub](https://github.com/crowdsecurity/hub) has about 240 rules, each for one published vulnerability. **Tameng** now has 196 such rules, for vulnerabilities from 2010 to 2026, and accepts yours in the same format. An incident that fits one names the vulnerability.

## How to read the advisories

ModSecurity and Coraza each published more than 100 advisories in 2026 alone. **That does not make them worse than others.** It shows that people search for flaws there and that they are repaired. Tameng's list is empty because nobody outside has searched yet. If you do, please [report what you find](../SECURITY.md).
