# Threat intelligence

Feeds say what others have seen: addresses that attacked somebody, domains of malware, checksums of files. Tameng compares every event with them.

**A match is a hint, never a proof.** Addresses change their owner, lists contain mistakes, and one address may serve a whole company or a mobile network. Therefore:

- A match alone never leads to an automatic block, whatever the policy says.
- The confidence of the feed and the age of an entry are kept and shown. An entry that has expired no longer matches; expired entries are removed every minute.
- Private, loopback and shared addresses (`100.64.0.0/10`), and networks larger than a `/8` (IPv6: `/19`), such as `0.0.0.0/0`, are not accepted from a feed.
- A match raises the risk of an incident a little (by 3 of 100), and the incident says which feed said what.

One kind is stronger than the others: the checksum of a known malware file does not change its owner. It raises a critical alert. It still blocks nothing by itself.

## What is compared

Every event is compared with the entries of all enabled feeds:

| In the event | Compared with |
|---|---|
| `source.ip`, `destination.ip` | Addresses, and networks that contain them |
| `dns.question.name`, `destination.domain`, `tls.client.server_name` | Domains; an entry for a domain also hits its subdomains |
| `url.domain` and `url.original` of logs of a proxy | Domains and addresses of pages. Only what somebody inside has visited, not who has visited you |
| `file.hash.sha256`, `file.hash.sha1`, `file.hash.md5`, `process.hash.sha256` | Checksums |

An event keeps at most ten matches, with the feed, the confidence and the entry. The strongest one is written into the fields `threat.indicator.*`. Four built-in rules raise alerts from them, see the [rule catalogue](rule-catalogue.md): contact of a machine with a known address (only when it succeeded), a login from one (both need an entry with a confidence of at least 50), a known malware file, and an address from a feed that also attacked you. Alerts of these rules are never counted as evidence for an automatic measure.

## Feeds

Under **Threat intelligence, Add a feed**.

<!-- begin feeds, written by make docs -->

| Kind | What it contains | Secret |
|---|---|---|
| List of lines | One address, network, domain, URL or hash in each line. Text after # or ; is ignored. The format of most public blocklists. | Authorization header, if needed |
| CSV file | The first column that contains an indicator is used. | Authorization header, if needed |
| URLhaus by abuse.ch | Addresses that distribute malware. | Auth-Key |
| ThreatFox by abuse.ch | Command servers and files of malware from the last seven days. | Auth-Key |
| AbuseIPDB blacklist | Addresses that many people have reported. | API key |
| AlienVault OTX | Indicators of the pulses that the account has subscribed to. | OTX API key |
| MISP | Attributes that are marked for detection, from the last 30 days. | Automation key |
| TAXII 2.1 collection | STIX indicators, also from OpenCTI. | user:password, or Bearer token |
| STIX 2.1 bundle | A JSON file with STIX indicators. | Authorization header, if needed |

<!-- end feeds -->

Each feed has an interval, a confidence that counts where the feed gives none, and a lifetime after which an entry is forgotten if the feed no longer contains it. The interval is from 5 minutes to 30 days, the confidence from 1 to 100, and the lifetime at least the interval and at most a year. The dashboard suggests one hour, 70 and seven days. A synchronisation that fails keeps the old entries until they expire, and is tried again after 2, 4, 8 minutes and so on, but never later than the interval. Three failures in a row are shown under **System health**. Everybody can see feeds; administrators add and change them, and analysts may fetch one at once.

The secret of a feed is encrypted in the database and sent in a header: `Authorization`, or `Auth-Key`, `Key` or `X-OTX-API-KEY` where the service wants that. Put it into the field for the secret, not into the address, which is stored as it is. A feed with a secret over `http://` is reported as a problem. When the host in the address of a feed changes, the secret has to be entered again, so that it cannot be sent to another server. Feeds, services and webhooks connect directly, without the proxy variables of the system, refuse private addresses even when a name points to one, and do not follow a redirect to another host.

- OTX and TAXII only say what is new. They are read completely again before half of the lifetime has passed, so that what is still valid does not end.
- An entry with its own end, `valid_until` in STIX, ends then and not later.
- A pattern that needs two things at once, such as an address **and** a port, is left out: each half alone would hit the innocent. The feed shows how many there were.
- OTX, MISP and TAXII may have a million entries. A longer one is shown as failed, and what was read until then is used. The answer of any feed may have 64 MiB; a longer one fails and nothing of it is used.

A feed inside your own network, such as MISP, must be allowed in [`intel.private_networks`](configuration.md#server). Read the licence of a feed before you use it at work: several free ones are for private use only.

## Reputation services

Under **Reputation**, a person can ask about an address, a domain or a checksum. What the platform itself knows is shown first.

| Service | Variable for the key | Asked about | Limit that is kept |
|---|---|---|---|
| CrowdSec CTI | `TAMENG_CROWDSEC_KEY` | Addresses | 5 a minute, 40 a day |
| AbuseIPDB | `TAMENG_ABUSEIPDB_KEY` | Addresses | 30 a minute, 900 a day |
| VirusTotal | `TAMENG_VIRUSTOTAL_KEY` | Addresses, domains, checksums | 4 a minute, 450 a day |

A service is asked only when its key is set. **Threat intelligence** shows for each service whether it has one; the keys are set on the server and cannot be changed on the dashboard.

These services learn what you ask: the value, and that somebody asks, from the address of your server. That is why nothing is asked automatically, why only analysts and above can ask, why private addresses are never asked, and why the feature can be switched off under **Settings, Storage and defaults**. Nothing else about your events is sent. Answers are kept for 30 days and used again for one day, so a repeated question costs nothing. Each question is written to the audit log with the value that was asked. The limits are counted since the start of the server.

## What was tested

The readers for feeds and services were tested against test servers that answer in the documented format, including errors, limits and damaged answers. **They have not been run with real accounts of these services.** After adding a feed, look at the number of entries and at the first of them.
