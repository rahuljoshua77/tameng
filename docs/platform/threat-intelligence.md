# Threat intelligence

Feeds say what others have seen: addresses that attacked somebody, domains of malware, checksums of files. Tameng compares every event with them.

**A match is a hint, never a proof.** Addresses change their owner, lists contain mistakes, and one address may serve a whole company or a mobile network. Therefore:

- A match alone never leads to an automatic block, whatever the policy says.
- The confidence of the feed and the age of an entry are kept and shown. An entry that has expired no longer matches.
- Private addresses and very large networks, such as `10.0.0.0/8` or `0.0.0.0/0`, are not accepted from a feed.
- A match raises the risk of an incident a little, and the incident says which feed said what.

One kind is stronger than the others: the checksum of a known malware file does not change its owner. It raises a critical alert. It still blocks nothing by itself.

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

Each feed has an interval, a confidence that counts where the feed gives none, and a lifetime after which an entry is forgotten if the feed no longer contains it. A synchronisation that fails keeps the old entries until they expire, and is tried again with longer and longer pauses. Three failures in a row are shown under **System health**.

- OTX and TAXII only say what is new. They are read completely again before half of the lifetime has passed, so that what is still valid does not end.
- An entry with its own end, `valid_until` in STIX, ends then and not later.
- A pattern that needs two things at once, such as an address **and** a port, is left out: each half alone would hit the innocent. The feed shows how many there were.
- A feed may have a million entries. A longer one is shown as failed, and what was read until then is used.

A feed inside your own network, such as MISP, must be allowed in [`intel.private_networks`](configuration.md#server). Read the licence of a feed before you use it at work: several free ones are for private use only.

## Reputation services

Under **Reputation**, a person can ask about an address, a domain or a checksum. What the platform itself knows is shown first.

| Service | Variable for the key | Limit that is kept |
|---|---|---|
| CrowdSec CTI | `TAMENG_CROWDSEC_KEY` | 5 a minute, 40 a day |
| AbuseIPDB | `TAMENG_ABUSEIPDB_KEY` | 30 a minute, 900 a day |
| VirusTotal | `TAMENG_VIRUSTOTAL_KEY` | 4 a minute, 450 a day |

These services learn what you ask. That is why nothing is asked automatically, why private addresses are never asked, and why the feature can be switched off under **Settings**. Answers are kept, so a repeated question costs nothing.

## What was tested

The readers for feeds and services were tested against test servers that answer in the documented format, including errors, limits and damaged answers. **They have not been run with real accounts of these services.** After adding a feed, look at the number of entries and at the first of them.
