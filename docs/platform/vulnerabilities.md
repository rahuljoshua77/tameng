# Vulnerabilities

Which machines have which holes, and which of them to close today.

## How it works

1. An agent reads the packages of its machine and asks a service with the API of OSV which of them have holes that an update closes.
2. It sends the whole result to the server. What was reported before and is not in it any more counts as closed by an update.
3. The server ranks every hole with two public lists and shows them on the page **Vulnerabilities**.
4. A hole that is exploited raises the alert `package-exploited`, one for each package on each machine. It becomes an incident and reaches your channels like any other.
5. An incident on a machine with an exploited hole gets a higher risk, and says why.

When a hole that your machines already have enters the catalogue of exploited vulnerabilities, the next fetch of the list raises the alert. Nothing has to be scanned again.

## Set it up

On every machine, in the configuration of the [agent](configuration.md#agent):

```json
{"packages": {"watch": true, "vulnerabilities": "https://api.osv.dev"}}
```

**The names and versions of the packages are sent to that service.**

On the server:

```json
{
  "vulnerabilities": {
    "kev_url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "epss_url": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
  }
}
```

Both are whole files, so nobody learns which holes you have. They are fetched at the start and every 12 hours, and again after 15 minutes when that fails.

Without a way to the internet, copy them into `vuln/` of the data directory as `kev.json` and `epss.csv.gz` (or `epss.csv`). They are read at the start and every 12 hours.

Without the lists holes are still collected, and ranked by severity only.

## Priority

| Priority | When |
|---|---|
| Act now | Exploited in the wild, or a chance of at least 50% to be attacked within 30 days with a CVSS score of 7 or more, or with no score |
| Soon | A chance of at least 10%, or a CVSS score of 9 or more |
| Planned | A CVSS score of 4 or more, or no score |
| Low | A CVSS score below 4 |

The chance is the [EPSS](https://www.first.org/epss/) score of FIRST. The catalogue is the [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) of CISA. Within one priority, machines of higher importance come first, then the higher chance, then the higher score. Set the importance on the page **Assets**.

## Accept a risk

An analyst can take a hole off the list of open ones for 1 to 365 days, with a reason. It is written into the audit log. After that time it is open again.

## Export

**Export CSV** on the page, or `GET /api/v1/vulnerabilities/export` with an API key, gives at most 10,000 rows with the same filters as the list. Each export is written into the audit log.

## Limits

- Only Debian, Ubuntu, Alpine, Rocky and Alma, and only programs that came as a package.
- Only holes for which the distribution has an update.
- Windows and macOS are not scanned.
- A report holds at most 5,000 packages and 20,000 holes. A longer one is cut, keeping the most severe, and then nothing is marked as closed.
- A machine that stops reporting keeps its last list. The column of the agent on **Assets** and the problem of a lost agent tell about it.
- A list of holes is a help for an audit, not proof that a system is compliant.
