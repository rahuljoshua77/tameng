# Dashboard

What the pages show, with pictures of the demonstration (`tameng server run -demo`). Everything on them comes from the interface, which you can [use yourself](api.md).

The bar at the top answers one question on every page: can the detection be trusted? It turns red and names the reason when something keeps events from being seen.

## Overview

Open incidents, what waits for a decision, who is blocked, how many events arrive and how long it takes to judge them. Below are the most urgent incidents and the state of the detection itself.

![Overview](../images/soc-overview.png)

## Incidents and alerts

An alert is one finding of one rule. An incident joins the alerts that belong together, orders them in time, says why it has this risk, and lists what to do. The measures that fit are one click away, and the evidence links to the original records.

![An incident from the first scan to the login and what followed](../images/soc-incident.png)

**Report** exports it as Markdown or JSON. **Close** asks for the result, from which each rule gets its rate of false alarms.

## Attack timeline

All alerts of a time, with one lane for each stage of an attack, address, machine or user.

![Alerts over time, one lane for each stage](../images/soc-timeline.png)

## Events

Every record that was received, with filters for each field, a histogram and a live view. **Logins**, **Network** and **Endpoints** show the same events from three sides.

![Logins: successes and failures, whose, from where, on which machines](../images/soc-logins.png)

## Response

What waits for a decision, what was done by whom and until when, who is blocked, what must never be blocked, and the policies.

![Measures with their state, who asked, who decided, and when they end](../images/soc-response.png)

## Rules and coverage

Each rule with its text, tests that run when the page opens, versions, results and the time that it needs. A rule that gets no events of the kind it needs says so, because it cannot find anything.

![Rules with their method, state, alerts and time](../images/soc-rules.png)

**ATT&CK coverage** shows which techniques have a rule, and which of these rules get no data at the moment.

![Techniques of ATT&CK with rules, without data, and with alerts](../images/soc-coverage.png)

## The other pages

| Page | |
|---|---|
| Reputation | Everything that is known about an address, domain or checksum: own events, incidents, blocks, feeds, and on request the reputation services |
| Threat intelligence | Feeds with their state, and a search over all indicators |
| Assets | Machines and services with their importance, owner and inventory |
| System health | Throughput, delays, queue, sources, dead letters, backups, problems |
| Audit log | Who has changed what, with a check that nothing was altered |
| Settings | Own account and second factor, people, API keys, notifications, storage, configuration |
