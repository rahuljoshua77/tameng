# Dashboard

What the pages show, with pictures of the demonstration (`tameng server run -demo`). Everything on them comes from the interface, which you can [use yourself](api.md).

The bar at the top answers one question on every page: can the detection be trusted? It turns red and names the reason when something keeps events from being seen. It also holds a field to look up an address, a domain or a checksum, the name of the person who is signed in, and a strip with the events and alerts of the last 24 hours; a column of the strip leads to the alerts or events of that time.

The sections on the left are, in this order:

| Group | Pages |
|---|---|
| What happens | Overview, Incidents, Alerts, Attack timeline, Events |
| Three views of the events | Logins, Network, Endpoints |
| What is done about it | Response, Reputation, Threat intelligence |
| What is recognised | Detection rules, ATT&CK coverage |
| The platform | Assets, System health, Audit log, Settings |

These are 17 pages. **Audit log** is shown to administrators only. Buttons for something that the role of the person may not do are not shown; [Security](security.md#who-may-do-what) lists the roles. A page is drawn again every 10 seconds, unless somebody is typing or has selected text.

## Overview

Open incidents, what waits for a decision, who is blocked, how many events arrive and how long it takes to judge them. Below are the most urgent incidents and the state of the detection itself.

![Overview](../images/soc-overview.png)

## Incidents and alerts

An alert is one finding of one rule. An incident joins the alerts that belong together, orders them in time, says why it has this risk, and lists what to do. The measures that fit are one click away, and the evidence links to the original records.

![An incident from the first scan to the login and what followed](../images/soc-incident.png)

**Report** exports it as Markdown or JSON, and writes the export into the audit log. The report holds addresses and user names; share it only with those who need it. **Close** asks for the result, from which each rule gets its rate of false alarms.

## Attack timeline

All alerts of a time, with one lane for each stage of an attack, address, machine or user.

![Alerts over time, one lane for each stage](../images/soc-timeline.png)

## Events

Every record that was received, with filters for each field, a histogram and a live view (**Watch live**). A record shows its original text, from which passwords and keys were removed, and all fields; **Show similar** searches for the same value. **Logins**, **Network** and **Endpoints** show the same events from three sides.

![Logins: successes and failures, whose, from where, on which machines](../images/soc-logins.png)

**Endpoints** lists the machines on which the agent runs, with their state (working, silent, isolated, refused, has a problem), what each of them may do and when it was last heard. Administrators add machines here: **Add a machine** makes a token and shows the two commands for the machine. The page of a machine shows what its agent reports, its alerts and measures, and, if its agent is allowed to, a button to isolate it.

## Response

What waits for a decision, what was done by whom and until when, who is blocked, what must never be blocked, and the policies. The tabs are *Waiting*, *All measures*, *Blocked now*, *Never block* and *Policies*. The button **Pause automatic measures** stops all policies at once.

![Measures with their state, who asked, who decided, and when they end](../images/soc-response.png)

The picture was made after two more policies had been added to the demonstration. A new demonstration has one policy, which only proposes.

## Rules and coverage

**Detection rules** has the tabs *Rules*, *Exceptions* and *Decoders*. Each rule shows its text, tests that run when the page opens, versions, results and the time that it needs. A rule that gets no events of the kind it needs says so, because it cannot find anything. Analysts write and change rules in an editor that checks them, runs their tests and tries them on stored events before they are saved.

![Rules with their method, state, alerts and time](../images/soc-rules.png)

**ATT&CK coverage** shows which techniques have a rule, and which of these rules get no data at the moment.

![Techniques of ATT&CK with rules, without data, and with alerts](../images/soc-coverage.png)

## The other pages

| Page | |
|---|---|
| Reputation | Everything that is known about an address, domain or checksum: own events, incidents, blocks, feeds, and on request the reputation services (role analyst) |
| Threat intelligence | Feeds with their state, a search over all indicators, and the reputation services with their limits |
| Assets | Machines and services with their importance, owner and inventory |
| System health | Tabs *State* (throughput, delays, queue, storage, backups, problems), *Sources* (what delivers events, with the time of silence after which somebody wants to know) and *Not understood* (the records that no decoder understood, the dead letters of the API; analysts) |
| Audit log | Who has changed what, with a check that nothing was altered. Administrators |
| Settings | Tabs *My account* (password and second factor), *People*, *API keys* and *Configuration* (administrators), *Notifications*, and *Storage and defaults* |
