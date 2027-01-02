# Response

What happens after an attack was found. The order is always the same: a rule raises an alert, the alert belongs to an incident, and a policy or a person decides on a measure.

## Measures

<!-- begin measures, written by make docs -->

| Measure | What happens | Can be undone | Without a person |
|---|---|---|---|
| Block an address (`block_ip`) | Puts the address on the list that gateways, firewalls, reverse proxies and agents fetch. | yes | yes |
| Block a network (`block_network`) | The same for a whole network. | yes | no |
| Suspend an account (`suspend_user`) | Puts the account on the list that applications fetch. They have to refuse it themselves. | yes | no |
| End a session (`revoke_session`) | Puts a session on the list that applications fetch. They have to end it themselves. | no | no |
| Lock a user on a machine (`lock_user`) | The agent locks the user of the operating system and ends its sessions. | yes | no |
| Stop a process (`kill_process`) | The agent stops a process, if number, program and start time still fit. | no | no |
| Isolate a machine (`isolate_host`) | The agent allows connections to the Tameng server only. | yes | no |
| Put a file into quarantine (`quarantine_file`) | The agent moves a file away that it has found to be malicious, if its content is still the same. | yes | no |
| Call a webhook (`webhook`) | Sends the incident to a channel of the kind webhook, for anything else that should happen. | no | yes |

<!-- end measures -->

Each measure has a reason, a person or policy that asked for it, a person who approved it, a result, and usually an end. All of this is in the incident. What people do, such as proposing, approving, rejecting and undoing, is also in the audit log. A proposal that nobody decides on ends after a day.

Who may do what:

| Role | |
|---|---|
| *analyst* | Propose a measure |
| *responder* | Approve, reject and undo measures, carry out one at once (without a second person), protect targets under **Never block**, and pause the automatic measures |
| *admin* | Also make and change policies and channels. Only an administrator may ask for a measure without an end; everybody else chooses a time, at most a year |

An agent carries out a measure only for its own machine, and only what its `allow` permits. Nothing prevents a responder from approving a measure that they proposed themselves. If a second person has to decide, give the people who propose only the role *analyst*.

## Policies

A policy says: for alerts of these rules, from this severity and confidence on, do this for so long.

| Mode | What happens |
|---|---|
| `propose` | The measure waits under **Response** until somebody with the role *responder* approves it |
| `automatic` | It is carried out at once, within the limits below |

A policy has these parts. The rules are identifiers with `*` at the end allowed; none means all. The lowest severity and confidence, the measure, how long it lasts (from a minute to seven days, for measures that end), and how many it may carry out in an hour (1 to 1,000). A policy for the measure *webhook* also names the channel. A policy can block an address, suspend an account, lock a user, isolate a machine or call a webhook. The other measures act on a network, a session, a process or a file, which an alert does not name, so a person asks for them. Where a safeguard stops an automatic policy, the measure becomes a proposal with the reason. Where a safeguard stops even a proposal, it is listed as *refused* with the reason.

For each incident and target there is one measure: when somebody has rejected or undone it, the policy does not ask again for the same incident. After a block has run out, only an alert that is newer than its end leads to another.

One policy comes along: *Propose to block attackers*. It proposes to block an address for an hour when an incident is high or critical and at least 60% sure, at most 100 an hour. Look at its proposals for a week or two: every one that you would have refused is a reason not to make it automatic yet.

**Pause automatic measures** on the Response page stops all policies at once, for example during maintenance. Everything else goes on.

## Limits that no policy can lift

For every measure, also one that a person asks for:

- Never the own network (private, loopback, link-local and unrouted addresses), `protected_networks` or something on the list under **Response, Never block**. That list takes addresses and networks no larger than `/8` (IPv6: `/16`), users and machines
- Never the server itself, an agent, or an address from which somebody has used the dashboard within the last day (a session that was used, or a sign-in in the audit log, which stays after a sign-out)
- Never `root`, `Administrator` or `SYSTEM` for locking a user
- On a machine only what its agent allows
- A network of manual blocks is at most a `/16` (IPv6: `/32`), and a measure lasts a year at most

For measures without a person, also:

- Only blocking one address, or calling a webhook
- Severity medium or higher, and a confidence of at least 0.75
- 24 hours at most, and at most as many in an hour as the policy says
- Evidence from a rule with a confidence of at least 0.6 that is not threat intelligence
- A complete connection from this address, such as a login or a web request. The sender of a single packet can be forged, so a port scan only leads to a proposal
- Not if three or more different users have logged in from the address within a day, because then many people share it

When a limit stops a policy, the incident says which one.

## Taking something back

**Undo** ends a measure before its time. If another person or policy has asked for the same, it stays until that one ends too. Stopping a process, ending a session and calling a webhook cannot be undone.

Whoever adds something under **Never block** also frees it: every measure that hits it at that moment is taken back.

## What an agent may do

An agent carries out only what `allow` in its own configuration names. The default is nothing.

| `allow` | On the machine | Back again |
|---|---|---|
| `block_ip` | An own table of nftables, `inet tameng_agent`. Other tables are not touched | By itself at the end, or by hand |
| `lock_user` | Locks the password and lets the account expire, which also stops keys; ends the sessions | **Undo** |
| `kill_process` | Ends a process if number, start time and program still fit | Not possible |
| `isolate_host` | Allows connections to the Tameng server only | **Undo**. Stays after a restart of the machine and of the agent |
| `quarantine_file` | Moves a file that the agent found to be malicious into its data directory, where it cannot run, if the checksum still fits. Files of the system itself are refused | **Undo** puts it back with its rights and owner |

These work on Linux. On Windows and macOS an agent only watches.

Before a machine is isolated for good, the agent tries to reach the server through the isolation. If that fails three times, it takes the isolation back and reports the measure as failed, so that no machine is cut off without a way back. An agent that reaches the server through a proxy leaves only the proxy open: an attacker can still use it for whatever it allows, and the result of the measure says so.

After a restart without the server, the agent uses the last address at which it reached the server. If the server has moved meanwhile, restart the machine once the server is up. If the server is gone, a machine is freed by hand: stop the agent, run `nft delete table inet tameng_agent`, remove `isolated.json` from the data directory of the agent, and start the agent again. When the agent stops, its table with blocks stays until the next start of the agent or the machine.

## Tell others

Channels are under **Settings, Notifications**: a webhook with JSON, or `slack` for everything that understands its format (Mattermost, Discord with `/slack`). Administrators make them. Each channel has the lowest severity it wants to hear about. The address and the secret of a channel are stored encrypted.

A message is sent once to each channel when an incident is opened, becomes more serious, or goes on after it was closed as an attack. It contains the title of the rule with the highest severity, the severity, the confidence, the risk, the tactics and techniques of ATT&CK, the first and last time, and a link, but no address and no user. A webhook receives this as JSON:

An invented example:

```json
{"event": "opened", "incident": 7, "title": "SSH brute force", "severity": "high", "confidence": 0.9, "risk": 72,
 "tactics": ["credential-access"], "techniques": ["t1110"], "first": "2026-12-27T08:03:12Z", "last": "2026-12-27T08:05:00Z",
 "link": "https://soc.example.com:8443/#/incidents/7"}
```

`event` is `opened`, `raised` or `reopened`. The link is there when `public_url` is set. A `slack` channel gets one line of text with the same: severity, title, incident, risk and the link.

A webhook with a secret is signed. Check it before you trust a message:

```
X-Tameng-Timestamp: 1767000000
X-Tameng-Signature: sha256=<hex of HMAC-SHA256(secret, timestamp + "." + body)>
```

A message that cannot be delivered is tried up to nine times over about 40 minutes, with pauses that double from 10 seconds. A message that has waited a day is not sent any more. The measure *Call a webhook* sends the same message with the number of the measure and `requested_by`, which is `person` or `policy`, and is tried up to five times. Done by hand and without an incident, it sends the reason and the target as they were typed. **Send a test** sends a message that says it is a test.

When the platform itself stops working (the database, storing, the queue or the processing), all channels are told directly, without the queue: up to six tries over about half an hour. Other problems of the platform arrive as ordinary events and alerts, and a warning only after it has lasted ten minutes.

## After an incident

Choose a result when you close it: *Attack*, *False positive* or *Correct, but harmless*. These results are the only source of the false-positive rate that each rule shows, counted over the last 30 days, so a rule without results shows none.

### Exceptions

If a rule is right in general but wrong for one thing, add an exception from the alert: this rule, this value of a field, with a reason and an end. It affects nothing else, and it is listed with the rule. An exception names one to ten fields that must all fit, with a reason of up to 500 characters; it ends after at most ten years, or never. One that would fit nearly everything, such as `*` or a network larger than a `/8`, is refused. Analysts and above may make and remove them, and each is in the audit log.
