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

Each measure has a reason, a person or policy that asked for it, a person who approved it, a result, and usually an end. All of this is in the incident and in the audit log. A proposal that nobody decides on ends after a day.

## Policies

A policy says: for alerts of these rules, from this severity and confidence on, do this for so long.

| Mode | What happens |
|---|---|
| `propose` | The measure waits under **Response** until somebody with the role *responder* approves it |
| `automatic` | It is carried out at once, within the limits below |

One policy comes along: *Propose to block attackers*. Look at its proposals for a week or two: every one that you would have refused is a reason not to make it automatic yet.

**Pause automatic measures** on the Response page stops all policies at once, for example during maintenance. Everything else goes on.

## Limits that no policy can lift

For every measure, also one that a person asks for:

- Never the own network, `protected_networks` or something on the list under **Response, Never block**
- Never the server itself, an agent, or an address from which somebody has used the dashboard within a day
- Never `root`, `Administrator` or `SYSTEM` for locking a user
- On a machine only what its agent allows

For measures without a person, also:

- Only blocking one address, or calling a webhook
- Severity medium or higher, and a confidence of at least 0.75
- 24 hours at most, and at most as many in an hour as the policy says
- Evidence from a rule with a confidence of at least 0.6 that is not threat intelligence
- A complete connection from this address, such as a login or a web request. The sender of a single packet can be forged, so a port scan only leads to a proposal
- Not if three or more different users have logged in from the address within a day, because then many people share it

When a limit stops a policy, the incident says which one.

## Taking something back

**Undo** ends a measure before its time. If another person or policy has asked for the same, it stays until that one ends too. Stopping a process and calling a webhook cannot be undone.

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

If the server is gone later, a machine is freed by hand: `nft delete table inet tameng_agent`, and remove `isolated.json` from the data directory of the agent. When the agent stops, its table with blocks stays until the next start of the agent or the machine.

## Tell others

Channels are under **Settings, Notifications**: a webhook with JSON, or `slack` for everything that understands its format. A message is sent when an incident is opened or becomes more serious. It contains the title, severity, risk and a link, but no address and no user.

A webhook with a secret is signed. Check it before you trust a message:

```
X-Tameng-Timestamp: 1767000000
X-Tameng-Signature: sha256=<hex of HMAC-SHA256(secret, timestamp + "." + body)>
```

A message that cannot be delivered is tried again for several hours.

## After an incident

Choose a result when you close it: *Attack*, *False positive* or *Correct, but harmless*. These results are the only source of the false-positive rate that each rule shows, so a rule without results shows none.

### Exceptions

If a rule is right in general but wrong for one thing, add an exception from the alert: this rule, this value of a field, with a reason and an end. It affects nothing else, and it is listed with the rule.
