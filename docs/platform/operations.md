# Operations

## Is it working?

The bar at the top of every page answers one question: can the detection be trusted? **System health** shows why. It is red when something keeps events from being seen or stored, and names the problem in a sentence.

| Watched | When it is reported |
|---|---|
| Database | It does not answer, or storing fails |
| Events of a day | Their file is damaged. New events are still stored, and the damaged file is kept beside it |
| Processing | Events wait and nothing happens for a minute |
| Queue | More than half full; more than 90% is critical. Also when a file of it is damaged |
| Disk | Less than 5% or 2 GB free. Critical below 512 MB, or below 2% when that is also below 2 GB |
| syslog | Messages were lost |
| Records | More than a tenth of the records of one source could not be understood within one to two hours, at least ten |
| Enrichment | Events were stored without threat intelligence and countries |
| Clocks | The times of a source or an agent are wrong. Agents correct the times of their events, other sources cannot |
| Two agents with one name | Their events and measures are mixed up |
| Correlations | Had to forget groups because there were too many |
| Sources and agents | One that should send something is silent |
| Feeds | Three synchronisations in a row failed, or a key is sent without encryption |
| Notifications | Messages to a channel do not arrive |
| Own rules and decoders | They do not work with this version |
| Certificate | Less than two weeks left |
| Backup | The last one failed |
| Automatic response | Somebody has paused it |
| The watching itself | It has not run for two minutes |

What is critical is sent to the channels at once, and a warning when it has lasted for ten minutes. If nothing can be stored or processed, the message goes out directly instead of through the queue.

A silent source also raises an alert, because switching off the log is a step of many attacks.

### From outside

| Address | Meaning |
|---|---|
| `/healthz` | The process answers |
| `/readyz` | The database answers too, and it is not shutting down. For load balancers and Kubernetes |
| `/statusz` | 503 while a problem is critical, so while detection is limited. It does not say which one, because everybody can ask. **For the monitoring that wakes somebody up** |
| `/metrics` | For Prometheus, with an API key of the role *viewer* (or a higher one) or *enforcer* |

```yaml
scrape_configs:
  - job_name: tameng-server
    scheme: https
    authorization: { credentials: <API_KEY> }
    static_configs: [{ targets: ["soc.example.com:8443"] }]
```

[`deploy/prometheus/server-alerts.yml`](../../deploy/prometheus/server-alerts.yml) has alerts, [`deploy/grafana/tameng-server.json`](../../deploy/grafana/tameng-server.json) a dashboard for Grafana.

## Backup and recovery

A backup is a consistent copy of the databases, made while the server works. Set `backup_dir` and `backup_every_hours`, or press **Back up now** on the health page.

**A backup does not contain `master.key`.** Without this key the secrets in it cannot be read. Store it somewhere else, once.

To recover, on the same or a new machine:

```sh
sudo systemctl stop tameng-server
# on a new machine: put master.key back into the data directory, or set TAMENG_SERVER_KEY
sudo -u tameng-server env TAMENG_SERVER_DATA_DIR=/var/lib/tameng-server tameng server restore -config /etc/tameng-server/server.json -replace /backup/tameng/tameng-20261227-080000
sudo systemctl start tameng-server
```

The unit of systemd sets `TAMENG_SERVER_DATA_DIR`. A command that you run by hand needs it too (or `data_dir` in the file), as does `tameng server password`; otherwise it works on the default directory `tameng-data` in the present directory.

The command checks the copy before it changes anything. The present database is moved aside, not deleted; remove it when all is well. If the events of single days are damaged, it names them and stops; `-skip-damaged` recovers everything else.

What is lost: everything since the last backup, except what agents have not delivered yet. What was already in the queue is processed again. Blocks that were made after the backup are gone, and gateways drop them at the next contact. Agents need no new token as long as they joined before the backup.

## Upgrade

1. Read the [changelog](../../CHANGELOG.md).
2. Make a backup.
3. Replace the program and restart: `sudo systemctl restart tameng-server` after the new file is in `/usr/local/bin/`, `docker compose up -d --build` after `git pull`, or the new `newTag` in Kubernetes. The database is brought up to date at the start, and built-in rules are replaced. Own rules, switched-off rules and exceptions stay.
4. Look at **System health**. Own rules and decoders that do not work with the new version are switched off and listed there.

Upgrade the server first and the agents afterwards. To go back, stop the server, restore the backup from step 2 and start the old program: an older version refuses a database that a newer one has changed.

## Common problems

| What you see | Reason and remedy |
|---|---|
| The browser warns about the certificate | The server made it itself. Compare the fingerprint, or use [your own](configuration.md#tls) |
| "unknown host name" | The address in the browser is not the one in `public_url` |
| An agent does not appear | `tameng agent check`, then its log. "certificate" means that the fingerprint is wrong. A token works for a limited time and number of machines |
| A source has events, but nothing is found | Open one under **Events**. If it has only `message`, the format was not recognised: name it in the configuration, or write a [decoder](rules.md#decoders) |
| Records under **Not understood** (the dead letters) | The reason is next to each. After repairing the decoder, choose **Process them again** |
| Times are wrong by hours | Old syslog has no time zone, so the time zone of the agent or the server counts. Use RFC 5424 or the journal |
| Too many alerts of one rule | Look at three of them. If they are harmless for a reason, add an [exception](response.md#exceptions). Switching the rule off is the last choice: it raises no alerts then, but rules for whole attacks that are still on go on counting what it finds |
| "database or disk is full" | Shorten the time that events are kept under **Settings**, then restart. Events free their room at once, because each day is a file. `tameng.db` does not become smaller, but uses the free room again |
| "somebody has changed this in the meantime" | The form was opened before somebody else saved. Close it, look at the present state and change it again |
| The queue grows | **System health** shows the rate. If the processors are busy, look for a source that should not send so much. If not, the disk is slow |
| A block has no effect | Look when the gateway or firewall last asked for the list: **Settings, API keys**, last used. For an agent, `block_ip` has to be in its `allow` |
| An isolated machine must be freed without the server | Stop the agent, run `nft delete table inet tameng_agent`, remove `isolated.json` from the data directory of the agent, and start it again |
| Somebody has lost the second factor | An administrator removes it under **Settings, People** |
| The only administrator has lost the password | Stop the server, `tameng server password -config FILE admin`, start it. This also removes the second factor and is written to the audit log |

## Regular work

| | |
|---|---|
| Every day | Open incidents by risk, proposals that wait |
| Every week | Rules with the most false positives, silent sources, new machines without an importance |
| Every month | A recovery on another machine, people and keys that are no longer needed, exceptions without an end |
