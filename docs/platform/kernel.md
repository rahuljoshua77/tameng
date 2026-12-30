# What the kernel reports

On Linux the agent lets the kernel tell it about every program that starts and every connection that is opened. Nothing is too short to be seen, and nothing has to be installed: no driver, no compiler, no other sensor. For this the agent loads five small programs (eBPF) into the kernel, which read, report and change nothing. They leave the kernel when the agent ends.

## What it finds

| Event | What has happened | Rule |
|---|---|---|
| `root-gained` | A process of an ordinary user is root all at once, without a setuid program such as `sudo` and without the capability for it. That is what an attack on the kernel looks like | `kernel-root-gained` |
| `shell-on-connection` | A shell takes its commands from a connection to another machine | `kernel-shell-on-connection` |
| `shell-connects` | A shell opens a connection by itself, as with `/dev/tcp` | `kernel-shell-connects` |
| `program-without-file` | A program was started that exists only in memory | `kernel-program-without-file` |
| `process-attached` | A process can read and change the memory of another one | `kernel-attached-to-service` |
| `kernel-module-loaded` | A module was loaded into the kernel, and whether it is signed and belongs to it | `kernel-module-foreign` |
| `kernel-program-loaded` | A process has loaded an eBPF program | `kernel-program-foreign` |
| `started`, `connection` | Every program with its command line, checksum, user, container and parent; every new target of a connection | All rules for processes and connections, also your own in Sigma |

Each started program also goes to the search for [malware](malware.md).

The same command with the same parent is reported ten times in ten minutes, then no more until the ten minutes are over. The same target of a user is reported once in ten minutes. Connections within the machine are left out.

## What it needs

- Linux 5.8 or newer on amd64 or arm64, with `CONFIG_DEBUG_INFO_BTF`. Debian 11, Ubuntu 20.10, RHEL 9 and everything after them have it
- The capabilities CAP_BPF and CAP_PERFMON. The [unit for systemd](../../deploy/systemd/tameng-agent.service), Compose and Kubernetes files give them to the agent
- In a container: the processes of the machine (`pid: host`, `hostPID: true`)

Where something of this is missing, the agent says so in its log and looks at `/proc` every few seconds instead. `"kernel": false` turns the sensor off.

If more happens than the agent can read, the kernel counts what did not fit. The agent then looks at `/proc` for what it may have missed, and the number is in its counters as `kernel_events_lost`.

## Licence

The kernel lends some of its functions only to programs under a licence that fits its own. So the one file with these programs, [`programs.go`](../../internal/soc/kernel/programs.go), can be used under Apache-2.0 or GPL-2.0, as you like. Everything else is under Apache-2.0 only.
