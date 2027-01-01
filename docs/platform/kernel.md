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

The events of the first seven rows have `log.product` `tameng` and `log.service` `kernel`, which is what the rules for the kernel look at. Started programs and connections look like those of any other source. A module that the kernel reports has `kernel.module.name` and `kernel.module.taints` (`proprietary`, `forced`, `out-of-tree`, `unsigned`); a program in the kernel has `kernel.program.name`.

The same command with the same parent is reported ten times in ten minutes, then no more until the ten minutes are over. The same target of a user is reported once in ten minutes. Connections to the machine itself (loopback) are left out; those to other machines on the same network are not.

## What it needs

- Linux 5.8 or newer on amd64 or arm64, with `CONFIG_DEBUG_INFO_BTF`. Debian 11, Ubuntu 20.10, RHEL 9 and everything after them have it
- The capabilities CAP_BPF and CAP_PERFMON. The [unit for systemd](../../deploy/systemd/tameng-agent.service), Compose and Kubernetes files give them to the agent
- In a container: the processes of the machine (`pid: host`, `hostPID: true`)

Where something of this is missing, the agent says so in its log and looks at `/proc` every two seconds instead. `"kernel": false` turns the sensor off, and `"processes": false` turns off the sensor and the look at `/proc`.

Only the program that watches the start of programs is needed. The four others (connections, access to the memory of others, programs in the kernel, modules) are loaded one by one. If this kernel refuses one of them, the log says `this kernel reports only a part` and names it, and the rest goes on.

If more happens than the agent can read, the kernel counts what did not fit. The agent then looks at `/proc` for what it may have missed, and the number is in its counters as `kernel_events_lost`.

## On other systems

Only Linux on amd64 and arm64 has the sensor. The agent looks at programs and connections only where it finds `/proc`, so it does neither on Windows nor on macOS, whatever `processes` and `connections` say. On Windows it reads the event log instead, with Sysmon for programs and connections (install it, see [configuration](configuration.md)). On macOS it watches logs, files and the setup of the machine. On Linux without the sensor, programs that end within a second are missed unless [auditd](../../deploy/auditd/tameng.rules) writes them.

## What it stores

The command line of every program is stored with the event, together with the user, the checksum of the file and the container. The kernel hands over the first 511 bytes of it. The server masks passwords, tokens and keys in them. It cannot recognise names of people, customers or free text, so check what your users put on command lines before you keep these events for long. See [Personal data](security.md#personal-data).

## Licence

The kernel lends some of its functions only to programs under a licence that fits its own. So the one file with these programs, [`programs.go`](../../internal/soc/kernel/programs.go), can be used under Apache-2.0 or GPL-2.0, as you like. Everything else is under Apache-2.0 only.
