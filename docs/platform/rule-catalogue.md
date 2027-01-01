# Rule catalogue

The rules that come with Tameng. Their text, with the tests and the advice for each alert, is on the dashboard under **Detection rules** and in [`internal/soc/rules`](../../internal/soc/rules). The [guide](rules.md) explains how to write your own.

Confidence is the estimate of the author, not a measured rate. The dashboard shows the share of false positives that your own results give for each rule. Severity is the `level` of the rule. The harmless causes that the author knows of are in the `falsepositives` of each rule, which the dashboard shows next to every alert.

Rules that only select events for other rules, such as a failed login, are counted in the first line below but not listed. They are in the same files and never alert by themselves.

<!-- begin rules, written by make docs -->

140 rules raise alerts and carry 315 tests. 44 more only select events for them. Together they touch 105 techniques of ATT&CK 20.2. That a technique is touched does not mean that every way of carrying it out is noticed: each rule says what it looks for.

## Any machine

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `crypto-miner` | **Crypto miner.** The command line or the network connection of a program that mines cryptocurrency. | high | 0.90 | T1496.001 |
| `privileged-group-member` | **Member added to a group with full rights.** Somebody was added to a group whose members can become administrators. | medium | 0.60 | T1098.007 |

## Attack

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `attack-tool-started` | **Attack tool on a machine of your own.** A program for scanning, guessing passwords or exploiting was started here. On a server it has no business. The list only knows common names; other rules look at what is done. | high | 0.70 | T1046, T1110 |

## Cloud (AWS)

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `aws-function-harvest` | **Settings of many functions are read.** One account read the settings of six or more different functions within ten minutes. The environment variables of a function often hold keys and passwords. | medium | 0.45 | T1552 |
| `aws-image-pull-burst` | **Images of many repositories are pulled.** One account pulled images from five or more different repositories within ten minutes. Images hold code and often secrets in their layers. | medium | 0.45 | T1530 |
| `aws-logging-changed` | **Logging of an AWS account was changed.** The settings of a CloudTrail trail were changed, but it still sees the calls that change something. Log files that go to another bucket are missing elsewhere. | medium | 0.50 | T1685.002 |
| `aws-logging-stopped` | **Logging of an AWS account was stopped.** CloudTrail, GuardDuty, Config or flow logs were stopped or deleted, or a trail was changed so that it no longer sees everything. | critical | 0.75 | T1685.002 |
| `aws-open-to-world` | **Access opened to the whole internet.** A security group, a bucket or another resource was opened for everybody. | medium | 0.60 | T1686.001, T1537 |
| `aws-permission-probing` | **Account in AWS tries out what it may do.** Many different calls of one account were refused within a few minutes. Somebody who has found a key does this to see what it is good for. | high | 0.75 | T1580, T1069.003 |
| `aws-persistence` | **New access key or rights in an AWS account.** An access key, a login or a policy with all rights was created for a user. | medium | 0.50 | T1098.001, T1098.003 |
| `aws-root-login` | **Login as root of an AWS account.** Somebody logged in with the root user, which has every right and should be locked away. | high | 0.75 | T1078.004 |
| `aws-secrets-read` | **Many secrets of an AWS account are read.** One account read eight or more different secrets within ten minutes. An application reads its own few; somebody who has found a key reads all of them. | medium | 0.50 | T1555.006 |

## Cloud (Azure)

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `azure-key-harvest` | **Keys of many resources are read in Azure.** One account read the keys of five or more different resources within ten minutes. The keys go on working after the account is locked. | high | 0.60 | T1555.006 |
| `azure-logging-impaired` | **Logging in Azure was switched off.** The settings that send the logs of Azure elsewhere, or the alerts, were deleted. What is not logged cannot be investigated. | high | 0.65 | T1685.002 |
| `azure-role-assigned` | **Rights given in Azure.** Somebody was given a role in Azure, or took the rights of a global administrator over all subscriptions. | medium | 0.45 | T1098.003 |

## Cloud (Google Cloud)

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `gcp-disk-swap` | **Disk was attached to a machine and taken off again.** A disk was attached to a machine and detached within ten minutes. Long enough to read selected files from it, short enough to leave little behind. | medium | 0.40 | T1578 |
| `gcp-logging-impaired` | **Logging of a Google Cloud project was changed.** A sink that carries the audit log elsewhere was deleted or changed, or an exclusion that hides entries was made. What is not logged cannot be investigated. | high | 0.65 | T1685.002 |
| `gcp-open-to-world` | **Access in Google Cloud opened to the whole internet.** A firewall rule lets the whole internet in, or a resource was opened to everybody. | medium | 0.60 | T1686.001, T1537 |
| `gcp-permission-probing` | **Account in Google Cloud tries out what it may do.** Many different calls of one account were refused within a few minutes. Somebody who has found a key does this to see what it is good for. | high | 0.75 | T1580, T1069.003 |
| `gcp-secret-read-burst` | **Many secrets of a Google Cloud project are read.** One account read eight or more different secrets within ten minutes. An application reads its own few; somebody who has found a key reads all of them. | medium | 0.50 | T1555.006 |
| `gcp-service-account-key` | **New key for a service account in Google Cloud.** A key that never expires was made for a service account, or one that somebody made elsewhere was uploaded. It is the usual way back in. | medium | 0.50 | T1098.001 |
| `gcp-short-lived-machine` | **Machine in Google Cloud lived for a few minutes.** A machine was created and deleted again within twenty minutes. Somebody who has got in tries out what the account may do, and leaves no machine behind. | medium | 0.40 | T1578.002, T1578.003 |
| `gcp-token-minting` | **Tokens of many service accounts are made from one address.** One address asked for tokens of five or more different service accounts within ten minutes. Somebody who holds a key that may impersonate accounts tries them all. | high | 0.70 | T1528, T1078.004 |

## Containers

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `docker-exec-shell` | **Shell opened in a container.** Somebody started a shell in a running container with docker exec. | low | 0.45 | T1609 |
| `falco-alert` | **Alert of Falco.** Falco reported something inside a container that it considers serious. | medium | 0.60 | T1610 |

## Database

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `database-destroyed` | **Database is emptied.** A table or database was dropped or emptied by a statement in the log. | medium | 0.45 | T1485 |
| `database-injection-errors` | **Database reports many malformed statements.** The database refused many statements within a few minutes because they were not valid SQL. That is the trace of somebody who is trying SQL injection. | high | 0.65 | T1190 |
| `database-os-access` | **Database runs programs or reads files.** A statement makes the database server run a program or read and write files of the system. | high | 0.80 | T1059, T1190, T1505.001 |

## GitHub

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `github-mass-clone` | **Many repositories are downloaded.** One account downloaded twenty or more different repositories within ten minutes. That is what somebody does with a stolen token. | high | 0.65 | T1213.003 |
| `github-new-access` | **New way into the repositories.** A key, a token, an app or a machine that runs workflows was added. Each of them gives access that outlives the login of whoever added it. | medium | 0.45 | T1098.001 |
| `github-protection-off` | **Protection of a repository was switched off.** The rules for a branch, the search for secrets or the second factor for everybody were switched off. It opens the way for a change that nobody reviews. | high | 0.60 | T1685 |
| `github-repo-public` | **Repository became public.** A repository that was private can now be read by everybody, with its whole history. | high | 0.60 | T1567.001 |

## Keycloak

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `keycloak-admin-outside` | **Administrator of Keycloak logged in from outside.** The admin console or the admin command line logged in from an address that is not private. Keycloak advises to reach the administration only from inside. | medium | 0.50 | T1078, T1133 |
| `keycloak-admin-reached` | **Keycloak administration reached from outside.** The admin console, the admin API or the master realm answered somebody at an address that is not private. Keycloak advises to reach them only from inside. | medium | 0.45 | T1190, T1133 |
| `keycloak-client-registered` | **Client registered in Keycloak without an administrator.** A client was registered through the registration service of Keycloak. Open registration has been the way into several privilege escalations through policies and mappers. | medium | 0.45 | T1136 |
| `keycloak-log-forged` | **Keycloak event with forged text.** A line of the Keycloak events has a field twice, or text of a visitor that ends the part that Keycloak wrote. Somebody who controls a value, such as the client id, wants to put a wrong address or user into the log. | medium | 0.70 | T1070 |
| `keycloak-realm-admin-given` | **Realm administrator given in Keycloak.** The role realm-admin was given to a user or a client. Whoever has it controls the whole realm. It is only seen when the representation is stored with the admin events. | high | 0.70 | T1098 |
| `keycloak-redirect-trick` | **Keycloak redirect address with a trick.** The login or logout of Keycloak was asked to send the visitor to an address with a user part in front of the host, a backslash, or the scheme javascript or data. Such addresses try to get past the check of redirect addresses, to steal a code or a token. | medium | 0.70 | T1190, T1528 |
| `keycloak-reset-flood` | **Password resets requested for many accounts in Keycloak.** One address asked for a password reset of five or more different accounts within ten minutes, for names that exist or for names that do not. It looks for accounts to take over, or for names that exist. | high | 0.65 | T1110, T1078 |
| `keycloak-rights-given` | **Rights given in Keycloak.** A role was given to a user or a client in Keycloak. | medium | 0.35 | T1098 |
| `keycloak-takeover` | **Account taken over in Keycloak.** The password of an account was reset and then its second factor was removed, within half an hour. That is what somebody does who has taken over an account and wants to keep it. | high | 0.60 | T1098, T1556.006 |

## Kubernetes

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `kubernetes-anonymous` | **Anonymous access to the Kubernetes API.** Somebody without an account got an answer from the API, other than for health and version. | high | 0.85 | T1190, T1613 |
| `kubernetes-cluster-admin` | **Somebody became administrator of the cluster.** A role with all rights was given to an account. | high | 0.70 | T1098.006 |
| `kubernetes-exec` | **Command run inside a pod.** Somebody opened a shell or ran a command in a running pod through the Kubernetes API. | medium | 0.50 | T1609 |
| `kubernetes-privileged-pod` | **Pod that can take over its machine.** A pod was created that is privileged, shares the processes or the network of the machine, or mounts its file system. | high | 0.75 | T1611, T1610 |
| `kubernetes-secrets-read` | **Many secrets of a cluster are read.** One account read many different secrets within a few minutes. | high | 0.65 | T1552.007 |

## Linux

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `linux-credential-files` | **Reading of password hashes and keys.** A command line that opens the files with password hashes, private keys or cloud credentials. | high | 0.65 | T1003.008, T1552.001, T1552.004 |
| `linux-discovery-burst` | **Somebody gets to know a machine.** Within a few minutes, one user started eight or more different programs that describe the machine, its users and its network. A person who administers a machine knows it. Intruders and programs that attack by themselves have to find out where they are, whatever tool they use. | medium | 0.60 | T1082, T1033, T1057, T1049, T1016 |
| `linux-download-and-run` | **Program is downloaded and run at once.** A script is fetched from the network and passed to a shell without anybody looking at it. | high | 0.75 | T1059.004, T1105 |
| `linux-kernel-module` | **Unknown kernel module.** The kernel loaded a module that does not belong to the distribution. | medium | 0.55 | T1547.006 |
| `linux-ld-preload` | **Library that is loaded into every program.** /etc/ld.so.preload was created or changed. Rootkits use it to hide in every program. | high | 0.85 | T1574.006, T1014 |
| `linux-logs-tampered` | **Logs were stopped or removed.** Logging was stopped, or log files and the history of commands were deleted. | medium | 0.75 | T1685.006, T1070.003, T1685 |
| `linux-persistence-file` | **Key or start file that opens a way back in.** A file was changed that is run or trusted at every start or login. | medium | 0.45 | T1098.004, T1053.003, T1543.002, T1546.004, T1574.006 |
| `linux-privilege-search` | **Search for ways to become root.** Commands that are run after a break-in to find a way to more rights. | medium | 0.75 | T1083, T1548.001, T1068 |
| `linux-promiscuous` | **Network card listens to all traffic.** An interface was switched to promiscuous mode, as it is needed to record the traffic of others. | low | 0.40 | T1040 |
| `linux-reverse-shell` | **Shell that is connected to the network.** A command line that hands a shell to another machine, as the usual collections of reverse shells contain it. | critical | 0.95 | T1059.004, T1071 |
| `linux-run-from-tmp` | **Program started from a directory that everybody can write to.** A program was started from /tmp, /var/tmp or /dev/shm, where attackers put their tools because it needs no permission. | medium | 0.55 | T1059, T1036.005 |
| `linux-service-account-sudo` | **Service account uses sudo.** The account of a web server or database started something as root. These accounts should never need that. | high | 0.70 | T1548.003 |
| `linux-service-spawns-shell` | **Shell started by a web server or database.** A web server, application server or database started a shell. That is what a web shell or an injected command looks like from the inside. | high | 0.60 | T1059.004, T1505.003 |
| `linux-sudo-refused` | **Repeated refusals of sudo or su.** An account tried several times to get root rights that it does not have. | medium | 0.70 | T1548.003 |
| `linux-sudo-shell-escape` | **Known way from sudo to a root shell.** A harmless program was started with sudo in a way that opens a root shell, as GTFOBins describes it. | high | 0.85 | T1548.003 |
| `linux-uid-zero` | **Second user with the rights of root.** A user with the number 0 was created. It has all rights of root under another name. | critical | 0.95 | T1136.001, T1078.003 |
| `linux-user-created` | **New user.** A user was created on a machine. | low | 0.50 | T1136.001 |
| `linux-webshell-file` | **Script in a directory of a web server.** A script file appeared in a directory for uploads, or anywhere below a web root while nobody was deploying. | medium | 0.50 | T1505.003 |

## Login services

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `identity-weakened` | **Second factor or rights changed in the login service.** In Okta or Google Workspace, a second factor was removed, a policy was switched off, or somebody became administrator. | high | 0.50 | T1098.003 |

## Logins

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `login-brute-force` | **Password guessing on one account.** Many failed logins on one account from one address, whatever the service. | medium | 0.80 | T1110.001 |
| `login-distributed` | **One account attacked from many addresses.** Many addresses failed to log in to the same account. The account is a target, or somebody uses a botnet against it. | medium | 0.70 | T1110 |
| `login-distributed-success` | **Account under attack was used from a new address.** While many addresses tried to log in to an account, somebody succeeded from an address that the account had never used before. | high | 0.60 | T1110, T1078 |
| `login-fanout` | **One account enters many machines within minutes.** The same account logged in to eight or more machines from one address within ten minutes. With a stolen key or password, an intruder or a program tries it everywhere at once. | medium | 0.60 | T1021 |
| `login-guessed` | **Login succeeded after many failures.** An address that had failed again and again has now logged in. The password was probably guessed. | critical | 0.85 | T1110, T1078 |
| `login-guessed-account` | **Guessed password of one account worked.** After many failures on one account, the same address logged in to it. This covers every service, such as Windows, remote desktops and databases. | high | 0.75 | T1110.001, T1078 |
| `login-guessed-slowly` | **Login succeeded after slow guessing.** An address that had failed over SSH all day, slowly enough to stay below other limits, has now logged in. | high | 0.75 | T1110.001, T1078 |
| `login-new-country` | **Login from a country that is new for the user.** The user has logged in from other countries so far. This needs a file with the countries of addresses. | medium | 0.45 | T1078 |
| `login-spraying` | **Password spraying.** One address tried a few passwords on many different accounts, which avoids locking any of them. | high | 0.85 | T1110.003 |
| `login-spraying-success` | **Sprayed password worked.** After trying many accounts, the address logged in to one of them. | critical | 0.80 | T1110.003, T1078 |
| `login-two-countries` | **Login from two countries within an hour.** The same account logged in from two countries faster than anybody can travel. | medium | 0.50 | T1078 |
| `ssh-attempts-aborted` | **SSH logins broken off again and again.** One address began to log in over SSH many times and never got in. Servers that allow only keys do not write failed passwords, so this is how a brute force looks there. | low | 0.75 | T1110 |
| `ssh-brute-force` | **SSH brute force.** One address failed to log in over SSH many times within a few minutes. | medium | 0.85 | T1110.001 |
| `ssh-brute-force-slow` | **Slow SSH brute force.** One address keeps failing to log in over SSH, slowly enough to stay below limits for a few minutes. | medium | 0.70 | T1110.001 |
| `ssh-root-password` | **Login as root over SSH with a password.** Somebody logged in directly as root with a password. That works only when the server allows both, and leaves no trace of who it was. | low | 0.60 | T1078.003, T1021.004 |

## Malware

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `malware-file` | **Malicious file.** A file lies on a machine that a rule of the agent takes for malware, such as a web shell. With malware.prevent it was also kept from starting. | high | 0.80 | T1505.003 |
| `malware-started` | **Malware is running.** A program was started that a rule of the agent takes for malware. The rule and what it means are in the event. | critical | 0.85 | T1204.002 |
| `malware-suspicious` | **File that somebody should look at.** A rule of the agent found something that attackers use and administrators too, such as a tool for tunnels or a packed program. | medium | 0.50 | T1572 |

## Network

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `network-dns-tunnel` | **Data hidden in DNS requests.** One machine asked for very many different long names, as programs do that carry data through DNS. | high | 0.70 | T1071.004, T1048.003 |
| `network-ids-alert` | **Alert of a network sensor.** Suricata or Zeek reported something that it considers serious. | medium | 0.55 | T1190 |
| `network-large-upload` | **Large amount of data to the outside.** One connection carried more than 500 MB from the inside to the internet. | medium | 0.45 | T1048, T1567 |
| `network-new-outbound-port` | **Server contacts a port on the internet that is new for it.** The machine has never used this port to the outside while Tameng was learning. | low | 0.35 | T1571, T1048 |
| `network-port-scan` | **Port scan.** One address tried many different ports of a machine within a short time. | medium | 0.85 | T1595.001, T1046 |
| `network-suspicious-port` | **Connection to a port that is used by attack tools.** A machine inside connected to a port on the internet that is the usual one of remote control tools. | medium | 0.55 | T1571 |
| `network-sweep` | **Scan for one service on many machines.** One address tried the same port on many machines. | medium | 0.80 | T1595.001, T1018 |

## Reported by the kernel

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `kernel-attached-to-service` | **Process takes hold of a service.** A process can read and change the memory of a service that handles logins or requests. Passwords are read this way, and code is put into other programs. | high | 0.75 | T1003.007, T1055 |
| `kernel-module-foreign` | **Foreign module in the kernel.** A module was loaded that does not belong to this kernel or has no valid signature, and not in the usual way. Rootkits come like this. | high | 0.75 | T1547.006, T1014 |
| `kernel-program-foreign` | **Unknown program was loaded into the kernel.** A process has loaded a program into the kernel (eBPF) that is not known for it. Sensors and tools for networks do so, and newer rootkits. | medium | 0.45 | T1014 |
| `kernel-program-without-file` | **Program that exists only in memory.** A program was started that was never in a directory. Attackers do this so that nothing is left to find. | high | 0.75 | T1620 |
| `kernel-root-gained` | **Process has become root through a hole.** A process of an ordinary user runs as root all at once, without a setuid program such as sudo and without the capability for it. That is what a successful attack on the kernel looks like. | critical | 0.90 | T1068 |
| `kernel-shell-connects` | **Shell opens a connection by itself.** A shell has opened a connection without a program such as curl. Scripts that wait for a database do so, and so do attackers when there is no other tool. | medium | 0.50 | T1059.004 |
| `kernel-shell-on-connection` | **Shell takes its commands from the network.** The standard input of a shell is a connection to another machine. Somebody there types commands here (reverse shell or bind shell). | critical | 0.90 | T1059.004, T1095 |

## Sequences over several sources

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `chain-break-in` | **Break-in from the first scan to the login.** The same address scanned, tried passwords and then logged in. | critical | 0.95 | T1595, T1110, T1078 |
| `chain-break-in-host` | **Break-in followed by traces on the machine.** After a guessed login, the machine shows what intruders do next. | critical | 0.95 | T1078, T1059, T1110 |
| `chain-scan-logins` | **Scan followed by an attack on logins.** The same address first looked around and then tried passwords. | high | 0.90 | T1595, T1110 |
| `chain-web-to-host` | **Attack on a website followed by traces on the server.** A machine that serves a website was attacked over HTTP, and shortly after it shows what intruders do. | critical | 0.75 | T1190, T1059 |

## Setup of machines

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `host-exposed` | **Machine is open to everybody.** Something is set up so that anybody who reaches the machine, or anybody on it, can take it over. An account without a password, a second root, readable password hashes, or Docker without a lock. | high | 0.75 | T1078.003 |
| `host-weakened` | **Protection of a machine was taken away.** A setting that was safe before is not any more, for example the rights of a file, the login over SSH or a protection of the kernel. Intruders do this to stay, and administrators by mistake. | high | 0.65 | T1685 |
| `package-attack-tool` | **Attack tool was installed as a package.** A program for scanning, guessing passwords or tunnelling was installed from the packages of the distribution. On a server it has no business. | medium | 0.60 | T1046 |
| `package-exploited` | **Installed package has a hole that is exploited in the wild.** A hole of an installed package stands in the catalogue of known exploited vulnerabilities of CISA, so attacks that use it happen. This needs packages.vulnerabilities at the agent, and the catalogue at the server. | high | 0.80 | T1190 |
| `package-vulnerable` | **Installed package has critical holes.** A package on a machine has published holes of the highest severity, and an update closes them. This needs packages.vulnerabilities in the configuration of the agent. | medium | 0.60 | T1190 |

## The platform itself

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `health-agent-lost` | **An agent does not report any more.** An agent has not contacted the server for several minutes. The machine may be off or cut off, or the agent was stopped. | medium | 0.60 | T1685 |
| `health-degraded` | **Detection does not see everything.** Tameng loses events, cannot store them or has run out of room for the memory of its rules. Attacks may go unnoticed until this is solved. | high | 0.90 | T1685 |
| `health-source-silent` | **A source of events has gone silent.** A source that was watched has stopped sending events. Either something is broken, or somebody has switched off logging before doing more. | medium | 0.60 | T1685, T1685.002 |
| `health-warning` | **A part of the platform needs attention.** A log file cannot be read, a source is not understood any more, a feed or a backup fails, a clock is wrong, or something else reduces what Tameng sees. The rest goes on working. | medium | 0.50 | T1685 |

## Threat intelligence

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `intel-attacker` | **Known malicious address attacks.** An address from a feed was also seen attacking here. Two independent observations agree. | high | 0.85 | T1595, T1190 |
| `intel-file` | **File that is known as malware.** The checksum of a file or program is in a list of malware. Unlike an address, a checksum does not change its owner. | critical | 0.90 | T1204.002 |
| `intel-login` | **Login from a known malicious address.** Somebody logged in from an address that a feed calls malicious. | high | 0.60 | T1078 |
| `intel-outbound` | **Successful contact to a known malicious address.** A machine inside contacted something that a feed calls malicious. A feed can be wrong or out of date, so look at the entry and its age before acting. | high | 0.60 | T1071 |

## Web

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `web-attack-answered` | **Attack was answered with success.** Requests with an attack were answered with a page instead of a refusal, and one of them more than once. That does not prove a break-in, but it says where to look first. | high | 0.55 | T1190 |
| `web-enumeration` | **Search for hidden files and directories.** One address asked for many different paths that do not exist or are not allowed. | medium | 0.85 | T1595.003, T1083 |
| `web-known-exploit` | **Exploit for a known vulnerability.** A request has the shape of a published exploit for one certain product. | high | 0.85 | T1190 |
| `web-login-brute-force` | **Login attempts on a website.** One address failed to log in to a website again and again. An access log shows neither the names nor the passwords, so this may be guessing on one account or stolen lists for many. | medium | 0.80 | T1110, T1110.004 |
| `web-login-guessed` | **Login on a website succeeded after many failures.** After many failed attempts the login was answered with success. | high | 0.65 | T1110, T1078 |
| `web-manipulated` | **Manipulated web request.** A request is built to be misread, for example with line breaks for headers, a foreign redirect target or a path that is encoded several times. | low | 0.60 | T1190, T1027 |
| `web-object-enumeration` | **Objects are read one after the other.** One address asked an API for very many different objects within a few minutes, as somebody does who counts through identifiers. | medium | 0.50 | T1530, T1087 |
| `web-rce` | **Attempt to run commands through the web.** A request contains a command, a template expression, a serialised object or a lookup that would run code on the server. | high | 0.85 | T1190, T1059 |
| `web-scanner` | **Known attack tool.** A program for finding or using holes says its name in the request. | low | 0.90 | T1595.002 |
| `web-secret-search` | **Search for files with secrets.** One address asked for several files that usually contain secrets. | medium | 0.85 | T1595.003 |
| `web-secret-served` | **File with secrets was handed out.** A file that usually contains passwords, keys or source code was requested and answered with success. | high | 0.65 | T1552.001, T1190 |
| `web-sqli` | **SQL injection.** A request contains SQL that would change what the database is asked. | medium | 0.85 | T1190 |
| `web-traversal` | **Access to files outside the web directory.** A request tries to read a file of the system or a file with secrets. | medium | 0.85 | T1190, T1552.001 |
| `web-volume` | **Unusual number of requests.** A website received far more requests than is usual at this time of day. | medium | 0.40 | T1498, T1499 |
| `web-xss` | **Cross-site scripting.** A request contains script code that would run in the browser of whoever sees the answer. | medium | 0.80 | T1190, T1059.007 |

## Windows

| Rule | What it notices | Severity | Confidence | ATT&CK |
|---|---|---|---:|---|
| `windows-defender-off` | **Protection was switched off.** The virus protection of Windows was switched off, or got an exception for a whole directory by command. | high | 0.75 | T1685 |
| `windows-kerberoasting` | **Kerberoasting.** One user asked for tickets of many services with an old kind of encryption, whose passwords can be guessed offline. | high | 0.80 | T1558.003 |
| `windows-log-cleared` | **Security log was cleared.** Somebody deleted the Windows event log. There is hardly ever a good reason for it. | high | 0.90 | T1685.005 |
| `windows-lolbin` | **Windows program used to download or run something.** Programs that belong to Windows are used in ways that hide a download or run foreign code. | high | 0.75 | T1218, T1105 |
| `windows-lsass` | **Passwords are read from memory.** A program opened the process that holds the logins, or a command writes its memory to a file. | high | 0.80 | T1003.001 |
| `windows-malware-found` | **Malware found by the virus scanner.** The virus protection of Windows found something. | medium | 0.85 | T1204.002 |
| `windows-office-shell` | **Office program starts a command interpreter.** Word, Excel, Outlook or a PDF reader started a program that runs commands. That is how many attacks by mail begin. | high | 0.85 | T1204.002, T1566.001, T1059 |
| `windows-powershell-encoded` | **Encoded PowerShell command.** PowerShell was started with a command that is hidden in Base64, or with options that hide the window and ignore the policy. | medium | 0.70 | T1059.001, T1027.010 |
| `windows-run-key` | **Program is started at every login.** A value was written into one of the registry keys whose programs start automatically, and it points to an unusual place. | medium | 0.65 | T1547.001 |
| `windows-service-installed` | **New service from an unusual place.** A service was installed whose program lies in a directory for users or temporary files, or is a command line. | high | 0.80 | T1543.003, T1569.002, T1021.002 |
| `windows-shadow-copies` | **Backups are deleted.** Shadow copies or the recovery environment are removed. Ransomware does this right before it starts to encrypt. | critical | 0.90 | T1490 |

<!-- end rules -->
