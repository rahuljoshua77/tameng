# Deploying the platform

## Choose a size

| | Small | Medium |
|---|---|---|
| Events a second, on average | up to 200 | up to 2,000 |
| Processors | 2 | 4 |
| Memory | 2 GB | 4 GB |
| Disk | see below | see below, SSD |

These are recommendations with a margin over what was [measured](performance.md), not limits that were measured on such machines. Start with a real source and look at **System health**.

### How much disk

An event took about 1.35 KB in the [load test](performance.md), including the original line and the index. Multiply:

| Events a second, on average | A day | 30 days |
|---:|---:|---:|
| 10 | 1.2 GB | 35 GB |
| 100 | 12 GB | 350 GB |
| 1,000 | 117 GB | 3.5 TB |

Shorten the time under **Settings** if the disk is smaller. Alerts, incidents and the events that prove them are kept separately and need little. Add twice the size of the queue, and the space for backups if they are on the same disk. The server warns when less than 5% or 2 GB are free. It calls that critical below 512 MB, or below 2 GB if this is less than 2% of the disk.

## Ports

| Port | Setting | Who may reach it |
|---|---|---|
| 8443 | `listen` | People with a browser, agents, gateways and the programs that deliver or read events. Loopback by default |
| your choice, for example 5514 (UDP and TCP) or 6514 (TCP with TLS) | `syslog.udp`, `syslog.tcp` | Only the devices in `syslog.from`. Off unless you set it |

The server answers with HTTPS. Without files it makes a certificate itself and agents check its fingerprint; for a certificate of your own, or a proxy that ends TLS, see [TLS](configuration.md#tls) and [Behind a reverse proxy](#behind-a-reverse-proxy).

An agent listens on no port. Agents and gateways connect to the server, so only that port has to be open to them. The server connects out to the feeds, reputation services and notification channels that you set up on the dashboard.

## systemd

Install the program with [`scripts/install.sh`](../../scripts/install.sh), see [Linux service](../deployment.md#linux-service), or build it with `make build`.

[`deploy/systemd/tameng-server.service`](../../deploy/systemd/tameng-server.service) contains the commands as comments. The server runs as its own user, without capabilities apart from low ports, and can write only to `/var/lib/tameng-server`. A `backup_dir` outside of it needs `ReadWritePaths=` in the unit.

[`deploy/systemd/tameng-agent.service`](../../deploy/systemd/tameng-agent.service) runs as root, because logs, processes of other users and nftables need it, but with most capabilities taken away.

## Docker

```sh
cp .env.example deploy/platform/.env      # uncomment and set TAMENG_SERVER_PUBLIC_URL and TAMENG_SERVER_KEY
docker compose -f deploy/platform/docker-compose.yml up -d --build
docker compose -f deploy/platform/docker-compose.yml logs server | grep -A3 Dashboard
```

[The file](../../deploy/platform/docker-compose.yml) publishes the port on 127.0.0.1 only. Change that when agents on other machines have to reach it. The container has no root, no capabilities and a read-only file system. The profile `agent` also watches the machine that Docker runs on. It does not yet see its packages or files; see [what is still to do](../../README.md#to-do-high-priority).

## Kubernetes

```sh
kubectl create namespace tameng
kubectl -n tameng create secret generic tameng-server \
  --from-literal=TAMENG_SERVER_KEY="$(openssl rand -base64 32)" \
  --from-literal=TAMENG_SERVER_ADMIN_PASSWORD="$(openssl rand -base64 18)"
$EDITOR deploy/kubernetes/server/server.json          # public_url, networks
kubectl apply -k deploy/kubernetes/server -n tameng
kubectl -n tameng port-forward service/tameng-server 8443
```

There is one replica and no more, with a volume. A network policy allows only what is needed. `server.json` puts the backups on the same volume as the data, so copy them elsewhere, or mount a second volume for `backup_dir`. For the nodes, make a token under **Endpoints** that is valid for as many machines as there are nodes:

```sh
kubectl label namespace tameng pod-security.kubernetes.io/enforce=privileged
kubectl -n tameng create secret generic tameng-agent \
  --from-literal=TAMENG_AGENT_TOKEN=<TOKEN> --from-literal=TAMENG_AGENT_FINGERPRINT=<FINGERPRINT>
kubectl apply -k deploy/kubernetes/agent -n tameng
```

The agents read the log of the nodes, important files, processes and the audit log of the API server. They do not yet list the packages of the node or search its files for malware; see [what is still to do](../../README.md#to-do-high-priority). The audit log has to be [switched on](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/) in the API server first; managed clusters deliver it through the log service of the provider, from where it has to be sent to `/api/v1/ingest`.

## Behind a reverse proxy

```nginx
server {
    listen 443 ssl;
    server_name soc.example.com;
    # ssl_certificate and ssl_certificate_key

    location / {
        proxy_pass http://127.0.0.1:8443;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_http_version 1.1;
        proxy_buffering off;            # the live view is a stream
        client_max_body_size 32m;       # deliveries of agents
    }
}
```

Set `tls.off` to `true`, `trusted_proxies` to the address of the proxy and `public_url` to `https://soc.example.com`. A proxy that ends TLS breaks the fingerprint, so agents then need a certificate that the machine trusts. The same holds for [relays in a cloud](../integration.md#what-you-need-first), such as a Lambda or a Cloud Function: they cannot check a fingerprint, and only accept a certificate of a known authority.

## Let others enforce

What the server decides is a list. Gateways and agents fetch it by themselves. For everything else there is a plain list of addresses, for a key with the role *enforcer*:

```sh
curl -sSf -H "Authorization: Bearer <API_KEY>" https://soc.example.com:8443/api/v1/enforce/blocklist
```

Firewalls that support external block lists can read it directly. An application that should end sessions or suspend accounts asks `/api/v1/enforce/decisions` and applies what it finds.

## Several servers

One server cannot take over from another by itself. What this means:

- While the server is down, nothing is detected. Agents, gateways and followed files keep what they have (512 MB for each agent by default) and deliver it afterwards. Gateways keep their blocks.
- UDP syslog is lost during that time. Use TCP, or a relay such as rsyslog with a disk queue.
- A restart takes seconds. A machine that is gone needs the [last backup](operations.md#backup-and-recovery).
- Departments or sites that must be independent get a server each.

If you need uninterrupted detection over several machines, use a product that was built for clusters, such as Wazuh with OpenSearch.

## Upgrade and remove

How to [upgrade](operations.md#upgrade) is in the operations guide: make a backup, replace the program, restart, and upgrade the agents afterwards. With Docker Compose, `git pull` and `docker compose -f deploy/platform/docker-compose.yml up -d --build` replace the program. With Kubernetes, set `newTag` in the `kustomization.yaml` files to the new release and apply them again.

To remove the server, stop it (`sudo systemctl disable --now tameng-server`) and delete the unit, `/etc/tameng-server` and `/var/lib/tameng-server`. The directory holds the databases with events, incidents and the audit log, and `master.key`. Delete it, and the backups, when your rules for keeping data allow it. With Compose, `down -v` deletes the volume as well. With Kubernetes, `kubectl delete -k deploy/kubernetes/server -n tameng` leaves the volume `data-tameng-server-0` and the secret `tameng-server`.

To remove an agent, choose **Refuse this agent** under **Endpoints**, stop the agent (`sudo systemctl disable --now tameng-agent`), and delete the unit, `/etc/tameng-agent` and `/var/lib/tameng-agent`. Blocks and an isolation that the agent made stay in the firewall of the machine until you run `sudo nft delete table inet tameng_agent`.

## Before you rely on it

- [ ] A certificate that browsers trust, or the fingerprint in every agent
- [ ] `public_url`, `protected_networks` and `syslog.from` are set
- [ ] `TAMENG_SERVER_KEY` or a copy of `master.key` is stored somewhere else
- [ ] Automatic backups on another disk, and [one recovery tried](operations.md#backup-and-recovery)
- [ ] A second factor for everybody with the role responder or administrator
- [ ] A person account for each person, and an API key for each program
- [ ] Important sources report silence, and a notification channel was tested
- [ ] Prometheus or another machine watches `/statusz`, because a server that is down cannot report it itself. It answers 503 when detection is limited
- [ ] Policies only propose, until you have looked at their proposals for a while
- [ ] How long data is kept fits your rules, see [personal data](security.md#personal-data)
